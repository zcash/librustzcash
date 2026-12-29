//! The limits on the transparent inputs of a V7 transaction.

use core::convert::Infallible;

use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use transparent::{
    address::TransparentAddress,
    builder::{PqInputInfo, TransparentSigningSet},
    bundle::{OutPoint, TxOut, pq},
};
use zcash_protocol::{local_consensus::LocalNetwork, value::Zatoshis};
use zcash_script::script::Code;

use super::{NOTE_VALUE, fee_rule, network, ordinary, with_input};
use crate::transaction::{
    TxVersion, V7ConsensusError,
    builder::{Builder, Error, MAX_V7_SIGNATURE_COUNT},
    zip248,
};

fn with_legacy_and_pq_inputs(mut builder: Builder<LocalNetwork, ()>) -> Builder<LocalNetwork, ()> {
    let mut keys = TransparentSigningSet::new();
    let pubkey = keys.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
    let address = TransparentAddress::from_pubkey(&pubkey);

    builder
        .add_transparent_p2pkh_input(
            pubkey,
            OutPoint::new([1; 32], 0),
            TxOut::new(Zatoshis::const_from_u64(500_000), address.script().into()),
        )
        .unwrap();
    let body = Code(
        pq::bonsai::PublicKey::from_array([7; 40])
            .single_key_body()
            .to_vec(),
    );
    let coin = pq::Output::new(
        Zatoshis::const_from_u64(500_000),
        pq::Scheme::BONSAI,
        pq::Commitment::from_body(&body.0),
    );
    builder.add_transparent_pq_input(
        PqInputInfo::from_parts(OutPoint::new([2; 32], 0), coin, body).unwrap(),
    );
    builder
        .add_transparent_output(&address, Zatoshis::const_from_u64(1_000_000))
        .unwrap();
    builder
}

#[test]
fn pczt_builder_lock_time_sets_non_final_input_sequences() {
    const LOCK_TIME: u32 = 100;

    let builder = with_legacy_and_pq_inputs(ordinary(TxVersion::V7).with_lock_time(LOCK_TIME));
    assert_eq!(builder.lock_time(), LOCK_TIME);

    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
        .unwrap()
        .pczt_parts;
    assert_eq!(parts.lock_time, LOCK_TIME);
    let bundle = parts.transparent.unwrap();
    assert_eq!(bundle.inputs()[0].sequence(), &Some(u32::MAX - 1));
    assert_eq!(bundle.pq_inputs()[0].sequence(), &Some(u32::MAX - 1));
}

#[test]
fn pczt_builder_checks_lock_time_against_expiry() {
    let expiry = network().1;
    let height = u32::from(expiry);
    let build = |lock_time, expiry| {
        with_legacy_and_pq_inputs(ordinary(TxVersion::V7))
            .with_lock_time(lock_time)
            .with_expiry_height(expiry)
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
    };

    for lock_time in [height, height + 1] {
        assert!(matches!(
            build(lock_time, expiry),
            Err(Error::EmptyMiningWindow { lock_height, expiry_height })
                if u32::from(lock_height) == lock_time && expiry_height == expiry
        ));
    }

    // One eligible block, no expiry, and the first timestamp, respectively.
    build(height - 1, expiry).unwrap();
    build(height, 0u32.into()).unwrap();
    build(zip248::MAX_EXPIRY_HEIGHT + 1, expiry).unwrap();
}

#[test]
fn pczt_builder_lock_time_can_be_reset_to_zero() {
    const LOCK_TIME: u32 = 100;

    let builder = with_legacy_and_pq_inputs(ordinary(TxVersion::V7))
        .with_lock_time(LOCK_TIME)
        .with_lock_time(0);
    assert_eq!(builder.lock_time(), 0);

    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
        .unwrap()
        .pczt_parts;
    assert_eq!(parts.lock_time, 0);
    let bundle = parts.transparent.unwrap();
    assert_eq!(bundle.inputs()[0].sequence(), &None);
    assert_eq!(bundle.pq_inputs()[0].sequence(), &None);
}

#[test]
fn pczt_builder_rejects_lock_time_without_transparent_inputs() {
    const LOCK_TIME: u32 = 100;

    let mut builder = ordinary(TxVersion::V7).with_lock_time(LOCK_TIME);
    builder
        .add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), Zatoshis::ZERO)
        .unwrap();
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        Err(Error::LockTimeWithoutEligibleInput { lock_time }) if lock_time == LOCK_TIME
    ));
}

#[test]
fn v7_pczt_null_prevout_rejected() {
    let mut builder = with_input(ordinary(TxVersion::V7), OutPoint::NULL, NOTE_VALUE);
    builder
        .add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), NOTE_VALUE)
        .unwrap();
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        Err(Error::V7Consensus(V7ConsensusError::NullPrevout))
    ));
}

#[test]
fn v7_pczt_signature_index_boundaries() {
    let mut keys = TransparentSigningSet::new();
    let pubkey = keys.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
    let recipient = TransparentAddress::from_pubkey(&pubkey);
    let limit = MAX_V7_SIGNATURE_COUNT;
    let (_, height) = network();
    for (version, count) in [
        (TxVersion::V7, limit),
        (TxVersion::V7, limit + 1),
        (TxVersion::V6, limit + 1),
    ] {
        let mut builder = ordinary(version);
        for index in 0..count {
            builder
                .add_transparent_p2pkh_input(
                    pubkey,
                    OutPoint::new([1; 32], u32::try_from(index).unwrap()),
                    TxOut::new(Zatoshis::ZERO, recipient.script().into()),
                )
                .unwrap();
        }
        builder
            .add_transparent_output(&recipient, Zatoshis::ZERO)
            .unwrap();
        let result = builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule());
        let error = match (version, count == limit) {
            (TxVersion::V6, _) => {
                let mut parts = result.unwrap().pczt_parts;
                parts.version = TxVersion::V7;
                parts
                    .check_v7_builder_rules_inner::<Infallible>(height)
                    .unwrap_err()
            }
            (_, true) => {
                let parts = result.unwrap().pczt_parts;
                parts
                    .check_v7_builder_rules_inner::<Infallible>(height)
                    .unwrap();
                assert_eq!(parts.transparent.unwrap().inputs().len(), count);
                continue;
            }
            (_, false) => result.unwrap_err(),
        };
        assert!(matches!(
            error,
            Error::TooManySignatureIndices { bundle_type, count: actual }
                if bundle_type == crate::transaction::zip248::BundleType::TRANSPARENT
                    && actual == count
        ));
    }
}
