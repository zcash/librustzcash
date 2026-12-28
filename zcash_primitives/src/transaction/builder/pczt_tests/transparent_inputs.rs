//! The limits on the transparent inputs of a V7 transaction.

use core::convert::Infallible;

use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use transparent::{
    address::TransparentAddress,
    builder::TransparentSigningSet,
    bundle::{OutPoint, TxOut},
};
use zcash_protocol::value::Zatoshis;

use super::{NOTE_VALUE, fee_rule, network, ordinary, with_input};
use crate::transaction::{
    TxVersion, V7ConsensusError,
    builder::{Error, MAX_V7_SIGNATURE_COUNT},
};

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
