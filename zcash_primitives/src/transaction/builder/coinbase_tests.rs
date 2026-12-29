use core::convert::Infallible;

use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use transparent::{address::TransparentAddress, builder::TransparentSigningSet, bundle::pq};
use zcash_protocol::{
    consensus::BlockHeight,
    value::{ZatBalance, Zatoshis},
};

use super::{BuildConfig, Builder, Error, V7CoinbaseConfig, tests::nu8_test_network};
use crate::transaction::{
    Transaction, TransactionBytes, TxVersion,
    fees::zip317,
    sighash::{V7SighashData, V7SignatureContext},
    zip248::{
        BundleType, CoinbaseBundle, LevelOfSupport, LockboxId, MAX_EXPIRY_HEIGHT, MinerSignal,
        MinerSignals, POLL_DIGEST_SIZE, PollDigest, SignalCode,
    },
};

#[cfg(feature = "transparent-inputs")]
use {
    sapling::prover::mock::{MockOutputProver, MockSpendProver},
    transparent::builder::{PqSigner, PqSigningOutcome, PqSigningRequest},
};

/// The block height used by the local NU8 network.
const HEIGHT: u32 = 11;
/// A transparent recipient whose key need not be known to construct a coinbase.
const RECIPIENT: TransparentAddress = TransparentAddress::PublicKeyHash([7; 20]);
/// A fixed Bonsai recipient whose secret key is not needed for coinbase outputs.
const PQ_RECIPIENT: pq::bonsai::PublicKey =
    pq::bonsai::PublicKey::from_array([3; pq::bonsai::PUBLIC_KEY_BYTES]);

fn config(height: u32, subsidy: u64, lockbox: u64, fees: u64) -> V7CoinbaseConfig {
    V7CoinbaseConfig::new(
        CoinbaseBundle::from_parts(
            height.into(),
            Zatoshis::from_u64(subsidy).unwrap(),
            if lockbox == 0 {
                vec![]
            } else {
                vec![(
                    LockboxId::DEFERRED_POOL,
                    Zatoshis::from_u64(lockbox).unwrap(),
                )]
            },
            vec![1, 2, 3],
            None,
        )
        .unwrap(),
        Zatoshis::from_u64(fees).unwrap(),
    )
}

fn builder(
    config: V7CoinbaseConfig,
    payout: u64,
) -> Builder<impl zcash_protocol::consensus::Parameters, ()> {
    let mut builder = Builder::new(
        nu8_test_network(),
        config.bundle().block_height(),
        BuildConfig::V7Coinbase(config),
    );
    builder
        .add_transparent_output(&RECIPIENT, Zatoshis::from_u64(payout).unwrap())
        .unwrap();
    builder
}

fn build<P: zcash_protocol::consensus::Parameters>(
    builder: Builder<P, ()>,
) -> Result<Transaction, Error<zip317::FeeError>> {
    builder
        .mock_build(&TransparentSigningSet::new(), &[], &[], UnwrapErr(SysRng))
        .map(|result| result.transaction)
}

#[test]
fn v7_coinbase_builder_derives_deltas_and_round_trips() {
    // Includes zero fees, rounding in both directions, and a negative coinbase delta.
    for (subsidy, lockbox, fees, payout, delta) in [
        (100, 20, 0, 80, 80),
        (100, 20, 1, 81, 80),
        (100, 20, 9, 84, 75),
        (100, 20, 10, 84, 74),
        (0, 0, 10, 4, -6),
    ] {
        let config = config(HEIGHT, subsidy, lockbox, fees);
        let expected_bundle = config.bundle().clone();
        let tx = build(builder(config, payout)).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        assert_eq!(tx.expiry_height(), BlockHeight::from_u32(HEIGHT));
        assert_eq!(tx.coinbase_bundle(), Some(&expected_bundle));
        assert_eq!(
            tx.value_pool_deltas()
                .value_delta(BundleType::COINBASE)
                .unwrap_or(ZatBalance::zero()),
            ZatBalance::from_i64(delta).unwrap()
        );
        assert_eq!(
            tx.value_pool_deltas()
                .value_delta(BundleType::FEE)
                .unwrap_or(ZatBalance::zero()),
            ZatBalance::from(Zatoshis::from_u64(fees).unwrap())
        );
        assert!(tx.transparent_bundle().unwrap().vin().is_empty());
        tx.check_v7_consensus_rules().unwrap();
        let mut bytes = vec![];
        tx.write(&mut bytes).unwrap();
        let raw = TransactionBytes::read(&bytes[..]).unwrap();
        let decoded = raw.validate_v7().unwrap();
        assert_eq!(decoded, tx);
        assert_eq!(raw.v7_txid(&()).unwrap(), tx.txid());
    }
}

#[test]
fn v7_coinbase_builder_accepts_full_height_range() {
    for height in [MAX_EXPIRY_HEIGHT, MAX_EXPIRY_HEIGHT + 1, u32::MAX] {
        build(builder(config(height, 1, 0, 0), 1)).unwrap();
    }
}

#[test]
fn v7_coinbase_builder_preserves_both_lockbox_deposits() {
    let bundle = CoinbaseBundle::from_parts(
        HEIGHT.into(),
        Zatoshis::const_from_u64(100),
        vec![
            (LockboxId::DEFERRED_POOL, Zatoshis::const_from_u64(12)),
            (LockboxId::FDLDF_POOL, Zatoshis::const_from_u64(8)),
        ],
        vec![],
        None,
    )
    .unwrap();
    let tx = build(builder(
        V7CoinbaseConfig::new(bundle.clone(), Zatoshis::const_from_u64(11)),
        85,
    ))
    .unwrap();
    assert_eq!(tx.coinbase_bundle(), Some(&bundle));
    let mut wire = vec![];
    tx.write(&mut wire).unwrap();
    let decoded = Transaction::read_and_validate_v7(&wire[..]).unwrap();
    assert_eq!(decoded.coinbase_bundle(), Some(&bundle));
    assert_eq!(decoded.txid(), tx.txid());
}

#[test]
fn v7_coinbase_builder_preserves_miner_signals_and_elides_zero_deltas() {
    let bundle = CoinbaseBundle::from_parts(
        HEIGHT.into(),
        Zatoshis::ZERO,
        vec![],
        vec![0xaa],
        Some(
            MinerSignals::from_parts(
                vec![MinerSignal::from_parts(
                    SignalCode::new(1),
                    LevelOfSupport::new(2),
                )],
                PollDigest::new([3; POLL_DIGEST_SIZE]),
            )
            .unwrap(),
        ),
    )
    .unwrap();
    let tx = build(builder(
        V7CoinbaseConfig::new(bundle.clone(), Zatoshis::ZERO),
        0,
    ))
    .unwrap();
    assert_eq!(tx.coinbase_bundle(), Some(&bundle));
    assert!(tx.value_pool_deltas().is_empty());
    let mut wire = vec![];
    tx.write(&mut wire).unwrap();
    assert_eq!(Transaction::read_and_validate_v7(&wire[..]).unwrap(), tx);
}

#[test]
fn v7_coinbase_builder_rejects_wrong_payout_before_proving() {
    assert!(matches!(
        build(builder(config(HEIGHT, 100, 20, 10), 85)),
        Err(Error::InsufficientFunds(_))
    ));
    assert!(matches!(
        build(builder(config(HEIGHT, 100, 20, 10), 83)),
        Err(Error::ChangeRequired(_))
    ));
}

#[test]
fn v7_coinbase_builder_rejects_inconsistent_heights_and_versions() {
    assert!(matches!(
        build(builder(config(HEIGHT - 1, 1, 0, 0), 1)),
        Err(Error::TargetIncompatible(..))
    ));
    let mut builder = builder(config(HEIGHT, 1, 0, 0), 1);
    assert!(matches!(
        builder.propose_version::<Infallible>(TxVersion::V6),
        Err(Error::TargetIncompatible(..))
    ));
    builder.target_height = (HEIGHT + 1).into();
    builder.expiry_height = builder.target_height;
    assert!(matches!(
        build(builder),
        Err(Error::CoinbaseBlockHeightMismatch { .. })
    ));

    let builder = self::builder(config(HEIGHT, 1, 0, 0), 1).with_expiry_height((HEIGHT + 1).into());
    assert!(matches!(
        build(builder),
        Err(Error::CoinbaseExpiryHeightMismatch { .. })
    ));
}

#[test]
fn v7_coinbase_builder_rejects_pczt_and_orchard_outputs() {
    let mut builder = builder(config(HEIGHT, 1, 0, 0), 1);
    assert!(builder.orchard_builder.is_none());
    assert!(builder.ironwood_builder.is_some());
    assert!(matches!(
        builder.propose_version::<Infallible>(TxVersion::V7),
        Ok(())
    ));
    #[allow(deprecated)]
    let result = builder.build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard());
    assert!(matches!(result, Err(Error::CoinbaseUnsupportedByPczt)));
}

#[test]
#[cfg(feature = "transparent-inputs")]
fn v7_coinbase_builder_rejects_transparent_inputs() {
    let mut builder = builder(config(HEIGHT, 1, 0, 0), 1);
    // Even a zero-valued input is forbidden.
    let pubkey = secp256k1::PublicKey::from_secret_key(
        &secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
    );
    builder.transparent_builder.add_input(
        transparent::builder::TransparentInputInfo::from_parts(
            transparent::bundle::OutPoint::new([1; 32], 0),
            transparent::bundle::TxOut::new(
                Zatoshis::ZERO,
                TransparentAddress::from_pubkey(&pubkey).script().into(),
            ),
            transparent::builder::SpendInfo::P2pkh { pubkey },
        )
        .unwrap(),
    );
    assert!(matches!(
        build(builder),
        Err(Error::V7Consensus(
            crate::transaction::V7ConsensusError::CoinbaseTransparentInputs { .. }
        ))
    ));
}

/// Returns a PQ output of `value` zatoshis that pays a fixed Bonsai key.
fn pq_output(value: u64) -> pq::Output<Zatoshis> {
    pq::Output::new(
        Zatoshis::from_u64(value).unwrap(),
        pq::Scheme::BONSAI,
        pq::Commitment::from_body(&PQ_RECIPIENT.single_key_body()),
    )
}

#[test]
fn v7_coinbase_builder_splits_payout_between_legacy_and_pq_outputs() {
    let mut builder = builder(config(HEIGHT, 100, 20, 10), 42);
    let paid = pq_output(42);
    builder.add_transparent_pq_output(paid.clone());
    let tx = build(builder).unwrap();
    let transparent = tx.transparent_bundle().unwrap();
    assert_eq!(transparent.vout()[0].value(), Zatoshis::const_from_u64(42));
    assert_eq!(transparent.pq_outputs(), core::slice::from_ref(&paid));
    tx.check_v7_consensus_rules().unwrap();
    let mut wire = vec![];
    tx.write(&mut wire).unwrap();
    assert_eq!(Transaction::read_and_validate_v7(&wire[..]).unwrap(), tx);
}

#[test]
#[cfg(feature = "transparent-inputs")]
fn v7_coinbase_builder_rejects_pq_inputs_before_signing() {
    struct MustNotSign;

    impl PqSigner for MustNotSign {
        type Error = Infallible;

        fn sign(&self, _: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
            panic!("coinbase PQ inputs must be rejected before signing");
        }
    }

    let mut builder = builder(config(HEIGHT, 1, 0, 0), 1);
    let body = zcash_script::script::Code(PQ_RECIPIENT.single_key_body().to_vec());
    builder.add_transparent_pq_input(
        transparent::builder::PqInputInfo::from_parts(
            transparent::bundle::OutPoint::new([1; 32], 0),
            pq_output(0),
            body,
        )
        .unwrap(),
    );
    assert!(matches!(
        builder.build(
            &TransparentSigningSet::new(),
            &MustNotSign,
            &[],
            &[],
            UnwrapErr(SysRng),
            &MockSpendProver,
            &MockOutputProver,
            &zip317::FeeRule::standard(),
        ),
        Err(Error::V7Consensus(
            crate::transaction::V7ConsensusError::CoinbaseTransparentInputs { tx_in_count: 1 }
        ))
    ));
}

#[test]
fn v7_coinbase_builder_rejects_sapling_outputs() {
    let mut builder = builder(config(HEIGHT, 100, 20, 10), 84);
    assert!(builder.sapling_builder.is_none());
    let extsk = sapling::zip32::ExtendedSpendingKey::master(&[1; 32]).unwrap();
    // Even a zero-valued Sapling output is forbidden in a coinbase transaction.
    for value in [Zatoshis::ZERO, Zatoshis::const_from_u64(1)] {
        assert!(matches!(
            builder.add_sapling_output::<Infallible>(
                None,
                extsk.default_address().1,
                value,
                zcash_protocol::memo::MemoBytes::empty(),
            ),
            Err(Error::SaplingBuilderNotAvailable)
        ));
    }
}

#[test]
fn coinbase_builders_reject_nonzero_lock_time() {
    const LOCK_TIME: u32 = 100;

    let mut legacy = Builder::new(
        nu8_test_network(),
        BlockHeight::from_u32(HEIGHT - 1),
        BuildConfig::Coinbase { miner_data: None },
    )
    .with_lock_time(LOCK_TIME);
    legacy
        .add_transparent_output(&RECIPIENT, Zatoshis::const_from_u64(1))
        .unwrap();
    assert!(matches!(
        build(legacy),
        Err(Error::LockTimeWithoutEligibleInput { lock_time }) if lock_time == LOCK_TIME
    ));

    let v7 = builder(config(HEIGHT, 1, 0, 0), 1).with_lock_time(LOCK_TIME);
    assert!(matches!(
        build(v7),
        Err(Error::LockTimeWithoutEligibleInput { lock_time }) if lock_time == LOCK_TIME
    ));
}

#[test]
fn legacy_coinbase_builder_offers_sapling_outputs_only_before_nu8() {
    let params = nu8_test_network();
    let extsk = sapling::zip32::ExtendedSpendingKey::master(&[1; 32]).unwrap();
    let coinbase = BuildConfig::Coinbase { miner_data: None };
    for (height, sapling_available) in [(HEIGHT - 1, true), (HEIGHT, false)] {
        let height = BlockHeight::from_u32(height);
        assert_eq!(
            coinbase.sapling_builder_config(&params, height).is_some(),
            sapling_available
        );
        let mut builder = Builder::new(params, height, coinbase.clone());
        let result = builder.add_sapling_output::<Infallible>(
            None,
            extsk.default_address().1,
            Zatoshis::const_from_u64(1),
            zcash_protocol::memo::MemoBytes::empty(),
        );
        if sapling_available {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(Error::SaplingBuilderNotAvailable)));
        }
    }
}

#[test]
fn v7_coinbase_builder_splits_payout_between_transparent_and_ironwood() {
    let mut builder = builder(config(HEIGHT, 100, 20, 10), 42);
    let key = orchard::keys::SpendingKey::from_bytes([1; 32]).unwrap();
    let recipient =
        orchard::keys::FullViewingKey::from(&key).address_at(0u32, orchard::keys::Scope::External);
    builder
        .add_ironwood_output::<Infallible>(
            None,
            recipient,
            Zatoshis::const_from_u64(42),
            zcash_protocol::memo::MemoBytes::empty(),
        )
        .unwrap();
    let tx = build(builder).unwrap();
    assert!(tx.sapling_bundle().is_none());
    assert_eq!(
        tx.transparent_bundle().unwrap().vout()[0].value(),
        Zatoshis::const_from_u64(42)
    );
    assert_eq!(
        *tx.ironwood_bundle().unwrap().value_balance(),
        ZatBalance::from_i64(-42).unwrap()
    );
    tx.check_v7_consensus_rules().unwrap();
    let mut wire = vec![];
    tx.write(&mut wire).unwrap();
    assert_eq!(Transaction::read_and_validate_v7(&wire[..]).unwrap(), tx);
}

#[test]
fn v7_coinbase_builder_signs_and_proves_an_ironwood_payout() {
    let mut builder = Builder::new(
        nu8_test_network(),
        HEIGHT.into(),
        BuildConfig::V7Coinbase(config(HEIGHT, 100, 20, 10)),
    );
    let key = orchard::keys::SpendingKey::from_bytes([1; 32]).unwrap();
    let recipient =
        orchard::keys::FullViewingKey::from(&key).address_at(0u32, orchard::keys::Scope::External);
    builder
        .add_ironwood_output::<Infallible>(
            None,
            recipient,
            Zatoshis::const_from_u64(84),
            zcash_protocol::memo::MemoBytes::empty(),
        )
        .unwrap();
    let tx = build(builder).unwrap();
    assert!(tx.transparent_bundle().is_none());
    assert!(tx.orchard_bundle().is_none());
    let bundle = tx.ironwood_bundle().unwrap();
    assert!(!bundle.flags().spends_enabled());
    assert_eq!(*bundle.value_balance(), ZatBalance::from_i64(-84).unwrap());
    tx.check_v7_consensus_rules().unwrap();
    let prepared = V7SighashData::from_transaction(
        &tx,
        &(),
        &::transparent::sighash::TransparentSigningContext::<Zatoshis>::new(vec![], vec![]),
    )
    .unwrap();
    for (index, action) in bundle.actions().iter().enumerate() {
        let digest = prepared
            .signature_hash(&V7SignatureContext::IronwoodAction { index })
            .unwrap();
        action
            .rk()
            .verify(digest.as_ref(), action.authorization())
            .unwrap();
    }
    let digest = prepared
        .signature_hash(&V7SignatureContext::IronwoodBinding)
        .unwrap();
    bundle
        .binding_validating_key()
        .verify(digest.as_ref(), bundle.authorization().binding_signature())
        .unwrap();
    let key = orchard::circuit::VerifyingKey::build(bundle.bundle_version().circuit_version());
    bundle.verify_proof(&key).unwrap();
    let mut wire = vec![];
    tx.write(&mut wire).unwrap();
    assert_eq!(Transaction::read_and_validate_v7(&wire[..]).unwrap(), tx);
}
