use core::convert::Infallible;

use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use transparent::bundle::pq;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

use super::{
    Builder, Error,
    tests::{nu8_test_network, standard_build_config},
};
use crate::transaction::{TxVersion, fees::zip317};

#[cfg(feature = "transparent-inputs")]
use {
    secp256k1::{PublicKey, SecretKey},
    transparent::{
        address::TransparentAddress,
        builder::PqInputInfo,
        bundle::{OutPoint, TxOut},
    },
    zcash_script::script,
};

/// The NU8 activation height in the pinned test network.
const NU8_HEIGHT: BlockHeight = BlockHeight::from_u32(11);

fn builder() -> Builder<LocalNetwork, ()> {
    Builder::new(nu8_test_network(), NU8_HEIGHT, standard_build_config())
}

fn output(value: Zatoshis, key: pq::bonsai::PublicKey) -> pq::Output<Zatoshis> {
    pq::Output::new(
        value,
        pq::Scheme::BONSAI,
        pq::Commitment::from_body(&key.single_key_body()),
    )
}

#[test]
fn pq_output_requires_explicit_v7_and_nu8() {
    let coin = output(
        Zatoshis::ZERO,
        pq::bonsai::PublicKey::from_array([0; pq::bonsai::PUBLIC_KEY_BYTES]),
    );
    let mut builder = builder();
    builder.add_transparent_pq_output(coin.clone());
    assert_eq!(builder.tx_version, TxVersion::V6);
    assert_eq!(
        builder.transparent_pq_outputs(),
        core::slice::from_ref(&coin)
    );
    assert!(matches!(
        builder.propose_version::<Infallible>(TxVersion::V6),
        Err(Error::TargetIncompatible(
            BranchId::Nu8,
            TxVersion::V6,
            Some(zcash_protocol::PoolType::TRANSPARENT),
        ))
    ));
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard()),
        Err(Error::TargetIncompatible(..))
    ));

    let mut before = Builder::new(nu8_test_network(), NU8_HEIGHT - 1, standard_build_config());
    before.add_transparent_pq_output(coin);
    for version in [TxVersion::V6, TxVersion::V7] {
        assert!(matches!(
            before.propose_version::<Infallible>(version),
            Err(Error::TargetIncompatible(..))
        ));
    }
    // Height, not just the branch identifier, gates PQ data.
    before.consensus_branch_id = BranchId::Nu8;
    assert!(matches!(
        before.propose_version::<Infallible>(TxVersion::V7),
        Err(Error::TargetIncompatible(..))
    ));
}

#[test]
fn pq_pczt_output_reaches_balance_checks() {
    let mut builder = builder();
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    builder.add_transparent_pq_output(output(
        Zatoshis::const_from_u64(1),
        pq::bonsai::PublicKey::from_array([0; pq::bonsai::PUBLIC_KEY_BYTES]),
    ));
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard()),
        Err(Error::InsufficientFunds(_))
    ));
}

#[test]
#[cfg(feature = "transparent-inputs")]
fn pq_pczt_propagates_unknown_fee_size() {
    let mut builder = builder();
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    let body = zcash_script::script::Code(vec![]);
    let coin = pq::Output::new(
        Zatoshis::ZERO,
        pq::Scheme::BONSAI,
        pq::Commitment::from_body(&body.0),
    );
    builder.add_transparent_pq_input(
        transparent::builder::PqInputInfo::from_parts(
            transparent::bundle::OutPoint::fake(),
            coin,
            body,
        )
        .unwrap(),
    );
    assert!(builder.get_fee(&zip317::FeeRule::standard()).is_err());
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard()),
        Err(Error::Fee(_))
    ));
}

#[test]
#[cfg(feature = "transparent-inputs")]
fn pq_pczt_preserves_input_output_and_spent_coin() {
    let key = pq::bonsai::PublicKey::from_array([0; pq::bonsai::PUBLIC_KEY_BYTES]);
    let body = script::Code(key.single_key_body().to_vec());
    let spent_value = Zatoshis::const_from_u64(1_000_000);
    let spent_coin = output(spent_value, key);
    let outpoint = OutPoint::new([3; 32], 7);
    let record =
        PqInputInfo::from_parts(outpoint.clone(), spent_coin.clone(), body.clone()).unwrap();
    let recipient = output(Zatoshis::ZERO, key);
    let mut fee_builder = builder();
    fee_builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    fee_builder.add_transparent_pq_input(record.clone());
    fee_builder.add_transparent_pq_output(recipient);
    let fee = fee_builder.get_fee(&zip317::FeeRule::standard()).unwrap();

    let mut builder = builder();
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    builder.add_transparent_pq_input(record);
    let sent = output((spent_value - fee).unwrap(), key);
    builder.add_transparent_pq_output(sent.clone());
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard())
        .unwrap()
        .pczt_parts;
    assert_eq!(parts.version, TxVersion::V7);
    let transparent = parts.transparent.unwrap();
    assert!(transparent.inputs().is_empty());
    assert!(transparent.outputs().is_empty());
    assert_eq!(transparent.pq_inputs().len(), 1);
    assert_eq!(transparent.pq_outputs().len(), 1);
    let input = &transparent.pq_inputs()[0];
    assert_eq!(input.prevout_txid(), outpoint.hash());
    assert_eq!(*input.prevout_index(), outpoint.n());
    assert_eq!(*input.value(), spent_value);
    assert_eq!(*input.commitment(), *spent_coin.commitment());
    assert_eq!(input.body().as_ref().unwrap(), &body.0);
    assert_eq!(*transparent.pq_outputs()[0].value(), sent.value());
}

#[test]
#[cfg(feature = "transparent-inputs")]
fn pq_pczt_keeps_legacy_and_pq_outputs_separate() {
    let key = PublicKey::from_secret_key(
        &secp256k1::Secp256k1::signing_only(),
        &SecretKey::from_slice(&[1; 32]).unwrap(),
    );
    let address = TransparentAddress::from_pubkey(&key);
    let spent_value = Zatoshis::const_from_u64(1_000_000);
    let outpoint = OutPoint::new([7; 32], 0);
    let coin = TxOut::new(spent_value, address.script().into());
    let pq_key = pq::bonsai::PublicKey::from_array([0; pq::bonsai::PUBLIC_KEY_BYTES]);
    let mut fee_builder = builder();
    fee_builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    fee_builder
        .add_transparent_p2pkh_input(key, outpoint.clone(), coin.clone())
        .unwrap();
    fee_builder
        .add_transparent_output(&address, Zatoshis::ZERO)
        .unwrap();
    fee_builder.add_transparent_pq_output(output(Zatoshis::ZERO, pq_key));
    let fee = fee_builder.get_fee(&zip317::FeeRule::standard()).unwrap();

    let mut builder = builder();
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    builder
        .add_transparent_p2pkh_input(key, outpoint.clone(), coin)
        .unwrap();
    builder
        .add_transparent_output(&address, Zatoshis::const_from_u64(123))
        .unwrap();
    let sent = (spent_value - fee - Zatoshis::const_from_u64(123)).unwrap();
    builder.add_transparent_pq_output(output(sent, pq_key));
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard())
        .unwrap()
        .pczt_parts;
    let bundle = parts.transparent.unwrap();
    assert_eq!(bundle.inputs().len(), 1);
    assert_eq!(bundle.inputs()[0].prevout_txid(), outpoint.hash());
    assert_eq!(bundle.outputs().len(), 1);
    assert_eq!(*bundle.outputs()[0].value(), Zatoshis::const_from_u64(123));
    assert!(bundle.pq_inputs().is_empty());
    assert_eq!(bundle.pq_outputs().len(), 1);
    assert_eq!(*bundle.pq_outputs()[0].value(), sent);
}

#[test]
#[cfg(feature = "circuits")]
fn pq_signature_counts_have_an_independent_index_space() {
    let check = |legacy_count, pq_count| {
        let outpoint = transparent::bundle::OutPoint::fake();
        let bundle = transparent::bundle::Bundle::from_parts(
            vec![
                transparent::bundle::TxIn::from_parts(outpoint.clone(), (), u32::MAX);
                legacy_count
            ],
            vec![],
            vec![pq::Input::new(outpoint, (), u32::MAX).unwrap(); pq_count],
            vec![],
            transparent::bundle::EffectsOnly,
        );
        let tx = crate::transaction::TransactionData::<crate::transaction::EffectsOnly>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            NU8_HEIGHT,
            Default::default(),
            Some(bundle),
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        super::check_v7_signature_counts::<_, Infallible, Infallible>(&tx)
    };
    let limit = super::MAX_V7_SIGNATURE_COUNT;
    check(limit, limit).unwrap();
    assert!(matches!(
        check(limit + 1, 0),
        Err(Error::TooManySignatureIndices {
            bundle_type: crate::transaction::zip248::BundleType::TRANSPARENT,
            count,
        }) if count == limit + 1
    ));
    assert!(matches!(
        check(0, limit + 1),
        Err(Error::TooManyPqSignatureIndices { count }) if count == limit + 1
    ));
}

#[cfg(all(feature = "circuits", feature = "transparent-inputs"))]
mod signing {
    use alloc::vec::Vec;

    use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
    use sapling::{
        Node, Rseed,
        prover::mock::{MockOutputProver, MockSpendProver},
        zip32::ExtendedSpendingKey,
    };
    use secp256k1::{Message, SecretKey, ecdsa::Signature};
    use transparent::{
        address::TransparentAddress,
        builder::{
            NoPqKeys, PqInputInfo, PqSigner, PqSigningOutcome, PqSigningRequest,
            TransparentSigningSet,
        },
        bundle::{OutPoint, TxOut, pq::verification::BonsaiSignatureChecker},
        sighash::TransparentSigningContext,
    };
    use zcash_protocol::value::ZatBalance;
    use zcash_script::script;
    use zpq_blake2_160::{KeyMode, SigningKey};

    use super::super::{BuildConfig, BundlePadding};
    use super::*;
    use crate::transaction::{
        Transaction,
        fees::{
            FeeRule,
            transparent::{InputSize, OutputView},
        },
        sighash::{V7SighashData, V7SignatureContext},
        zip248::BundleType,
    };

    /// The PQ coin value, large enough to cover a single-key Bonsai spend's fee.
    const PQ_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000_000);
    /// The value of the legacy coin in mixed transactions.
    const LEGACY_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
    /// The value of the Sapling note in mixed transactions.
    const SAPLING_VALUE: Zatoshis = Zatoshis::const_from_u64(60_000);

    struct Signer(SigningKey);

    impl Signer {
        fn new() -> Self {
            Self(SigningKey::from_seed(
                KeyMode::Regular,
                &mut [7; pq::bonsai::SECRET_BYTES],
                [8; pq::bonsai::PUBLIC_SEED_BYTES],
            ))
        }

        fn public_key(&self) -> pq::bonsai::PublicKey {
            pq::bonsai::PublicKey::from_array(self.0.public_key())
        }
    }

    impl PqSigner for Signer {
        type Error = Infallible;

        fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
            let missing = requests
                .iter()
                .position(|request| *request.public_key() != self.public_key());
            Ok(match missing {
                Some(position) => PqSigningOutcome::MissingKey(position),
                None => PqSigningOutcome::Signed(
                    requests
                        .iter()
                        .map(|request| {
                            pq::bonsai::Signature::from_bytes(
                                &self
                                    .0
                                    .sign(request.signature_digest(), pq::SIGNING_CONTEXT)
                                    .unwrap(),
                            )
                            .unwrap()
                        })
                        .collect(),
                ),
            })
        }
    }

    fn record(
        outpoint: OutPoint,
        coin: pq::Output<Zatoshis>,
        signer: &Signer,
    ) -> PqInputInfo<Zatoshis> {
        PqInputInfo::from_parts(
            outpoint,
            coin,
            script::Code(signer.public_key().single_key_body().to_vec()),
        )
        .unwrap()
    }

    fn v7_builder() -> Builder<LocalNetwork, ()> {
        let mut builder = builder();
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
        builder
    }

    fn fee_rule() -> zip317::FeeRule {
        zip317::FeeRule::standard()
    }

    fn build<S: PqSigner>(
        builder: Builder<LocalNetwork, ()>,
        legacy: &TransparentSigningSet,
        signer: &S,
        sapling_keys: &[ExtendedSpendingKey],
    ) -> Result<super::super::BuildResult, Error<zip317::FeeError, S::Error>> {
        builder.build(
            legacy,
            signer,
            sapling_keys,
            &[],
            UnwrapErr(SysRng),
            &MockSpendProver,
            &MockOutputProver,
            &fee_rule(),
        )
    }

    fn assert_serialized_fee(tx: &Transaction, expected: Zatoshis) {
        let mut bytes = Vec::new();
        tx.write(&mut bytes).unwrap();
        let decoded = Transaction::read(&bytes[..], BranchId::Nu8).unwrap();
        decoded.check_v7_consensus_rules().unwrap();
        let transparent = decoded.transparent_bundle().unwrap();
        let fee = fee_rule()
            .fee_required(
                &nu8_test_network(),
                NU8_HEIGHT,
                transparent
                    .vin()
                    .iter()
                    .map(|_| InputSize::STANDARD_P2PKH)
                    .chain(transparent.pq_inputs().iter().map(InputSize::from)),
                transparent
                    .vout()
                    .iter()
                    .map(OutputView::serialized_size)
                    .chain(
                        transparent
                            .pq_outputs()
                            .iter()
                            .map(OutputView::serialized_size),
                    ),
                decoded
                    .sapling_bundle()
                    .map_or(0, |b| b.shielded_spends().len()),
                decoded
                    .sapling_bundle()
                    .map_or(0, |b| b.shielded_outputs().len()),
                0,
                0,
            )
            .unwrap();
        assert_eq!(fee, expected);
        assert_eq!(
            tx.value_pool_deltas().value_delta(BundleType::FEE),
            Some(-expected)
        );
    }

    #[test]
    fn pq_v7_pay_then_spend_verifies_and_matches_serialized_fee() {
        let signer = Signer::new();
        let paid = output(PQ_VALUE, signer.public_key());
        let mut payment = v7_builder();
        payment.add_transparent_pq_output(paid.clone());
        // Three PQ outputs occupy more than three standard legacy output slots.
        for _ in 0..2 {
            payment.add_transparent_pq_output(output(Zatoshis::ZERO, signer.public_key()));
        }
        let fee = payment.get_fee(&fee_rule()).unwrap();
        let mut keys = TransparentSigningSet::new();
        let public_key = keys.add_key(SecretKey::from_slice(&[1; 32]).unwrap());
        payment
            .add_transparent_p2pkh_input(
                public_key,
                OutPoint::fake(),
                TxOut::new(
                    (PQ_VALUE + fee).unwrap(),
                    TransparentAddress::from_pubkey(&public_key).script().into(),
                ),
            )
            .unwrap();
        let payment = build(payment, &keys, &NoPqKeys, &[]).unwrap();
        let tx = payment.transaction();
        assert_eq!(tx.transparent_bundle().unwrap().pq_outputs()[0], paid);
        assert_serialized_fee(tx, fee);

        let outpoint = OutPoint::new(*tx.txid().as_ref(), 0);
        let mut spend = v7_builder();
        spend.add_transparent_pq_input(record(outpoint.clone(), paid.clone(), &signer));
        assert_eq!(spend.transparent_pq_inputs()[0].coin(), &paid);
        let fee = spend.get_fee(&fee_rule()).unwrap();
        spend.add_transparent_pq_output(output((PQ_VALUE - fee).unwrap(), signer.public_key()));
        assert_eq!(spend.get_fee(&fee_rule()).unwrap(), fee);
        let spend = build(spend, &TransparentSigningSet::new(), &signer, &[]).unwrap();
        let tx = spend.transaction();
        assert_serialized_fee(tx, fee);
        let sighashes = V7SighashData::from_transaction(
            tx,
            &(),
            &TransparentSigningContext::new(vec![], vec![(outpoint, paid.clone())]),
        )
        .unwrap();
        let digest = *sighashes
            .signature_hash(&V7SignatureContext::Pq { index: 0 })
            .unwrap()
            .as_ref();
        paid.verify_spend(
            tx.transparent_bundle().unwrap().pq_inputs()[0].script_sig(),
            &BonsaiSignatureChecker::new(digest, tx.lock_time(), u32::MAX),
        )
        .unwrap();
    }

    #[test]
    fn pq_missing_key_is_a_transparent_build_error() {
        let signer = Signer::new();
        let mut builder = v7_builder();
        builder.add_transparent_pq_input(record(
            OutPoint::fake(),
            output(PQ_VALUE, signer.public_key()),
            &signer,
        ));
        let fee = builder.get_fee(&fee_rule()).unwrap();
        builder.add_transparent_pq_output(output((PQ_VALUE - fee).unwrap(), signer.public_key()));
        assert!(matches!(
            build(builder, &TransparentSigningSet::new(), &NoPqKeys, &[]),
            Err(Error::TransparentBuild(
                transparent::builder::Error::MissingSigningKey
            ))
        ));
    }

    /// The error of [`FailingSigner`].
    #[derive(Debug, PartialEq, Eq)]
    struct DeviceUnavailable;

    /// A signer that reports a failure for every call.
    struct FailingSigner;

    impl PqSigner for FailingSigner {
        type Error = DeviceUnavailable;

        fn sign(&self, _: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
            Err(DeviceUnavailable)
        }
    }

    #[test]
    fn pq_signer_failure_returns_the_signer_error() {
        let signer = Signer::new();
        let mut builder = v7_builder();
        builder.add_transparent_pq_input(record(
            OutPoint::fake(),
            output(PQ_VALUE, signer.public_key()),
            &signer,
        ));
        let fee = builder.get_fee(&fee_rule()).unwrap();
        builder.add_transparent_pq_output(output((PQ_VALUE - fee).unwrap(), signer.public_key()));
        assert!(matches!(
            build(builder, &TransparentSigningSet::new(), &FailingSigner, &[]),
            Err(Error::PqSigner(DeviceUnavailable))
        ));
    }

    #[test]
    fn pq_input_build_rechecks_version_and_activation() {
        let signer = Signer::new();
        let coin = output(PQ_VALUE, signer.public_key());
        for (height, version) in [
            (NU8_HEIGHT, TxVersion::V6),
            (NU8_HEIGHT - 1, TxVersion::V6),
            (NU8_HEIGHT - 1, TxVersion::V7),
        ] {
            let mut builder = Builder::new(nu8_test_network(), height, standard_build_config());
            builder.add_transparent_pq_input(record(OutPoint::fake(), coin.clone(), &signer));
            builder.tx_version = version;
            assert!(matches!(
                build(builder, &TransparentSigningSet::new(), &NoPqKeys, &[]),
                Err(Error::TargetIncompatible(..))
            ));
        }
    }

    #[test]
    fn pq_mixed_legacy_and_sapling_signatures_use_independent_digests() {
        let signer = Signer::new();
        let sapling_key = ExtendedSpendingKey::master(&[]).unwrap();
        let fvk = sapling_key.to_diversifiable_full_viewing_key();
        let note = fvk.default_address().1.create_note(
            sapling::value::NoteValue::from_raw(SAPLING_VALUE.into()),
            Rseed::AfterZip212([9; 32]),
        );
        let mut tree = CommitmentTree::<Node, 32>::empty();
        tree.append(Node::from_cmu(&note.cmu())).unwrap();
        let witness = IncrementalWitness::from_tree(tree).unwrap();
        let mut builder = Builder::new(
            nu8_test_network(),
            NU8_HEIGHT,
            BuildConfig::Standard {
                sapling_anchor: Some(witness.root().into()),
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
        builder
            .add_sapling_spend::<Infallible>(fvk.fvk().clone(), note, witness.path().unwrap())
            .unwrap();
        let mut keys = TransparentSigningSet::new();
        let public_key = keys.add_key(SecretKey::from_slice(&[1; 32]).unwrap());
        let legacy_coin = TxOut::new(
            LEGACY_VALUE,
            TransparentAddress::from_pubkey(&public_key).script().into(),
        );
        let legacy_outpoint = OutPoint::new([1; 32], 0);
        builder
            .add_transparent_p2pkh_input(public_key, legacy_outpoint.clone(), legacy_coin.clone())
            .unwrap();
        let pq_coin = output(PQ_VALUE, signer.public_key());
        let pq_outpoint = OutPoint::new([2; 32], 0);
        builder.add_transparent_pq_input(record(pq_outpoint.clone(), pq_coin.clone(), &signer));
        let fee = builder.get_fee(&fee_rule()).unwrap();
        let total = ((PQ_VALUE + LEGACY_VALUE).unwrap() + SAPLING_VALUE).unwrap();
        builder
            .add_transparent_output(
                &TransparentAddress::from_pubkey(&public_key),
                (total - fee).unwrap(),
            )
            .unwrap();
        assert_eq!(builder.get_fee(&fee_rule()).unwrap(), fee);
        let result = build(builder, &keys, &signer, &[sapling_key]).unwrap();
        let tx = result.transaction();
        assert_serialized_fee(tx, fee);
        assert_eq!(
            tx.value_pool_deltas().value_delta(BundleType::TRANSPARENT),
            ZatBalance::from(fee) - ZatBalance::from(SAPLING_VALUE)
        );
        let context = TransparentSigningContext::new(
            vec![(legacy_outpoint, legacy_coin)],
            vec![(pq_outpoint, pq_coin.clone())],
        );
        let sighashes = V7SighashData::from_transaction(tx, &(), &context).unwrap();
        let digest = |context| *sighashes.signature_hash(&context).unwrap().as_ref();
        let legacy_digest = digest(V7SignatureContext::Transparent { index: 0 });
        let pq_digest = digest(V7SignatureContext::Pq { index: 0 });
        let sapling_digest = digest(V7SignatureContext::SaplingSpend { index: 0 });
        assert_ne!(legacy_digest, pq_digest);
        assert_ne!(pq_digest, sapling_digest);
        assert_ne!(sapling_digest, legacy_digest);
        let bundle = tx.transparent_bundle().unwrap();
        let script = &bundle.vin()[0].script_sig().0.0;
        let signature = Signature::from_der(&script[1..usize::from(script[0])]).unwrap();
        public_key
            .verify(
                &secp256k1::Secp256k1::verification_only(),
                &Message::from_digest(legacy_digest),
                &signature,
            )
            .unwrap();
        public_key
            .verify(
                &secp256k1::Secp256k1::verification_only(),
                &Message::from_digest(pq_digest),
                &signature,
            )
            .unwrap_err();
        pq_coin
            .verify_spend(
                bundle.pq_inputs()[0].script_sig(),
                &BonsaiSignatureChecker::new(pq_digest, tx.lock_time(), u32::MAX),
            )
            .unwrap();
        assert!(
            pq_coin
                .verify_spend(
                    bundle.pq_inputs()[0].script_sig(),
                    &BonsaiSignatureChecker::new(legacy_digest, tx.lock_time(), u32::MAX),
                )
                .is_err()
        );
        let sapling = tx.sapling_bundle().unwrap();
        let spend = &sapling.shielded_spends()[0];
        spend
            .rk()
            .verify(&sapling_digest, spend.spend_auth_sig())
            .unwrap();
        spend
            .rk()
            .verify(&pq_digest, spend.spend_auth_sig())
            .unwrap_err();
    }
}
