//! AllNativeTransaction-layer PQ regression tests. Scripts are opaque authorizing fixtures.

use alloc::{boxed::Box, vec, vec::Vec};
use core::num::NonZeroU8;

use proptest::prelude::*;
use transparent::{
    address::Script,
    bundle::{
        Authorized as TransparentAuthorized, Bundle, OutPoint, TxIn, TxOut, pq,
        testing::arb_v7_bundle,
    },
    sighash::TransparentSigningContext,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters as _, TEST_NETWORK},
    local_consensus::LocalNetwork,
    value::{BalanceError, MAX_MONEY, Zatoshis, testing::arb_zatoshis},
};
use zcash_script::script;

use super::{
    AllNativeTransaction, Authorized, TransactionBytes, TransactionData, TxVersion,
    V7ValidationError,
    bytes::{
        LegacyTransparentBundleBytes, PqOutputBytes, TransparentAuthBytes, TransparentBundleBytes,
        TransparentEffectsBytes, TransparentInputAuthBytes, TransparentInputEffectingBytes,
        TransparentOutPointBytes, TransparentOutputValueBytes, TransparentSighashInfo,
        V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes,
    },
    components::transparent::value_balance,
    fees::{FeeRule as _, transparent::InputSize, zip317},
    parts::NativeBundles,
    sighash::{SighashError, V7SighashData, V7SignatureContext},
    txid::TxIdDigester,
    zip248::{BundleId, BundleType, BundleVariant, V7DigestError, ValuePoolDeltasBuilder},
};

#[test]
fn pq_coinbase_outputs_are_counted_and_activation_is_contextual() {
    let mut tx = data(Bundle::from_parts(
        vec![],
        vec![],
        vec![],
        vec![coin(7000, 0x66)],
        TransparentAuthorized,
    ));
    let mut vp = ValuePoolDeltasBuilder::new();
    vp.set(
        BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
        (-7000i64).try_into().unwrap(),
    )
    .unwrap();
    vp.set(
        BundleId::new(BundleType::COINBASE, BundleVariant::DEFAULT),
        7000i64.try_into().unwrap(),
    )
    .unwrap();
    tx.value_pool_deltas = vp.build();
    tx.coinbase_bundle = Some(Box::new(
        super::zip248::CoinbaseBundle::from_parts(
            BlockHeight::from_u32(100),
            amount(7000),
            vec![],
            vec![],
            None,
        )
        .unwrap(),
    ));
    tx.check_v7_consensus_rules().unwrap();
    let mut wire = Vec::new();
    tx.freeze().unwrap().write(&mut wire).unwrap();
    let bytes = TransactionBytes::read(&wire[..]).unwrap();
    assert!(bytes.body().as_v7().unwrap().transparent_auth().is_none());
    let mut decoded = bytes.validate_v7().unwrap().into_data();
    decoded.transparent_bundle = Some(bundle());
    assert!(matches!(
        decoded.check_v7_consensus_rules(),
        Err(super::V7ConsensusError::CoinbaseTransparentInputs { .. })
    ));
    let network = LocalNetwork::new(&[
        (NetworkUpgrade::Nu7, BlockHeight::from_u32(1)),
        (NetworkUpgrade::Nu8, BlockHeight::from_u32(100)),
    ])
    .expect("the activation heights are in activation order");
    assert!(
        bytes
            .validate_v7_at(&network, BlockHeight::from_u32(99))
            .is_err()
    );
    assert!(
        bytes
            .validate_v7_at(&network, BlockHeight::from_u32(100))
            .is_ok()
    );
}

#[test]
fn pq_authorization_changes_auth_but_not_effects() {
    let baseline = data(bundle()).freeze().unwrap();
    let inputs = bundle()
        .pq_inputs()
        .iter()
        .map(|input| {
            pq::Input::new(
                input.prevout().clone(),
                Script(script::Code(vec![0x52])),
                input.sequence(),
            )
            .unwrap()
        })
        .collect();
    let changed = data(replace_pq_lists(&bundle(), inputs, vec![coin(7000, 0x66)]))
        .freeze()
        .unwrap();
    assert_eq!(baseline.txid(), changed.txid());
    assert_ne!(
        baseline.auth_commitment(&()).unwrap(),
        changed.auth_commitment(&()).unwrap()
    );
    assert!(baseline.write_transparent(Vec::new()).is_err());
    // The interpreter, not the transaction codec, imposes PQ script rules.
    const LARGE_SCRIPT_SIZE: usize = 174_081;
    let oversized = pq::Input::new(
        OutPoint::fake(),
        Script(script::Code(vec![0; LARGE_SCRIPT_SIZE])),
        0,
    )
    .unwrap();
    let large_bundle = replace_pq_lists(&bundle(), vec![oversized], vec![coin(7000, 0x66)]);
    let mut encoded = Vec::new();
    data(large_bundle.clone())
        .freeze()
        .unwrap()
        .write(&mut encoded)
        .unwrap();
    assert_eq!(
        AllNativeTransaction::read(&encoded[..], BranchId::Nu8)
            .unwrap()
            .transparent_bundle(),
        Some(&large_bundle),
    );
}

proptest! {
    #[test]
    fn pq_output_encoding_round_trips(output in pq::testing::arb_output(arb_zatoshis())) {
        let wire = PqOutputBytes::from(&output);
        let mut encoded = Vec::new();
        wire.write(&mut encoded).unwrap();
        prop_assert_eq!(encoded.len(), pq::OUTPUT_BYTES);
        prop_assert_eq!(pq::Output::<Zatoshis>::try_from(PqOutputBytes::read(&encoded[..]).unwrap()).unwrap(), output);
    }

    #[test]
    fn v7_bundle_round_trips_and_projects_effects(
        bundle in arb_v7_bundle(arb_zatoshis),
        lock_time in any::<u32>(),
    ) {
        let mut tx = data(bundle.clone());
        tx.lock_time = lock_time;
        let tx = tx.freeze().unwrap();
        let mut wire = Vec::new();
        tx.write(&mut wire).unwrap();
        let bytes = TransactionBytes::read(&wire[..]).unwrap();
        let parsed = AllNativeTransaction::read(&wire[..], BranchId::Nu8).unwrap();
        prop_assert_eq!(parsed.transparent_bundle(), Some(&bundle));
        prop_assert_eq!(parsed.lock_time(), lock_time);
        prop_assert_eq!(bytes.v7_txid(&()).unwrap(), tx.txid());
        prop_assert_eq!(parsed.txid(), tx.txid());
        prop_assert_eq!(bytes.v7_auth_commitment(&()).unwrap(), tx.auth_commitment(&()).unwrap());

        let reauthorized = super::tests::with_test_transparent_auth(parsed.into_data(), vec![], vec![]);
        let mapped = reauthorized.transparent_bundle().unwrap();
        prop_assert_eq!(mapped.vin().len(), bundle.vin().len());
        for (mapped, original) in mapped.vin().iter().zip(bundle.vin()) {
            prop_assert_eq!(mapped.prevout(), original.prevout());
            prop_assert_eq!(mapped.sequence(), original.sequence());
            prop_assert_eq!(mapped.script_sig(), original.script_sig());
        }
        prop_assert_eq!(mapped.vout(), bundle.vout());
        prop_assert_eq!(mapped.pq_inputs().len(), bundle.pq_inputs().len());
        for (mapped, original) in mapped.pq_inputs().iter().zip(bundle.pq_inputs()) {
            prop_assert_eq!(mapped.prevout(), original.prevout());
            prop_assert_eq!(mapped.sequence(), original.sequence());
            prop_assert_eq!(mapped.script_sig(), original.script_sig());
        }
        prop_assert_eq!(mapped.pq_outputs(), bundle.pq_outputs());

        let projected = tx.clone().into_effects().unwrap();
        let expected = bytes.body().as_v7().unwrap().transparent().unwrap().clone().into_effects().unwrap().unwrap();
        let actual = projected.transparent_bundle().unwrap();
        prop_assert_eq!(expected.vin().len(), actual.vin().len());
        for (expected, actual) in expected.vin().iter().zip(actual.vin()) {
            prop_assert_eq!(expected.prevout(), actual.prevout());
            prop_assert_eq!(expected.sequence(), actual.sequence());
        }
        prop_assert_eq!(expected.vout(), actual.vout());
        prop_assert_eq!(expected.pq_outputs(), actual.pq_outputs());
        prop_assert_eq!(expected.pq_inputs().len(), actual.pq_inputs().len());
        for (expected, actual) in expected.pq_inputs().iter().zip(actual.pq_inputs()) {
            prop_assert_eq!(expected.prevout(), actual.prevout());
            prop_assert_eq!(expected.sequence(), actual.sequence());
        }
        prop_assert_eq!(projected.txid(), tx.txid());
    }
}

fn amount(value: u64) -> Zatoshis {
    Zatoshis::const_from_u64(value)
}
fn coin(value: u64, byte: u8) -> pq::Output<Zatoshis> {
    pq::Output::new(
        amount(value),
        pq::Scheme::BONSAI,
        pq::Commitment::from_bytes([byte; pq::COMMITMENT_BYTES]),
    )
}
fn auth() -> Script {
    Script(script::Code(vec![0x51]))
}
fn bundle() -> Bundle<TransparentAuthorized, Zatoshis> {
    Bundle::from_parts(
        vec![TxIn::from_parts(OutPoint::new([0x11; 32], 2), auth(), 3)],
        vec![TxOut::new(amount(4000), auth())],
        vec![
            pq::Input::new(OutPoint::new([0x22; 32], 4), auth(), 5).unwrap(),
            pq::Input::new(OutPoint::new([0x33; 32], 6), auth(), 7).unwrap(),
        ],
        vec![coin(7000, 0x66)],
        TransparentAuthorized,
    )
}

fn replace_pq_lists(
    bundle: &Bundle<TransparentAuthorized, Zatoshis>,
    inputs: Vec<pq::Input<TransparentAuthorized>>,
    outputs: Vec<pq::Output<Zatoshis>>,
) -> Bundle<TransparentAuthorized, Zatoshis> {
    Bundle::from_parts(
        bundle.vin().to_vec(),
        bundle.vout().to_vec(),
        inputs,
        outputs,
        TransparentAuthorized,
    )
}

#[test]
fn mixed_bundle_accounting_orders_legacy_then_pq() {
    let bundle = bundle();
    let prevouts = [
        OutPoint::new([0x11; 32], 2),
        OutPoint::new([0x22; 32], 4),
        OutPoint::new([0x33; 32], 6),
    ];
    assert!(bundle.prevouts().eq(prevouts.iter()));
    assert!(bundle.output_values().eq([amount(4000), amount(7000)]));
    assert_eq!(bundle.pq_output_index(0), Some(1));
    let encoded = TransparentBundleBytes::from_bundle(&bundle, 1);
    assert_eq!(bundle.input_count(), prevouts.len());
    assert_eq!(bundle.output_count(), 2);
    assert_eq!(encoded.effects().input_count(), bundle.input_count());
    assert_eq!(encoded.effects().output_count(), bundle.output_count());
    assert_eq!(encoded.auth().unwrap().input_count(), bundle.input_count());

    for (index, missing) in prevouts.iter().enumerate() {
        let err =
            TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v7(
                BranchId::Nu8,
                0,
                100.into(),
                Zatoshis::ZERO.into(),
                |prevout| (prevout != missing).then_some(Zatoshis::ZERO),
                Zatoshis::ZERO,
                Zatoshis::ZERO,
                Some(bundle.clone()),
                None,
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(
            err,
            super::TransactionBalanceError::UnknownTransparentInput { index }
        );
    }
}

fn context(coins: [pq::Output<Zatoshis>; 2]) -> TransparentSigningContext<Zatoshis> {
    TransparentSigningContext::new(
        vec![(
            OutPoint::new([0x11; 32], 2),
            TxOut::new(amount(3000), Script::default()),
        )],
        vec![
            (OutPoint::new([0x22; 32], 4), coins[0].clone()),
            (OutPoint::new([0x33; 32], 6), coins[1].clone()),
        ],
    )
}
fn data(
    bundle: Bundle<TransparentAuthorized, Zatoshis>,
) -> TransactionData<NativeBundles<Authorized>> {
    data_with_authorization::<Authorized>(bundle)
}

fn data_with_authorization<A: super::Authorization>(
    bundle: Bundle<A::TransparentAuth, Zatoshis>,
) -> TransactionData<NativeBundles<A>> {
    let mut vp = ValuePoolDeltasBuilder::new();
    vp.set(
        BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
        1000i64.try_into().unwrap(),
    )
    .unwrap();
    vp.set_fee(amount(1000)).unwrap();
    TransactionData::<NativeBundles<A>>::from_parts_with_value_pool_deltas(
        TxVersion::V7,
        BranchId::Nu8,
        8,
        BlockHeight::from_u32(100),
        vp.build(),
        Some(bundle),
        None,
        None,
        None,
        None,
        None,
        Default::default(),
    )
    .unwrap()
}

#[cfg(feature = "transparent-inputs")]
mod builder_signing {
    use alloc::{vec, vec::Vec};

    use secp256k1::{Message, PublicKey, SecretKey, ecdsa::Signature};
    use transparent::{
        address::TransparentAddress,
        builder::{
            Error, NoPqKeys, PqInputInfo, TransparentBuilder, TransparentSigningSet,
            Unauthorized as TransparentUnauthorized,
        },
        bundle::{OutPoint, TxOut, pq},
        sighash::{SIGHASH_ALL, SignableTransparentInput, TransparentSigningContext},
    };
    use zcash_protocol::value::Zatoshis;
    use zcash_script::script;

    use super::{amount, coin, data, data_with_authorization, replace_pq_lists};
    use crate::transaction::{
        Authorization, Authorized,
        sighash::{V7SighashData, V7SignatureContext},
    };

    #[derive(Clone, Debug)]
    struct BuilderAuthorization;

    impl Authorization for BuilderAuthorization {
        type TransparentAuth = TransparentUnauthorized<Zatoshis>;
        type SaplingAuth = <Authorized as Authorization>::SaplingAuth;
        type OrchardAuth = <Authorized as Authorization>::OrchardAuth;
    }

    struct LegacyFixture {
        builder: TransparentBuilder<Zatoshis>,
        keys: TransparentSigningSet,
        coins: Vec<(OutPoint, TxOut<Zatoshis>)>,
        public_keys: Vec<PublicKey>,
    }

    fn legacy_fixture() -> LegacyFixture {
        let mut builder = TransparentBuilder::empty();
        let mut keys = TransparentSigningSet::new();
        let mut coins = Vec::new();
        let mut public_keys = Vec::new();
        for (byte, value) in [(0x11, 3000), (0x22, 5000)] {
            let key = SecretKey::from_secret_bytes([byte; 32]).unwrap();
            let public_key = keys.add_key(key);
            let address = TransparentAddress::from_pubkey(&public_key);
            let coin = TxOut::new(amount(value), address.script().into());
            let outpoint = OutPoint::new([byte; 32], 0);
            builder
                .add_p2pkh_input(public_key, outpoint.clone(), coin.clone())
                .unwrap();
            coins.push((outpoint, coin));
            public_keys.push(public_key);
        }
        LegacyFixture {
            builder,
            keys,
            coins,
            public_keys,
        }
    }

    #[test]
    fn builder_v7_legacy_signatures_commit_to_pq_outputs() {
        let LegacyFixture {
            mut builder,
            keys,
            coins,
            public_keys,
        } = legacy_fixture();
        let outputs = vec![coin(2500, 0x33), coin(4500, 0x44)];
        for output in &outputs {
            builder.add_pq_output(output.clone());
        }
        assert_eq!(builder.pq_outputs(), outputs);
        let unsigned = builder.build().unwrap();
        let tx = data_with_authorization::<BuilderAuthorization>(unsigned.clone());
        let prepared = V7SighashData::from_authorizing_context(&tx, &()).unwrap();
        let calculate_sighash = |input: SignableTransparentInput<'_, Zatoshis>| {
            let input = match input {
                SignableTransparentInput::Legacy(input) => input,
                SignableTransparentInput::Pq(_) => panic!("the bundle has no PQ inputs"),
            };
            let index = *input.index();
            assert_eq!(input.prevout(), &coins[index].0);
            assert_eq!(*input.value(), coins[index].1.value());
            assert_eq!(*input.script_pubkey(), coins[index].1.script_pubkey());
            *prepared
                .signature_hash(&V7SignatureContext::Transparent { index })
                .unwrap()
                .as_ref()
        };
        let independent_context = TransparentSigningContext::new(coins.clone(), vec![]);
        for signed in [
            unsigned
                .clone()
                .apply_signatures(calculate_sighash, &keys, &NoPqKeys)
                .unwrap(),
            unsigned
                .try_apply_signatures(
                    |input| Ok::<_, Error>(calculate_sighash(input)),
                    &keys,
                    &NoPqKeys,
                )
                .unwrap(),
        ] {
            assert_eq!(signed.pq_outputs(), outputs);
            assert!(signed.pq_inputs().is_empty());
            let signed_tx = data(signed.clone());
            let independent =
                V7SighashData::from_transaction(&signed_tx, &(), &independent_context).unwrap();
            assert_eq!(prepared.txid(), independent.txid());

            let mut changed_outputs = outputs.clone();
            changed_outputs[0] = pq::Output::new(
                outputs[0].value(),
                outputs[0].scheme(),
                *outputs[1].commitment(),
            );
            let changed_tx = data(replace_pq_lists(&signed, vec![], changed_outputs));
            let changed =
                V7SighashData::from_transaction(&changed_tx, &(), &independent_context).unwrap();
            assert_ne!(independent.txid(), changed.txid());

            for (index, input) in signed.vin().iter().enumerate() {
                // P2PKH pushes a DER signature with its hash type, then the public key.
                let script_sig = &input.script_sig().0.0;
                let signature_len = usize::from(script_sig[0]);
                let signature_bytes = &script_sig[1..1 + signature_len];
                assert_eq!(signature_bytes.last(), Some(&SIGHASH_ALL));
                let signature =
                    Signature::from_der(&signature_bytes[..signature_bytes.len() - 1]).unwrap();
                let public_key_bytes = public_keys[index].serialize();
                assert_eq!(
                    usize::from(script_sig[1 + signature_len]),
                    public_key_bytes.len()
                );
                assert_eq!(&script_sig[2 + signature_len..], public_key_bytes);

                let own_context = V7SignatureContext::Transparent { index };
                let own = *independent.signature_hash(&own_context).unwrap().as_ref();
                let sibling = *independent
                    .signature_hash(&V7SignatureContext::Transparent { index: 1 - index })
                    .unwrap()
                    .as_ref();
                let changed_output = *changed.signature_hash(&own_context).unwrap().as_ref();
                assert_ne!(own, sibling);
                assert_ne!(own, changed_output);
                public_keys[index]
                    .verify(Message::from_digest(own), &signature)
                    .expect("the signature must verify over its own independently computed digest");
                for wrong in [sibling, changed_output] {
                    assert!(
                        public_keys[index]
                            .verify(Message::from_digest(wrong), &signature)
                            .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn builder_v7_context_commits_legacy_digests_to_spent_pq_coins() {
        let bodies = [script::Code(vec![0x51]), script::Code(vec![0x52])];
        let pq_coins = [
            pq::Output::new(
                amount(9000),
                pq::Scheme::BONSAI,
                pq::Commitment::from_body(&bodies[0].0),
            ),
            pq::Output::new(
                amount(11000),
                pq::Scheme::BONSAI,
                pq::Commitment::from_body(&bodies[1].0),
            ),
        ];
        let outpoints = [OutPoint::new([0x55; 32], 1), OutPoint::new([0x66; 32], 2)];
        let build = |spent: &[pq::Output<Zatoshis>; 2]| {
            let mut builder = legacy_fixture().builder;
            for ((outpoint, coin), body) in outpoints.iter().zip(spent).zip(&bodies) {
                builder.add_pq_input(
                    PqInputInfo::from_parts(outpoint.clone(), coin.clone(), body.clone()).unwrap(),
                );
            }
            assert_eq!(builder.pq_inputs().len(), spent.len());
            builder.add_pq_output(coin(27000, 0x77));
            builder.build().unwrap()
        };
        let explicit_context = |spent: &[pq::Output<Zatoshis>; 2]| {
            TransparentSigningContext::new(
                legacy_fixture().coins,
                outpoints
                    .iter()
                    .cloned()
                    .zip(spent.iter().cloned())
                    .collect(),
            )
        };
        let tx = data_with_authorization::<BuilderAuthorization>(build(&pq_coins));
        let prepared = V7SighashData::from_authorizing_context(&tx, &()).unwrap();
        let independent =
            V7SighashData::from_transaction(&tx, &(), &explicit_context(&pq_coins)).unwrap();
        assert_eq!(prepared.txid(), independent.txid());
        for signer in [
            V7SignatureContext::Transparent { index: 0 },
            V7SignatureContext::Transparent { index: 1 },
            V7SignatureContext::Pq { index: 0 },
            V7SignatureContext::Pq { index: 1 },
        ] {
            assert_eq!(
                prepared.signature_hash(&signer).unwrap().as_ref(),
                independent.signature_hash(&signer).unwrap().as_ref()
            );
        }

        for changed_index in 0..pq_coins.len() {
            let mut changed_coins = pq_coins.clone();
            changed_coins[changed_index] = pq::Output::new(
                (pq_coins[changed_index].value() + amount(1)).unwrap(),
                pq_coins[changed_index].scheme(),
                *pq_coins[changed_index].commitment(),
            );
            // Only spent-coin context changes: the delta map and all effects stay fixed.
            // Digest preparation does not perform consensus balance validation.
            let changed_tx = data_with_authorization::<BuilderAuthorization>(build(&changed_coins));
            let changed = V7SighashData::from_authorizing_context(&changed_tx, &()).unwrap();
            let changed_independent = V7SighashData::from_transaction(
                &changed_tx,
                &(),
                &explicit_context(&changed_coins),
            )
            .unwrap();
            assert_eq!(prepared.txid(), changed.txid());
            for index in 0..tx.transparent_bundle().unwrap().vin().len() {
                let signer = V7SignatureContext::Transparent { index };
                assert_eq!(
                    changed.signature_hash(&signer).unwrap().as_ref(),
                    changed_independent
                        .signature_hash(&signer)
                        .unwrap()
                        .as_ref()
                );
                assert_ne!(
                    prepared.signature_hash(&signer).unwrap().as_ref(),
                    changed.signature_hash(&signer).unwrap().as_ref()
                );
            }
        }
    }
}

fn check_local_rules(
    tx: TransactionData<crate::transaction::parts::NativeBundles<Authorized>>,
    expected: Result<(), super::V7ConsensusError>,
) {
    assert_eq!(tx.check_v7_consensus_rules(), expected);
    let mut wire = Vec::new();
    tx.freeze().unwrap().write(&mut wire).unwrap();
    let bytes = TransactionBytes::read(&wire[..]).unwrap();
    match (bytes.validate_v7(), expected) {
        (Ok(_), Ok(())) => (),
        (Err(V7ValidationError::Consensus(actual)), Err(expected)) => assert_eq!(actual, expected),
        (actual, expected) => panic!("byte validation: {actual:?}, expected {expected:?}"),
    }
}

#[test]
fn transparent_prevouts_must_be_unique_within_and_across_input_lists() {
    let original = bundle();
    check_local_rules(data(original.clone()), Ok(()));
    let legacy = original.vin()[0].clone();
    let pq = original.pq_inputs()[0].clone();
    for (vin, inputs, duplicate) in [
        (
            vec![legacy.clone(), legacy.clone()],
            vec![pq.clone()],
            legacy.prevout(),
        ),
        (
            vec![legacy.clone()],
            vec![pq.clone(), pq.clone()],
            pq.prevout(),
        ),
        (
            vec![legacy.clone()],
            vec![pq::Input::new(legacy.prevout().clone(), auth(), 0).unwrap()],
            legacy.prevout(),
        ),
    ] {
        check_local_rules(
            data(Bundle::from_parts(
                vin,
                original.vout().to_vec(),
                inputs,
                original.pq_outputs().to_vec(),
                TransparentAuthorized,
            )),
            Err(super::V7ConsensusError::DuplicateTransparentPrevout {
                prevout: duplicate.clone(),
            }),
        );
    }
    // A shared transaction ID is allowed when the output indices differ.
    let distinct = replace_pq_lists(
        &original,
        vec![
            pq::Input::new(
                OutPoint::new(*legacy.prevout().hash(), legacy.prevout().n() + 1),
                auth(),
                0,
            )
            .unwrap(),
        ],
        original.pq_outputs().to_vec(),
    );
    check_local_rules(data(distinct), Ok(()));
}
#[test]
fn transparent_output_total_is_bounded_across_both_lists() {
    for (legacy, pq, valid) in [
        (vec![0], vec![0], true),
        (vec![MAX_MONEY], vec![], true),
        (vec![], vec![MAX_MONEY], true),
        (vec![MAX_MONEY / 2], vec![MAX_MONEY - MAX_MONEY / 2], true),
        (vec![MAX_MONEY / 2, MAX_MONEY - MAX_MONEY / 2], vec![], true),
        (vec![], vec![MAX_MONEY / 2, MAX_MONEY - MAX_MONEY / 2], true),
        (vec![MAX_MONEY], vec![1], false),
        (vec![MAX_MONEY, 1], vec![], false),
        (vec![], vec![MAX_MONEY, 1], false),
        // The mathematical total exceeds u64::MAX; accumulation must not wrap or panic.
        (vec![MAX_MONEY; 10_000], vec![], false),
        (vec![], vec![MAX_MONEY; 10_000], false),
    ] {
        let original = bundle();
        let b = Bundle::from_parts(
            original.vin().to_vec(),
            legacy
                .iter()
                .map(|&v| TxOut::new(amount(v), auth()))
                .collect(),
            original.pq_inputs().to_vec(),
            pq.iter().map(|&v| coin(v, 0x66)).collect(),
            TransparentAuthorized,
        );
        let expected = if valid {
            Ok(())
        } else {
            Err(super::V7ConsensusError::TransparentOutputTotalOutOfRange)
        };
        check_local_rules(data(b.clone()), expected.clone());

        // Coinbase uses the same total-output rule without a spent-coin context.
        let mut tx = data(Bundle::from_parts(
            vec![],
            b.vout().to_vec(),
            vec![],
            b.pq_outputs().to_vec(),
            TransparentAuthorized,
        ));
        let subsidy = if valid {
            amount(legacy.iter().chain(&pq).sum())
        } else {
            Zatoshis::ZERO
        };
        let mut vp = ValuePoolDeltasBuilder::new();
        vp.set(
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            -super::ZatBalance::from(subsidy),
        )
        .unwrap();
        vp.set(
            BundleId::new(BundleType::COINBASE, BundleVariant::DEFAULT),
            subsidy.into(),
        )
        .unwrap();
        tx.value_pool_deltas = vp.build();
        tx.coinbase_bundle = Some(Box::new(
            super::zip248::CoinbaseBundle::from_parts(
                tx.expiry_height,
                subsidy,
                vec![],
                vec![],
                None,
            )
            .unwrap(),
        ));
        check_local_rules(tx, expected);
    }
}

fn signatures(context: &TransparentSigningContext<Zatoshis>) -> Vec<[u8; 32]> {
    let tx = data(bundle());
    let prepared = V7SighashData::from_transaction(&tx, &(), context).unwrap();
    let bundle = tx.transparent_bundle().unwrap();
    let inputs = super::sighash_v7::V7SpentOutputs::new(
        bundle.vin().iter().map(|input| input.prevout().into()),
        bundle
            .pq_inputs()
            .iter()
            .map(|input| input.prevout().into()),
        context,
    )
    .unwrap();
    let txid = prepared.txid();
    [
        V7SignatureContext::Transparent { index: 0 },
        V7SignatureContext::Pq { index: 0 },
        V7SignatureContext::Pq { index: 1 },
        V7SignatureContext::SaplingBinding,
        V7SignatureContext::OrchardBinding,
        V7SignatureContext::IronwoodBinding,
    ]
    .into_iter()
    .map(|signer| {
        let binding = match &signer {
            V7SignatureContext::SaplingBinding => Some(V7SignatureContext::SaplingBinding),
            V7SignatureContext::OrchardBinding => Some(V7SignatureContext::OrchardBinding),
            V7SignatureContext::IronwoodBinding => Some(V7SignatureContext::IronwoodBinding),
            _ => None,
        };
        if let Some(binding) = binding {
            assert!(matches!(
                prepared.signature_hash(&signer),
                Err(super::sighash::SighashError::MissingBundle(_))
            ));
            // The fixture has no shielded bundles. Their binding contexts
            // exercise only the digest encoder, not a valid signing request.
            return super::sighash_v7::v7_signature_hash_precomputed(
                BundleId::new(binding.bundle_type(), BundleVariant::DEFAULT),
                super::sighash_v7::SignatureInput::Shielded,
                None,
                &txid,
                &inputs,
            )
            .as_bytes()
            .try_into()
            .unwrap();
        }
        *prepared.signature_hash(&signer).unwrap().as_ref()
    })
    .collect()
}

#[test]
fn mixed_pq_wire_and_digests_match_python_vectors() {
    let tx = data(bundle()).freeze().unwrap();
    tx.check_v7_consensus_rules().unwrap();
    let mut wire = Vec::new();
    tx.write(&mut wire).unwrap();
    let bytes = TransactionBytes::read(&wire[..]).unwrap();
    let decoded = bytes.validate_v7().unwrap();
    assert_eq!(decoded.txid(), tx.txid());
    assert_eq!(bytes.v7_txid(&()).unwrap(), tx.txid());
    assert_eq!(
        bytes.v7_auth_commitment(&()).unwrap(),
        tx.auth_commitment(&()).unwrap()
    );
    let mut roundtrip = Vec::new();
    decoded.write(&mut roundtrip).unwrap();
    assert_eq!(wire, roundtrip);
    assert_eq!(
        hex::encode(tx.txid().as_ref()),
        super::zip248_vectors::hex("pq-mixed.txid")
    );
    assert_eq!(
        hex::encode(tx.auth_commitment(&()).unwrap().as_bytes()),
        super::zip248_vectors::hex("pq-mixed.auth")
    );
    let signing = context([coin(4000, 0x44), coin(5000, 0x55)]);
    for (digest, label) in signatures(&signing).iter().zip([
        "legacy-signature",
        "pq-signature-0",
        "pq-signature-1",
        "binding-2",
        "binding-3",
        "binding-4",
    ]) {
        assert_eq!(
            hex::encode(digest),
            super::zip248_vectors::hex(&alloc::format!("pq-mixed.{label}"))
        );
    }
    assert_eq!(tx.transparent_bundle().unwrap().pq_output_index(0), Some(1));
    assert_eq!(tx.transparent_bundle().unwrap().pq_output_index(1), None);
    let effects = tx.into_effects().unwrap();
    assert_eq!(effects.txid(), decoded.txid());
    assert_eq!(effects.transparent_bundle().unwrap().pq_inputs().len(), 2);
}

#[test]
fn every_signer_commits_to_every_spent_pq_coin() {
    let baseline = signatures(&context([coin(4000, 0x44), coin(5000, 0x55)]));
    let unassigned = pq::Output::new(
        amount(4000),
        pq::Scheme::from_byte(0x42),
        *coin(4000, 0x44).commitment(),
    );
    for coins in [
        [coin(4001, 0x44), coin(4999, 0x55)],
        [coin(4000, 0x45), coin(5000, 0x55)],
        [coin(4000, 0x44), coin(5000, 0x56)],
        [coin(5000, 0x55), coin(4000, 0x44)],
        [unassigned, coin(5000, 0x55)],
    ] {
        for (before, after) in baseline.iter().zip(signatures(&context(coins))) {
            assert_ne!(before, &after);
        }
    }
}

#[test]
fn pq_signing_context_is_required_and_outpoint_bound() {
    let empty = TransparentSigningContext::new(
        vec![(
            OutPoint::new([0x11; 32], 2),
            TxOut::new(amount(3000), Script::default()),
        )],
        vec![],
    );
    let error = V7SighashData::from_transaction(&data(bundle()), &(), &empty).unwrap_err();
    assert!(matches!(
        error,
        V7DigestError::MissingPqInputContext {
            expected: 2,
            actual: 0
        }
    ));
    let wrong = TransparentSigningContext::new(
        vec![(
            OutPoint::new([0x11; 32], 2),
            TxOut::new(amount(3000), Script::default()),
        )],
        vec![
            (OutPoint::new([0x33; 32], 6), coin(4000, 0x44)),
            (OutPoint::new([0x22; 32], 4), coin(5000, 0x55)),
        ],
    );
    assert!(matches!(
        V7SighashData::from_transaction(&data(bundle()), &(), &wrong),
        Err(V7DigestError::MismatchedPqInputContext { index: 0 })
    ));
    let correct = context([coin(4000, 0x44), coin(5000, 0x55)]);
    let prepared = V7SighashData::from_transaction(&data(bundle()), &(), &correct).unwrap();
    for index in [2, usize::MAX] {
        assert_eq!(
            prepared
                .signature_hash(&V7SignatureContext::Pq { index })
                .unwrap_err(),
            super::sighash::SighashError::IndexOutOfRange {
                bundle_type: BundleType::TRANSPARENT,
                index,
                count: 2,
            },
        );
    }
}

#[test]
fn pq_signature_digests_match_the_vectors_and_commit_to_the_spent_scheme() {
    let digests = |scheme| {
        let spent = pq::Output::new(amount(4000), scheme, *coin(4000, 0x44).commitment());
        let context = context([spent, coin(5000, 0x55)]);
        let prepared = V7SighashData::from_transaction(&data(bundle()), &(), &context).unwrap();
        (0..2)
            .map(|index| {
                *prepared
                    .signature_hash(&V7SignatureContext::Pq { index })
                    .unwrap()
                    .as_ref()
            })
            .collect::<Vec<[u8; 32]>>()
    };
    let bonsai = digests(pq::Scheme::BONSAI);
    for (index, digest) in bonsai.iter().enumerate() {
        assert_eq!(
            hex::encode(digest),
            super::zip248_vectors::hex(&alloc::format!("pq-mixed.pq-signature-{index}"))
        );
    }
    // The ZIP 273 signing context names neither format nor scheme, so each digest
    // must commit to the spent coin's scheme.
    for (bonsai, other) in bonsai.iter().zip(digests(pq::Scheme::from_byte(0x42))) {
        assert_ne!(*bonsai, other);
    }
}

#[test]
fn pq_signature_hashes_reject_inapplicable_transactions() {
    let mut tx = data(bundle());
    tx.transparent_bundle = None;
    tx.value_pool_deltas = Default::default();
    for version in [
        TxVersion::Sprout(1),
        TxVersion::V4,
        TxVersion::V5,
        TxVersion::V6,
        TxVersion::V7,
    ] {
        tx.version = version;
        let context = TransparentSigningContext::new(vec![], vec![]);
        let prepared = V7SighashData::from_transaction(&tx, &(), &context);
        if version == TxVersion::V7 {
            assert_eq!(
                prepared
                    .unwrap()
                    .signature_hash(&V7SignatureContext::Pq { index: 0 })
                    .unwrap_err(),
                SighashError::MissingBundle(BundleType::TRANSPARENT)
            );
        } else {
            assert_eq!(prepared.unwrap_err(), V7DigestError::NotV7);
        }
    }
    let tx = data(Bundle::from_legacy_parts(
        vec![],
        vec![TxOut::new(Zatoshis::ZERO, auth())],
        TransparentAuthorized,
    ));
    let prepared =
        V7SighashData::from_transaction(&tx, &(), &TransparentSigningContext::new(vec![], vec![]))
            .unwrap();
    assert!(matches!(
        prepared.signature_hash(&V7SignatureContext::Pq { index: 0 }),
        Err(SighashError::IndexOutOfRange { count: 0, .. })
    ));
}

#[test]
fn pq_value_balance_and_fees_count_both_kinds() {
    assert_eq!(
        value_balance::<_, BalanceError, _>(&bundle(), |outpoint| Ok(Some(amount(match outpoint
            .hash()[0]
        {
            0x11 => 3000,
            0x22 => 4000,
            _ => 5000,
        }))))
        .unwrap(),
        Some(1000i64.try_into().unwrap())
    );
    let input = pq::Input::<TransparentAuthorized>::new(
        OutPoint::fake(),
        Script(script::Code(vec![0; 7859])),
        u32::MAX,
    )
    .unwrap();
    assert_eq!(InputSize::from(&input), InputSize::Pq(7904));
    assert_eq!(pq::OUTPUT_BYTES, 42);
    let params = zcash_protocol::consensus::MAIN_NETWORK;
    let height = BlockHeight::from_u32(100);
    let fee = zip317::FeeRule::standard()
        .fee_required(
            &params,
            height,
            [InputSize::from(&input)],
            [pq::OUTPUT_BYTES],
            0,
            0,
            0,
            0,
        )
        .unwrap();
    // Before NU8, the 7904 PQ input bytes count at full weight: ceiling(7904 / 150) = 53.
    assert_eq!(
        fee,
        (zip317::marginal_fee(&params, height) * 53usize).unwrap()
    );
    // From NU8, they count at one fifth weight: ceiling(7904 / 800) = 10.
    let nu8 = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap();
    let fee = zip317::FeeRule::standard()
        .fee_required(
            &TEST_NETWORK,
            nu8,
            [InputSize::from(&input)],
            [pq::OUTPUT_BYTES],
            0,
            0,
            0,
            0,
        )
        .unwrap();
    assert_eq!(
        fee,
        (zip317::marginal_fee(&TEST_NETWORK, nu8) * 10usize).unwrap()
    );
}

#[test]
fn pq_accounting_constructors_include_pq_inputs_and_outputs() {
    let inputs = Bundle::from_parts(
        vec![],
        vec![],
        vec![pq::Input::new(OutPoint::fake(), auth(), 7).unwrap()],
        vec![coin(7000, 0x66)],
        TransparentAuthorized,
    );
    let outputs = replace_pq_lists(&inputs, vec![], inputs.pq_outputs().to_vec());
    for bundle in [inputs, outputs] {
        let has_inputs = bundle.has_inputs();
        let balance = if has_inputs {
            amount(1000)
        } else {
            Zatoshis::ZERO
        };
        let explicit =
            TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v7(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                balance.into(),
                |outpoint| (outpoint == &OutPoint::fake()).then_some(amount(8000)),
                Zatoshis::ZERO,
                balance,
                Some(bundle.clone()),
                None,
                None,
                None,
            );
        let balanced = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v7_balanced(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            balance.into(),
            |outpoint| (outpoint == &OutPoint::fake()).then_some(amount(8000)),
            Zatoshis::ZERO,
            Some(bundle),
            None,
            None,
            None,
        );
        for result in [explicit, balanced] {
            if has_inputs {
                assert_eq!(result.unwrap().fee_amount(), Some(balance));
            } else {
                assert!(matches!(
                    result,
                    Err(super::TransactionBalanceError::TransparentBalanceMismatch)
                ));
            }
        }
    }
}

#[test]
fn pq_cannot_be_lost_in_legacy_conversions() {
    let mixed = bundle();
    for bundle in [
        mixed.clone(),
        replace_pq_lists(&mixed, mixed.pq_inputs().to_vec(), vec![]),
        replace_pq_lists(&mixed, vec![], mixed.pq_outputs().to_vec()),
    ] {
        let err = LegacyTransparentBundleBytes::try_from(&bundle).unwrap_err();
        assert_eq!(err.kind(), corez::io::ErrorKind::InvalidInput);
    }
    let mut tx = data(bundle());
    tx.version = TxVersion::V6;
    tx.value_pool_deltas = Default::default();
    assert!(matches!(
        tx.digest(TxIdDigester, &()),
        Err(V7DigestError::EffectsVersionMismatch)
    ));
    assert!(tx.freeze().is_err());
}

#[test]
fn pq_byte_layer_preserves_invalid_output_fields_but_typed_conversion_rejects_them() {
    for (value, format, scheme) in [
        (-1, 0, 1),
        (i64::try_from(MAX_MONEY + 1).unwrap(), 0, 1),
        (1, 1, 1),
    ] {
        let raw = PqOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(value),
            pq::Format::from_byte(format),
            pq::Scheme::from_byte(scheme),
            pq::Commitment::from_bytes([0; pq::COMMITMENT_BYTES]),
        );
        let mut encoded = Vec::new();
        raw.write(&mut encoded).unwrap();
        assert_eq!(encoded.len(), pq::OUTPUT_BYTES);
        for len in 0..encoded.len() {
            assert!(PqOutputBytes::read(&encoded[..len]).is_err());
        }
        assert_eq!(PqOutputBytes::read(&encoded[..]).unwrap(), raw);
        assert!(pq::Output::<Zatoshis>::try_from(raw).is_err());
    }
}

#[test]
fn pq_output_protocol_assignment_is_checked_at_consensus_boundary() {
    let unassigned = pq::Scheme::from_byte(0x42);
    let outputs = vec![pq::Output::new(
        amount(7000),
        unassigned,
        *coin(7000, 0x66).commitment(),
    )];
    let b = bundle();
    let assigned = data(b.clone()).freeze().unwrap();
    let data = data(replace_pq_lists(&b, b.pq_inputs().to_vec(), outputs));
    let tx = data.freeze().unwrap();
    assert_ne!(tx.txid(), assigned.txid());
    let expected = super::V7ConsensusError::UndefinedPqOutputProtocol {
        index: 0,
        format: pq::Format::V0,
        scheme: unassigned,
    };
    assert_eq!(tx.check_v7_consensus_rules(), Err(expected.clone()));
    let mut wire = Vec::new();
    tx.write(&mut wire).unwrap();
    let parsed = AllNativeTransaction::read(&wire[..], BranchId::Nu8).unwrap();
    assert_eq!(parsed.txid(), tx.txid());
    assert_eq!(
        parsed.transparent_bundle().unwrap().pq_outputs()[0].scheme(),
        unassigned
    );
    let bytes = TransactionBytes::read(&wire[..]).unwrap();
    assert!(matches!(bytes.validate_v7(), Err(V7ValidationError::Consensus(e)) if e == expected));

    let body = bytes.body().as_v7().unwrap();
    let effects = body.transparent().unwrap();
    let with_pq_fields = |inputs, outputs| {
        let modified = TransparentEffectsBytes::from_parts(
            effects.inputs().to_vec(),
            effects.outputs().to_vec(),
            inputs,
            outputs,
            effects.lock_time(),
        );
        TransactionBytes::from_v7_parts(
            BranchId::Nu8.into(),
            bytes.expiry_height(),
            V7TransactionBodyBytes::from_parts(
                body.value_pool_deltas().to_vec(),
                vec![V7EffectBundleBytes::Transparent(modified)],
                body.auth_bundles().to_vec(),
            )
            .unwrap(),
        )
        .unwrap()
    };
    let original = PqOutputBytes::from(&coin(7000, 0x66));
    let unknown_format = pq::Format::from_byte(0x33);
    for (value, format, expected) in [
        (
            original.value(),
            unknown_format,
            super::V7ConsensusError::UndefinedPqOutputProtocol {
                index: 0,
                format: unknown_format,
                scheme: pq::Scheme::BONSAI,
            },
        ),
        (
            TransparentOutputValueBytes::from_i64(-1),
            pq::Format::V0,
            super::V7ConsensusError::InvalidPqOutputValue { index: 0 },
        ),
    ] {
        let bytes = with_pq_fields(
            effects.pq_inputs().to_vec(),
            vec![PqOutputBytes::from_parts(
                value,
                format,
                original.scheme(),
                *original.commitment(),
            )],
        );
        assert!(
            matches!(bytes.validate_v7(), Err(V7ValidationError::Consensus(e)) if e == expected)
        );
    }
    let mut inputs = effects.pq_inputs().to_vec();
    inputs[0] = TransparentInputEffectingBytes::from_parts(
        TransparentOutPointBytes::from(&OutPoint::NULL),
        inputs[0].sequence(),
    );
    assert!(matches!(
        with_pq_fields(inputs, vec![original]).validate_v7(),
        Err(V7ValidationError::Consensus(
            super::V7ConsensusError::NullPqPrevout { index: 0 }
        )),
    ));
}

#[test]
fn pq_only_inputs_require_auth_and_preserve_lock_time() {
    let input = TransparentInputEffectingBytes::from_parts(
        TransparentOutPointBytes::from(&OutPoint::fake()),
        7,
    );
    let effects = TransparentEffectsBytes::from_parts(vec![], vec![], vec![input], vec![], 123);
    assert!(!effects.is_empty());
    let mut encoded = Vec::new();
    effects.write(&mut encoded).unwrap();
    assert_eq!(&encoded[..3], &[0, 0, 1]);
    assert_eq!(&encoded[encoded.len() - 4..], &123u32.to_le_bytes());
    let raw = TransparentBundleBytes::from_parts(effects, None).unwrap();
    assert!(raw.to_authorized().is_err());
    let null = pq::Input::<TransparentAuthorized>::new(OutPoint::NULL, auth(), 0);
    assert!(matches!(null, Err(pq::Error::NullPrevout)));
}

#[test]
fn pq_only_authorization_round_trips_and_rejects_wrong_variants_and_list_counts() {
    let bundle = Bundle::from_parts(
        vec![],
        vec![],
        vec![pq::Input::new(OutPoint::fake(), auth(), 7).unwrap()],
        vec![coin(7000, 0x66)],
        TransparentAuthorized,
    );
    let tx = data(bundle).freeze().unwrap();
    let context =
        TransparentSigningContext::new(vec![], vec![(OutPoint::fake(), coin(8000, 0x44))]);
    let mut wire = Vec::new();
    tx.write(&mut wire).unwrap();
    let raw = TransactionBytes::read(&wire[..]).unwrap();
    let typed = raw.validate_v7().unwrap();
    let prepared = V7SighashData::from_transaction(&typed.into_data(), &(), &context).unwrap();
    assert_ne!(
        prepared
            .signature_hash(&V7SignatureContext::Pq { index: 0 })
            .unwrap()
            .as_ref(),
        tx.txid().as_ref()
    );
    let body = raw.body().as_v7().unwrap();
    let effects = body.transparent().unwrap().clone();
    let auth = body.transparent_auth().unwrap();
    assert!(auth.inputs().is_empty());
    assert_eq!(auth.pq_inputs().len(), 1);
    let wrong_variant = TransparentInputAuthBytes::read(&[1, 1, 1, 0x51][..]).unwrap();
    let invalid = TransparentAuthBytes::from_parts(vec![], vec![wrong_variant]);
    assert!(
        TransparentBundleBytes::from_parts(effects.clone(), Some(invalid))
            .unwrap()
            .to_authorized()
            .is_err()
    );
    let wrong_list = TransparentAuthBytes::from_parts(auth.pq_inputs().to_vec(), vec![]);
    assert!(TransparentBundleBytes::from_parts(effects.clone(), Some(wrong_list)).is_err());
    let null = TransparentEffectsBytes::from_parts(
        vec![],
        vec![],
        vec![TransparentInputEffectingBytes::from_parts(
            TransparentOutPointBytes::from(&OutPoint::NULL),
            7,
        )],
        vec![],
        7,
    );
    assert!(
        TransparentBundleBytes::from_parts(null, Some(auth.clone()))
            .unwrap()
            .to_authorized()
            .is_err()
    );
    let no_inputs = TransparentEffectsBytes::from_parts(
        vec![],
        vec![],
        vec![],
        vec![PqOutputBytes::from(&coin(7000, 0x66))],
        effects.lock_time(),
    );
    assert_eq!(no_inputs.lock_time(), 0);
    assert!(TransparentEffectsBytes::read(&[0, 0, 0xfe, 0xff, 0xff, 0xff, 0xff][..]).is_err());
}

#[test]
fn pq_unsupported_sighash_info_is_retained_for_inspection() {
    let tx = data(bundle()).freeze().unwrap();
    let mut wire = Vec::new();
    tx.write(&mut wire).unwrap();
    let original = TransactionBytes::read(&wire[..]).unwrap();
    let body = original.body().as_v7().unwrap();
    let auth = body.transparent_auth().unwrap();

    for index in 0..auth.pq_inputs().len() {
        for info in [(1, vec![]), (2, vec![0xAA])].map(|(variant, associated_data)| {
            TransparentSighashInfo::Unrecognized {
                variant: NonZeroU8::new(variant).unwrap(),
                associated_data,
            }
        }) {
            let mut inputs = auth.pq_inputs().to_vec();
            inputs[index] = TransparentInputAuthBytes::from_parts(
                info.clone(),
                inputs[index].script_sig().clone(),
            );
            let modified_auth = V7AuthBundleBytes::Transparent(TransparentAuthBytes::from_parts(
                auth.inputs().to_vec(),
                inputs,
            ));
            let modified = TransactionBytes::from_v7_parts(
                BranchId::Nu8.into(),
                original.expiry_height(),
                V7TransactionBodyBytes::from_parts(
                    body.value_pool_deltas().to_vec(),
                    body.effect_bundles().to_vec(),
                    vec![modified_auth.clone()],
                )
                .unwrap(),
            )
            .unwrap();
            let mut encoded = Vec::new();
            modified.write(&mut encoded).unwrap();
            let parsed_bytes = TransactionBytes::read(&encoded[..]).unwrap();
            assert_eq!(parsed_bytes, modified);
            assert!(matches!(
                parsed_bytes.validate_v7(),
                Err(V7ValidationError::UnsupportedSighashInfo { bundle })
                    if bundle.bundle_type() == BundleType::TRANSPARENT
            ));

            for parsed in [
                AllNativeTransaction::read(&encoded[..], BranchId::Nu8).unwrap(),
                AllNativeTransaction::from_v7_body_ref(
                    parsed_bytes.body().as_v7().unwrap(),
                    BranchId::Nu8,
                    parsed_bytes.lock_time(),
                    parsed_bytes.expiry_height(),
                )
                .unwrap(),
            ] {
                assert_eq!(parsed.txid(), tx.txid());
                assert_eq!(
                    parsed.auth_commitment(&()).unwrap(),
                    parsed_bytes.v7_auth_commitment(&()).unwrap(),
                );
                assert!(parsed.transparent_bundle().is_none());
                let retained = &parsed.uninterpreted_bundles()[&BundleType::TRANSPARENT];
                assert_eq!(retained.effects(), &body.effect_bundles()[0]);
                assert_eq!(retained.auth(), Some(&modified_auth));
                assert!(parsed.into_data().freeze().is_err());
            }
        }
    }
}
