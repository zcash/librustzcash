//! Tests of post-quantum (PQ) inputs and outputs in typed transaction data: reading and
//! writing, the transaction ID and the authorizing data commitment, signature digests,
//! and the refusals that keep PQ entries out of earlier transaction versions.
//!
//! Expected digests are the nodes of the PQ fixtures in
//! `tests/data/zip_0248/zip_0248.rs`; see [`super::fixtures`].

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use blake2b_simd::Params;
use corez::io;
use proptest::{collection, prelude::*};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::{ZatBalance, Zatoshis},
};
use zcash_script::script;

use ::transparent::{
    address::Script,
    bundle::{self as transparent, Bundle, MapAuth, OutPoint, TxIn, TxOut},
    sighash::{SighashType, SignableInput as TransparentInput, TransparentSigningContext},
};

use super::{
    PqParts, PqTxIn, PqTxOut,
    fixtures::{self, Fixture},
    testing::{arb_pq_parts, arb_pq_tx_out},
};
use crate::transaction::{
    Authorized, EffectsOnly, EffectsTransactionError, Transaction, TransactionData, TxVersion,
    V7ConsensusError, V7ValidationError,
    bytes::{OpaqueEffectBundleBytes, TransactionBytes, V7EffectBundleBytes},
    sighash::{PrecomputedSighashData, SignableInput, V7SignatureContext, Zip244Error},
    tests::with_test_transparent_auth,
    zip248::{BundleId, BundleType, BundleVariant, V7DigestError, ValuePoolDeltas},
};

/// The value of the coin that each legacy input of these tests spends.
const LEGACY_COIN_VALUE: Zatoshis = Zatoshis::const_from_u64(1000);

/// The script that locks the coin that each legacy input of these tests spends.
const LEGACY_COIN_SCRIPT: &[u8] = &[0x51];

/// The expiry height of the transactions that these tests build.
const EXPIRY_HEIGHT: u32 = 100;

/// The number of signature digests of the fixtures that
/// `fixture_signature_digests_match_independent_values` compares: `pq-mixed` has one
/// legacy input, two PQ inputs and three binding digests, `pq-only` has two PQ inputs
/// and three binding digests, `pq-outputs` has one legacy input and three binding
/// digests.
const FIXTURE_SIGNATURE_DIGEST_COUNT: usize = 6 + 5 + 4;

fn script(bytes: &[u8]) -> Script {
    Script(script::Code(bytes.to_vec()))
}

fn wire(tx: &TransactionBytes) -> Vec<u8> {
    let mut encoded = Vec::new();
    tx.write(&mut encoded).unwrap();
    encoded
}

fn typed_wire(tx: &Transaction) -> Vec<u8> {
    let mut encoded = Vec::new();
    tx.write(&mut encoded).unwrap();
    encoded
}

/// A legacy transparent bundle with one input and one output.
fn legacy_bundle() -> Bundle<transparent::Authorized, Zatoshis> {
    Bundle {
        vin: vec![TxIn::from_parts(
            OutPoint::new([0x01; 32], 0),
            script(fixtures::LEGACY_SCRIPT_SIG),
            u32::MAX,
        )],
        vout: vec![TxOut::new(Zatoshis::const_from_u64(300), script(&[0x52]))],
        authorization: transparent::Authorized,
    }
}

/// Version `version` data with `legacy` as its transparent bundle and nothing else.
fn data(
    version: TxVersion,
    branch_id: BranchId,
    legacy: Option<Bundle<transparent::Authorized, Zatoshis>>,
    lock_time: u32,
) -> TransactionData<Authorized> {
    TransactionData::from_parts_with_value_pool_deltas(
        version,
        branch_id,
        lock_time,
        BlockHeight::from_u32(EXPIRY_HEIGHT),
        ValuePoolDeltas::empty(),
        legacy,
        None,
        None,
        None,
        None,
        None,
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .unwrap()
}

/// Version 7 data with `legacy` as its transparent bundle and `pq_parts`.
fn v7(
    legacy: Option<Bundle<transparent::Authorized, Zatoshis>>,
    pq_parts: PqParts<transparent::Authorized>,
    lock_time: u32,
) -> TransactionData<Authorized> {
    data(TxVersion::V7, BranchId::Nu8, legacy, lock_time)
        .with_pq_parts(pq_parts)
        .unwrap()
}

/// Returns `data` with `pq_parts` put in through `map_bundles`, which accepts them for
/// every version.
fn with_mapped_pq_parts(
    data: TransactionData<Authorized>,
    pq_parts: PqParts<transparent::Authorized>,
) -> TransactionData<Authorized> {
    data.map_bundles(|b| b, |b| b, |b| b, |_| pq_parts)
}

/// The number of shapes that [`legacy_shape`] gives a legacy transparent bundle.
const LEGACY_SHAPE_COUNT: usize = 4;

/// The legacy transparent bundle of shape `shape`: none, inputs and outputs, outputs
/// only, or inputs only.
fn legacy_shape(shape: usize) -> Option<Bundle<transparent::Authorized, Zatoshis>> {
    match shape {
        0 => None,
        1 => Some(legacy_bundle()),
        2 => Some(Bundle {
            vin: vec![],
            ..legacy_bundle()
        }),
        _ => Some(Bundle {
            vout: vec![],
            ..legacy_bundle()
        }),
    }
}

/// PQ parts with the two PQ inputs and the two PQ outputs of the `pq-mixed` fixture.
fn fixture_pq_parts() -> PqParts<transparent::Authorized> {
    PqParts::from_parts(
        fixtures::typed_pq_inputs(),
        vec![
            fixtures::typed_pq_output(400, 0x11),
            fixtures::typed_pq_output(600, 0x22),
        ],
    )
}

/// The previous outputs of the legacy inputs of `tx`: each spends
/// [`LEGACY_COIN_VALUE`] locked by [`LEGACY_COIN_SCRIPT`].
fn legacy_coins(tx: &TransactionData<Authorized>) -> TransparentSigningContext<Zatoshis> {
    TransparentSigningContext::new(
        tx.transparent_bundle()
            .map_or(&[][..], |bundle| &bundle.vin)
            .iter()
            .map(|input| {
                (
                    input.prevout().clone(),
                    TxOut::new(LEGACY_COIN_VALUE, script(LEGACY_COIN_SCRIPT)),
                )
            })
            .collect(),
    )
}

/// Prepares the signature digests of `tx`, whose PQ inputs spend `pq_coins`.
fn prepare(
    tx: TransactionData<Authorized>,
    pq_coins: &[PqTxOut],
) -> Result<PrecomputedSighashData<Authorized>, Zip244Error<Authorized>> {
    let legacy = legacy_coins(&tx);
    PrecomputedSighashData::new_zip244_with_pq_context(tx, &(), &legacy, pq_coins)
}

/// Returns the `MismatchedPqSpentOutputs` counts of `result`, or `None` for anything
/// else.
fn pq_coin_mismatch<A: crate::transaction::Authorization>(
    result: Result<PrecomputedSighashData<A>, Zip244Error<A>>,
) -> Option<(usize, usize)> {
    match result {
        Err(Zip244Error::Digest(V7DigestError::MismatchedPqSpentOutputs {
            expected,
            supplied,
        })) => Some((expected, supplied)),
        _ => None,
    }
}

/// The digest of every signer of `prepared`: each legacy input, each PQ input, then
/// the binding signature of each shielded pool, with a label for each.
fn signature_digests(prepared: &PrecomputedSighashData<Authorized>) -> Vec<(String, [u8; 32])> {
    let coin_script = script(LEGACY_COIN_SCRIPT);
    let legacy_inputs = prepared
        .tx()
        .transparent_bundle()
        .map_or(0, |bundle| bundle.vin.len());
    let mut digests = Vec::new();
    for index in 0..legacy_inputs {
        let input = TransparentInput::from_parts(
            prepared.tx().transparent_bundle().unwrap(),
            SighashType::ALL,
            index,
            &coin_script,
            &coin_script,
            LEGACY_COIN_VALUE,
        )
        .unwrap();
        digests.push((
            format!("transparent-{index}"),
            V7SignatureContext::Transparent(input),
        ));
    }
    for index in 0..prepared.tx().pq_parts().inputs().len() {
        digests.push((
            format!("pq-input-{index}"),
            V7SignatureContext::PqInput { index },
        ));
    }
    digests.push((
        "sapling-binding".to_string(),
        V7SignatureContext::SaplingBinding,
    ));
    digests.push((
        "orchard-binding".to_string(),
        V7SignatureContext::OrchardBinding,
    ));
    digests.push((
        "ironwood-binding".to_string(),
        V7SignatureContext::IronwoodBinding,
    ));
    digests
        .into_iter()
        .map(|(label, context)| {
            (
                label,
                *prepared
                    .signature_hash(&SignableInput::V7(context))
                    .as_ref(),
            )
        })
        .collect()
}

/// The coins that the PQ inputs of `fixture` spend, in the order of the inputs.
fn fixture_pq_coins(fixture: &Fixture) -> Vec<PqTxOut> {
    fixtures::pq_spent_coins()[..fixture.effects.pq_inputs().len()].to_vec()
}

#[test]
fn fixtures_read_write_and_digest_through_the_typed_layer() {
    for fixture in fixtures::all() {
        let name = fixture.name;
        let bytes = fixture.transaction();
        let encoded = wire(&bytes);

        let tx = Transaction::read(&encoded[..], BranchId::Nu8).unwrap();
        assert_eq!(typed_wire(&tx), encoded, "{name}");
        assert_eq!(
            hex::encode(tx.txid().as_ref()),
            fixture.node("txid"),
            "{name}"
        );
        assert_eq!(
            hex::encode(tx.auth_commitment(&()).unwrap().as_bytes()),
            fixture.node("auth"),
            "{name}"
        );

        // The legacy entries are in the bundle and the PQ entries beside it. Without a
        // legacy entry there is no bundle.
        let effects = &fixture.effects;
        assert_eq!(
            tx.transparent_bundle().is_some(),
            !(effects.inputs().is_empty() && effects.outputs().is_empty()),
            "{name}"
        );
        assert_eq!(
            tx.pq_parts().inputs().len(),
            effects.pq_inputs().len(),
            "{name}"
        );
        assert_eq!(
            tx.pq_parts().outputs().len(),
            effects.pq_outputs().len(),
            "{name}"
        );
        assert_eq!(
            tx.lock_time(),
            if effects.has_inputs() {
                fixtures::LOCK_TIME
            } else {
                0
            },
            "{name}"
        );

        // The same data without authorization has the same transaction ID, from the
        // typed data and from the bytes.
        let from_typed = tx.clone().into_effects().unwrap();
        assert_eq!(from_typed.txid(), tx.txid(), "{name}");
        assert_eq!(
            from_typed.pq_parts(),
            &tx.pq_parts().clone().map_script_sigs(|_| ()),
            "{name}"
        );
        let from_bytes =
            TransactionData::<EffectsOnly>::from_effects_bytes(bytes.clone(), BranchId::Nu8)
                .unwrap();
        assert_eq!(from_bytes.pq_parts(), from_typed.pq_parts(), "{name}");
        let effects_tx = Transaction::from_effects(from_bytes.clone(), &()).unwrap();
        assert_eq!(effects_tx.txid(), tx.txid(), "{name}");
        assert_eq!(effects_tx.pq_parts(), from_bytes.pq_parts(), "{name}");

        // The transaction rules do not cover PQ entries, so the checks refuse them.
        assert_eq!(
            tx.check_v7_consensus_rules(),
            Err(V7ConsensusError::UnsupportedBundles),
            "{name}"
        );
        assert_eq!(
            bytes.validate_v7(),
            Err(V7ValidationError::Consensus(
                V7ConsensusError::UnsupportedBundles
            )),
            "{name}"
        );
    }

    let read = |fixture: Fixture| {
        Transaction::read(&wire(&fixture.transaction())[..], BranchId::Nu8).unwrap()
    };
    let mixed = read(fixtures::mixed());
    assert_eq!(mixed.pq_parts(), &fixture_pq_parts());
    let bundle = mixed.transparent_bundle().unwrap();
    assert_eq!((bundle.vin.len(), bundle.vout.len()), (1, 2));
    assert_eq!(read(fixtures::pq_only()).pq_parts(), &fixture_pq_parts());
    assert_eq!(
        read(fixtures::pq_outputs_only()).pq_parts(),
        &PqParts::from_parts(
            vec![],
            vec![
                fixtures::typed_pq_output(400, 0x55),
                fixtures::typed_pq_output(500, 0x66)
            ]
        )
    );
    assert_eq!(
        read(fixtures::coinbase()).pq_parts(),
        &PqParts::from_parts(vec![], vec![fixtures::typed_pq_output(137_500_000, 0x77)])
    );
}

#[test]
fn fixture_signature_digests_match_independent_values() {
    let mut compared = 0;
    for fixture in [
        fixtures::mixed(),
        fixtures::pq_only(),
        fixtures::pq_outputs_only(),
    ] {
        let name = fixture.name;
        let tx = Transaction::read(&wire(&fixture.transaction())[..], BranchId::Nu8).unwrap();
        let prepared = prepare(tx.into_data(), &fixture_pq_coins(&fixture)).unwrap();
        for (label, digest) in signature_digests(&prepared) {
            assert_eq!(hex::encode(digest), fixture.node(&label), "{name}: {label}");
            compared += 1;
        }
    }
    assert_eq!(compared, FIXTURE_SIGNATURE_DIGEST_COUNT);

    // A coinbase transaction that pays a PQ output spends no coin.
    let coinbase = fixtures::coinbase();
    let tx = Transaction::read(&wire(&coinbase.transaction())[..], BranchId::Nu8).unwrap();
    assert!(prepare(tx.into_data(), &[]).is_ok());
}

#[test]
fn pq_signature_context_is_p1_to_p8_under_the_transparent_bundle_type() {
    // The second PQ input of a transaction that also has a legacy input.
    let fixture = fixtures::mixed();
    let node = |name| hex::decode(fixture.node(name)).unwrap();
    let preimage = [
        // S.1, the sighash variant.
        &[0x00][..],
        // S.2, S.3, S.4 and S.4b.
        &node("txid"),
        &node("amounts"),
        &node("scriptpubkeys"),
        &node("pq-spent-outputs"),
        // S.5 and S.6: the transparent bundle type and variant 0.
        &[0x00, 0x00],
        // P.1: the tag.
        b"ZTxPqSigContext_",
        // P.2: the prevout of the input.
        &[0x03; 32],
        &1u32.to_le_bytes(),
        // P.3 to P.6: the value, format, scheme and commitment of the coin.
        &800i64.to_le_bytes(),
        &[0x00, 0x01],
        &[0x44; 32],
        // P.7: the sequence number of the input.
        &0u32.to_le_bytes(),
        // P.8: the position among the PQ inputs, not counting the legacy input.
        &1u16.to_le_bytes(),
    ]
    .concat();
    assert_eq!(preimage.len(), 231);
    assert_eq!(&preimage[131..147], b"ZTxPqSigContext_");
    assert_eq!(
        preimage[147..183],
        [&[0x03; 32][..], &[1, 0, 0, 0]].concat()
    );
    assert_eq!(preimage[183..191], 800i64.to_le_bytes());
    assert_eq!(preimage[191..193], [0x00, 0x01]);
    assert_eq!(preimage[193..225], [0x44; 32]);
    assert_eq!(preimage[225..229], [0; 4]);
    assert_eq!(preimage[229..231], [1, 0]);
    let expected = Params::new()
        .hash_length(32)
        .personal(b"ZcashSigHash_v7_")
        .hash(&preimage);
    assert_eq!(hex::encode(expected.as_bytes()), fixture.node("pq-input-1"));

    let tx = Transaction::read(&wire(&fixture.transaction())[..], BranchId::Nu8).unwrap();
    let prepared = prepare(tx.into_data(), &fixtures::pq_spent_coins()).unwrap();
    let context = SignableInput::V7(V7SignatureContext::PqInput { index: 1 });
    assert_eq!(
        prepared.signature_hash(&context).as_ref(),
        expected.as_bytes()
    );
    assert_eq!(context.hash_type(), SighashType::ALL.encode());
}

#[test]
fn signature_digests_need_one_coin_for_each_pq_input() {
    let coins = fixtures::pq_spent_coins();
    let with_inputs = || v7(Some(legacy_bundle()), fixture_pq_parts(), 0);
    let amounts = vec![LEGACY_COIN_VALUE];
    let scripts = vec![script(LEGACY_COIN_SCRIPT)];

    assert!(prepare(with_inputs(), &coins).is_ok());
    assert_eq!(pq_coin_mismatch(prepare(with_inputs(), &[])), Some((2, 0)));
    assert_eq!(
        pq_coin_mismatch(prepare(with_inputs(), &coins[..1])),
        Some((2, 1))
    );
    assert_eq!(
        pq_coin_mismatch(prepare(with_inputs(), &[coins[0], coins[1], coins[0]])),
        Some((2, 3))
    );

    // The constructors that take no PQ coins refuse a transaction with a PQ input.
    let legacy = legacy_coins(&with_inputs());
    assert_eq!(
        pq_coin_mismatch(PrecomputedSighashData::new_zip244_with_context(
            with_inputs(),
            &(),
            &legacy
        )),
        Some((2, 0))
    );
    let with_context =
        || with_test_transparent_auth(with_inputs(), amounts.clone(), scripts.clone());
    assert_eq!(
        pq_coin_mismatch(PrecomputedSighashData::new_zip244(with_context(), &())),
        Some((2, 0))
    );
    assert_eq!(
        PrecomputedSighashData::new(with_context(), &()).err(),
        Some(V7DigestError::MismatchedPqSpentOutputs {
            expected: 2,
            supplied: 0
        })
    );

    // PQ outputs spend nothing, so every constructor takes a transaction that has
    // them and no PQ input; a coin is then one too many.
    let outputs_only = || {
        v7(
            Some(legacy_bundle()),
            PqParts::from_parts(vec![], fixture_pq_parts().outputs().to_vec()),
            0,
        )
    };
    assert!(PrecomputedSighashData::new_zip244_with_context(outputs_only(), &(), &legacy).is_ok());
    let with_context =
        || with_test_transparent_auth(outputs_only(), amounts.clone(), scripts.clone());
    assert!(PrecomputedSighashData::new_zip244(with_context(), &()).is_ok());
    assert!(PrecomputedSighashData::new(with_context(), &()).is_ok());
    assert_eq!(
        pq_coin_mismatch(prepare(outputs_only(), &coins[..1])),
        Some((0, 1))
    );

    // An earlier version has no PQ input to spend a coin.
    for (version, branch_id) in [
        (TxVersion::V5, BranchId::Nu5),
        (TxVersion::V6, BranchId::Nu7),
    ] {
        let tx = || data(version, branch_id, Some(legacy_bundle()), 0);
        assert!(prepare(tx(), &[]).is_ok());
        assert_eq!(pq_coin_mismatch(prepare(tx(), &coins[..1])), Some((0, 1)));
    }
    assert!(matches!(
        prepare(
            data(TxVersion::V4, BranchId::Canopy, Some(legacy_bundle()), 0),
            &[]
        ),
        Err(Zip244Error::NotZip244(_))
    ));
}

#[test]
#[should_panic(expected = "PQ input index 2 is out of range for 2 PQ input(s)")]
fn pq_signature_digest_panics_for_an_index_past_the_pq_inputs() {
    let prepared = prepare(
        v7(Some(legacy_bundle()), fixture_pq_parts(), 0),
        &fixtures::pq_spent_coins(),
    )
    .unwrap();
    prepared.signature_hash(&SignableInput::V7(V7SignatureContext::PqInput { index: 2 }));
}

#[test]
#[should_panic(expected = "PQ input index 0 is out of range for 0 PQ input(s)")]
fn pq_signature_digest_panics_without_pq_inputs() {
    // The index is not taken from the legacy inputs.
    let prepared = prepare(v7(Some(legacy_bundle()), PqParts::empty(), 0), &[]).unwrap();
    prepared.signature_hash(&SignableInput::V7(V7SignatureContext::PqInput { index: 0 }));
}

#[test]
fn with_pq_parts_takes_them_for_version_7_only() {
    let tx = v7(None, fixture_pq_parts(), 0);
    assert_eq!(tx.pq_parts(), &fixture_pq_parts());
    assert!(tx.transparent_bundle().is_none());
    // Replacing them with nothing is always possible.
    let emptied = tx.with_pq_parts(PqParts::empty()).unwrap();
    assert!(emptied.pq_parts().is_empty());

    for (version, branch_id) in [
        (TxVersion::V4, BranchId::Canopy),
        (TxVersion::V5, BranchId::Nu5),
        (TxVersion::V6, BranchId::Nu7),
    ] {
        let tx = || data(version, branch_id, Some(legacy_bundle()), 0);
        assert!(tx().with_pq_parts(PqParts::empty()).is_ok(), "{version:?}");
        for pq_parts in [
            fixture_pq_parts(),
            PqParts::from_parts(fixtures::typed_pq_inputs(), vec![]),
            PqParts::from_parts(vec![], vec![fixtures::typed_pq_output(1, 0x11)]),
        ] {
            let error = tx().with_pq_parts(pq_parts).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{version:?}");
            assert!(error.to_string().contains("version 7"), "{error}");
        }
    }
}

#[test]
fn with_pq_parts_follows_the_rules_of_a_typed_transparent_bundle() {
    // A transparent entry of another variant is retained as bytes. PQ parts would be
    // a second transparent entry.
    let other_variant = BundleId::new(BundleType::TRANSPARENT, BundleVariant::from_u64(1));
    let retained = |entry: V7EffectBundleBytes| {
        TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(EXPIRY_HEIGHT),
            ValuePoolDeltas::empty(),
            None,
            None,
            None,
            None,
            None,
            None,
            [(BundleType::TRANSPARENT, entry)].into_iter().collect(),
            BTreeMap::new(),
        )
        .unwrap()
    };
    for entry in [
        V7EffectBundleBytes::Opaque(
            OpaqueEffectBundleBytes::from_parts(other_variant, vec![0xde, 0xad]).unwrap(),
        ),
        V7EffectBundleBytes::Transparent(fixtures::mixed().effects),
    ] {
        let tx = retained(entry);
        assert!(tx.clone().with_pq_parts(PqParts::empty()).is_ok());
        let error = tx.clone().with_pq_parts(fixture_pq_parts()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        // `map_bundles` cannot refuse, so the digest does.
        let key = tx.uninterpreted_effect_bundles()[&BundleType::TRANSPARENT].digest_key();
        assert_eq!(
            with_mapped_pq_parts(tx, fixture_pq_parts())
                .txid_digests(&())
                .unwrap_err(),
            V7DigestError::DuplicateBundleType { key }
        );
    }

    // A transparent value pool delta of another variant belongs to an entry that typed
    // PQ parts are not.
    let mut deltas = ValuePoolDeltas::empty();
    deltas
        .set_zec_value(other_variant, ZatBalance::const_from_i64(-5))
        .unwrap();
    let tx = TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
        TxVersion::V7,
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(EXPIRY_HEIGHT),
        deltas,
        None,
        None,
        None,
        None,
        None,
        None,
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .unwrap();
    assert!(tx.clone().with_pq_parts(PqParts::empty()).is_ok());
    let error = tx.with_pq_parts(fixture_pq_parts()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("variant"), "{error}");
}

#[test]
fn lock_time_applies_with_an_input_of_either_kind() {
    const LOCK_TIME: u32 = 77;
    let inputs_only = PqParts::from_parts(fixtures::typed_pq_inputs(), vec![]);
    let outputs_only = PqParts::from_parts(vec![], fixture_pq_parts().outputs().to_vec());
    let legacy_outputs_only = Bundle {
        vin: vec![],
        ..legacy_bundle()
    };

    assert_eq!(
        v7(None, inputs_only.clone(), LOCK_TIME).lock_time(),
        LOCK_TIME
    );
    assert_eq!(
        v7(Some(legacy_outputs_only.clone()), inputs_only, LOCK_TIME).lock_time(),
        LOCK_TIME
    );
    assert_eq!(
        v7(Some(legacy_bundle()), outputs_only.clone(), LOCK_TIME).lock_time(),
        LOCK_TIME
    );
    assert_eq!(v7(None, outputs_only.clone(), LOCK_TIME).lock_time(), 0);
    assert_eq!(
        v7(Some(legacy_outputs_only), outputs_only, LOCK_TIME).lock_time(),
        0
    );

    // The lock time of a transaction whose only inputs are PQ inputs is written, read
    // back and committed to.
    let digest_of = |lock_time| {
        let tx = v7(None, fixture_pq_parts(), lock_time).freeze().unwrap();
        let read = Transaction::read(&typed_wire(&tx)[..], BranchId::Nu8).unwrap();
        assert_eq!(read.lock_time(), lock_time);
        assert_eq!(read.txid(), tx.txid());
        tx.txid()
    };
    assert_ne!(digest_of(LOCK_TIME), digest_of(LOCK_TIME + 1));
}

#[test]
fn pq_parts_before_version_7_cannot_be_digested_written_or_frozen() {
    let coins = fixtures::pq_spent_coins();
    for (version, branch_id) in [
        (TxVersion::V5, BranchId::Nu5),
        (TxVersion::V6, BranchId::Nu7),
    ] {
        for pq_parts in [
            fixture_pq_parts(),
            PqParts::from_parts(vec![], vec![fixtures::typed_pq_output(1, 0x11)]),
        ] {
            let plain = || data(version, branch_id, Some(legacy_bundle()), 0);
            let mapped = || with_mapped_pq_parts(plain(), pq_parts.clone());
            let tried = plain()
                .try_map_bundles::<Authorized, core::convert::Infallible>(Ok, Ok, Ok, |_| {
                    Ok(pq_parts.clone())
                })
                .unwrap();
            assert_eq!(tried.pq_parts(), &pq_parts);
            assert_eq!(mapped().pq_parts(), &pq_parts);

            // Without the parts, everything below succeeds.
            assert!(plain().txid_digests(&()).is_ok());
            assert!(plain().freeze().is_ok());
            assert!(plain().into_effects().is_ok());
            assert!(prepare(plain(), &[]).is_ok());

            for tx in [mapped(), tried] {
                assert_eq!(
                    tx.txid_digests(&()).unwrap_err(),
                    V7DigestError::EffectsVersionMismatch,
                    "{version:?}"
                );
                let error = tx.clone().freeze().unwrap_err();
                assert!(error.to_string().contains("post-quantum"), "{error}");
                assert!(matches!(
                    tx.clone().into_effects(),
                    Err(EffectsTransactionError::InconsistentData(error))
                        if error.to_string().contains("post-quantum")
                ));
                // With the coins of the PQ inputs, and with none.
                for pq_coins in [&coins[..pq_parts.inputs().len()], &[]] {
                    assert!(matches!(
                        prepare(tx.clone(), pq_coins),
                        Err(Zip244Error::Digest(V7DigestError::EffectsVersionMismatch))
                    ));
                }
            }
        }
    }

    // Version 4 signature digests have no place for PQ entries either.
    let plain = || data(TxVersion::V4, BranchId::Canopy, Some(legacy_bundle()), 0);
    let with_context = |tx| {
        with_test_transparent_auth(
            tx,
            vec![LEGACY_COIN_VALUE],
            vec![script(LEGACY_COIN_SCRIPT)],
        )
    };
    assert!(PrecomputedSighashData::new(with_context(plain()), &()).is_ok());
    assert!(plain().freeze().is_ok());
    for pq_parts in [
        fixture_pq_parts(),
        PqParts::from_parts(vec![], vec![fixtures::typed_pq_output(1, 0x11)]),
    ] {
        let mapped = with_mapped_pq_parts(plain(), pq_parts);
        assert_eq!(
            PrecomputedSighashData::new(with_context(mapped.clone()), &()).err(),
            Some(V7DigestError::EffectsVersionMismatch)
        );
        let error = mapped.freeze().unwrap_err();
        assert!(error.to_string().contains("post-quantum"), "{error}");
    }
}

#[test]
fn a_version_7_transaction_with_pq_parts_is_written_in_its_own_format_only() {
    // No delta and no other bundle: without PQ parts, the version 5 and 6 formats can
    // hold everything that this transaction has.
    let legacy_only = v7(Some(legacy_bundle()), PqParts::empty(), 0)
        .freeze()
        .unwrap();
    assert!(legacy_only.write_v5(Vec::new()).is_ok());
    assert!(legacy_only.write_v6(Vec::new()).is_ok());

    for pq_parts in [
        fixture_pq_parts(),
        PqParts::from_parts(fixtures::typed_pq_inputs(), vec![]),
        PqParts::from_parts(vec![], vec![fixtures::typed_pq_output(1, 0x11)]),
    ] {
        let tx = v7(Some(legacy_bundle()), pq_parts, 0).freeze().unwrap();
        assert!(tx.write_v7(Vec::new()).is_ok());
        assert!(tx.write(Vec::new()).is_ok());
        for error in [
            tx.write_v4(Vec::new()).unwrap_err(),
            tx.write_v5(Vec::new()).unwrap_err(),
            tx.write_v6(Vec::new()).unwrap_err(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("post-quantum"), "{error}");
        }
    }
}

/// A mapper that appends a byte to every input script.
struct AppendOp(u8);

impl MapAuth<transparent::Authorized, transparent::Authorized> for AppendOp {
    fn map_script_sig(&self, script_sig: Script) -> Script {
        let mut bytes = script_sig.0.0;
        bytes.push(self.0);
        Script(script::Code(bytes))
    }

    fn map_authorization(&self, authorization: transparent::Authorized) -> transparent::Authorized {
        authorization
    }
}

#[test]
fn mapping_authorization_maps_pq_input_scripts_with_the_legacy_ones() {
    const APPENDED: u8 = 0x6a;
    let tx = v7(Some(legacy_bundle()), fixture_pq_parts(), 0);
    let mapped = tx
        .clone()
        .map_authorization::<Authorized>(AppendOp(APPENDED), (), ());

    let appended = |script_sig: &Script| {
        let mut bytes = script_sig.0.0.clone();
        bytes.push(APPENDED);
        Script(script::Code(bytes))
    };
    assert_eq!(
        mapped.transparent_bundle().unwrap().vin[0].script_sig(),
        &appended(tx.transparent_bundle().unwrap().vin[0].script_sig())
    );
    assert_eq!(mapped.pq_parts().outputs(), tx.pq_parts().outputs());
    assert_eq!(mapped.pq_parts().inputs().len(), 2);
    for (after, before) in mapped
        .pq_parts()
        .inputs()
        .iter()
        .zip(tx.pq_parts().inputs())
    {
        assert_eq!(after.prevout(), before.prevout());
        assert_eq!(after.sequence(), before.sequence());
        assert_eq!(after.script_sig(), &appended(before.script_sig()));
    }

    // The identity mappings keep them, and so does a clone.
    let identity = tx.clone().map_authorization::<Authorized>((), (), ());
    let bundles = tx
        .clone()
        .map_bundles::<Authorized>(|b| b, |b| b, |b| b, |pq_parts| pq_parts);
    for kept in [identity, bundles, tx.clone()] {
        assert_eq!(kept.pq_parts(), tx.pq_parts());
    }
    assert!(format!("{tx:?}").contains("pq_parts"));
}

#[test]
fn long_pq_lists_and_scripts_round_trip_through_the_typed_layer() {
    // 253 PQ outputs take a three-byte count, and the two input scripts take a
    // three-byte and a five-byte length.
    let inputs = [(0x21, 300usize), (0x22, 70_000)]
        .map(|(txid_byte, script_len)| {
            PqTxIn::from_parts(
                OutPoint::new([txid_byte; 32], 0),
                script(&vec![0x6a; script_len]),
                u32::MAX,
            )
        })
        .to_vec();
    let outputs = (0..253)
        .map(|value| fixtures::typed_pq_output(value, 0x09))
        .collect();
    let tx = v7(None, PqParts::from_parts(inputs, outputs), 9)
        .freeze()
        .unwrap();
    let encoded = typed_wire(&tx);
    let read = Transaction::read(&encoded[..], BranchId::Nu8).unwrap();
    assert_eq!(read.pq_parts(), tx.pq_parts());
    assert_eq!(read.txid(), tx.txid());
    assert_eq!(typed_wire(&read), encoded);

    let bytes = TransactionBytes::read(&encoded[..]).unwrap();
    assert_eq!(bytes.v7_txid(&()).unwrap(), tx.txid());
    assert_eq!(
        bytes.v7_auth_commitment(&()).unwrap(),
        tx.auth_commitment(&()).unwrap()
    );
}

/// Returns `parts` with `byte` appended to the script of the PQ input at `index`.
fn with_longer_script(
    parts: &PqParts<transparent::Authorized>,
    index: usize,
    byte: u8,
) -> PqParts<transparent::Authorized> {
    let mut position = 0;
    parts.clone().map_script_sigs(|script_sig| {
        let mut bytes = script_sig.0.0;
        if position == index {
            bytes.push(byte);
        }
        position += 1;
        Script(script::Code(bytes))
    })
}

/// Returns `coin` with one bit of its encoding flipped, or `None` if that takes its
/// value out of range.
fn with_flipped_bit(coin: &PqTxOut, byte: usize, bit: u8) -> Option<PqTxOut> {
    let mut encoded = coin.to_bytes();
    encoded[byte] ^= 1 << bit;
    PqTxOut::read(&encoded[..]).ok()
}

proptest! {
    #[test]
    fn typed_and_byte_layers_agree_on_transactions_with_pq_parts(
        parts in arb_pq_parts(),
        shape in 0..LEGACY_SHAPE_COUNT,
        lock_time in any::<u32>(),
    ) {
        let legacy = legacy_shape(shape);
        let has_inputs = legacy.as_ref().is_some_and(|bundle| !bundle.vin.is_empty())
            || !parts.inputs().is_empty();
        let tx = v7(legacy, parts.clone(), lock_time).freeze().unwrap();
        prop_assert_eq!(tx.lock_time(), if has_inputs { lock_time } else { 0 });
        let encoded = typed_wire(&tx);

        let bytes = TransactionBytes::read(&encoded[..]).unwrap();
        prop_assert_eq!(bytes.v7_txid(&()).unwrap(), tx.txid());
        prop_assert_eq!(
            bytes.v7_auth_commitment(&()).unwrap(),
            tx.auth_commitment(&()).unwrap()
        );

        let read = Transaction::read(&encoded[..], BranchId::Nu8).unwrap();
        prop_assert_eq!(read.pq_parts(), &parts);
        prop_assert_eq!(read.transparent_bundle(), tx.transparent_bundle());
        prop_assert_eq!(read.lock_time(), tx.lock_time());
        prop_assert_eq!(read.txid(), tx.txid());
        prop_assert_eq!(typed_wire(&read), encoded);
    }

    #[test]
    fn the_transaction_id_ignores_pq_input_scripts_and_the_auth_commitment_does_not(
        parts in arb_pq_parts().prop_filter("a PQ input", |parts| !parts.inputs().is_empty()),
        index in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let index = index.index(parts.inputs().len());
        let tx = v7(Some(legacy_bundle()), parts.clone(), 0).freeze().unwrap();
        let changed = v7(Some(legacy_bundle()), with_longer_script(&parts, index, byte), 0)
            .freeze()
            .unwrap();
        prop_assert_eq!(changed.txid(), tx.txid());
        prop_assert_ne!(
            changed.auth_commitment(&()).unwrap(),
            tx.auth_commitment(&()).unwrap()
        );

        // No signature digest depends on an input script.
        let coins: Vec<_> = parts.inputs().iter().map(|_| fixtures::pq_spent_coins()[0]).collect();
        prop_assert_eq!(
            signature_digests(&prepare(changed.into_data(), &coins).unwrap()),
            signature_digests(&prepare(tx.into_data(), &coins).unwrap())
        );
    }

    #[test]
    fn every_signer_commits_to_each_spent_pq_coin(
        parts in arb_pq_parts().prop_filter("a PQ input", |parts| !parts.inputs().is_empty()),
        coins in collection::vec(arb_pq_tx_out(), 3),
        index in any::<prop::sample::Index>(),
        byte in 0..PqTxOut::SERIALIZED_SIZE,
        bit in 0u8..8,
    ) {
        let coins = &coins[..parts.inputs().len()];
        let index = index.index(coins.len());
        let tx = v7(Some(legacy_bundle()), parts, 0);
        let digests = |coins: &[PqTxOut]| signature_digests(&prepare(tx.clone(), coins).unwrap());
        let base = digests(coins);
        // A legacy input, each PQ input, and three binding signatures.
        prop_assert_eq!(base.len(), 1 + coins.len() + 3);

        let mut changed = Vec::new();
        if let Some(coin) = with_flipped_bit(&coins[index], byte, bit) {
            let mut flipped = coins.to_vec();
            flipped[index] = coin;
            changed.push(flipped);
        }
        if coins.len() > 1 && coins[0] != coins[1] {
            let mut swapped = coins.to_vec();
            swapped.swap(0, 1);
            changed.push(swapped);
        }
        for changed in changed {
            for ((label, before), (_, after)) in base.iter().zip(digests(&changed)) {
                prop_assert_ne!(before, &after, "{}", label);
            }
        }
    }
}
