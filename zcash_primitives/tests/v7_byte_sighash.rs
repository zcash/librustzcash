use core::num::NonZeroU8;

use transparent::{
    address::Script,
    bundle::{OutPoint, TxIn, TxOut, pq},
    sighash::{SighashType, SignableInput as TransparentInput, TransparentSigningContext},
};
use zcash_primitives::transaction::{
    Authorized, EffectsBytesError, EffectsOnly, TransactionData, TxVersion,
    bytes::{
        OpaqueEffectBundleBytes, OrchardSignatureBytes, PqOutputBytes, SaplingSignatureBytes,
        SaplingSpendBytes, SighashInfo, TransactionBodyBytes, TransactionBytes,
        TransparentAuthBytes, TransparentEffectsBytes, TransparentInputAuthBytes,
        TransparentInputEffectingBytes, TransparentOutPointBytes, TransparentOutputBytes,
        TransparentOutputValueBytes, TransparentScriptBytes, V5TransactionBodyBytes,
        V6TransactionBodyBytes, V7AuthBundleBytes, V7EffectBundleBytes, V7OrchardAuthBytes,
        V7OrchardBundleBytes, V7SaplingAuthBytes, V7SaplingBundleBytes, V7TransactionBodyBytes,
        ValuePoolDeltaBytes,
    },
    components::GROTH_PROOF_SIZE,
    sighash::{
        PrecomputedSighashData, SighashError, SignableInput, V7SignatureContext,
        V7SignatureSelector,
    },
    zip248::{BundleId, BundleType, BundleVariant, SuppliedBundleDigests, V7DigestError},
};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, BranchId},
    value::Zatoshis,
};

#[path = "../src/transaction/tests/data/zip_0248/zip_0248.rs"]
mod vectors;

#[allow(dead_code)]
#[path = "../src/transaction/tests/data/zip_0248/zakura_pq/zip_0248_pq.rs"]
mod pq_vectors;

/// Transparent inputs in the pinned `signature-mixed` fixture.
const OUTPOINTS: [([u8; 32], u32); 2] = [([0x11; 32], 3), ([0x22; 32], 0)];
/// Transparent input sequences in the pinned fixture.
const SEQUENCES: [u32; 2] = [0x0102_0304, u32::MAX];
/// Values of the previous outputs in the pinned fixture.
const AMOUNTS: [Zatoshis; 2] = [
    Zatoshis::const_from_u64(1_000),
    Zatoshis::const_from_u64(2_000),
];
/// One selector for each kind of shielded signature.
const SHIELDED_SELECTORS: [(V7SignatureSelector, BundleType); 6] = [
    (
        V7SignatureSelector::SaplingSpend { index: 0 },
        BundleType::SAPLING,
    ),
    (V7SignatureSelector::SaplingBinding, BundleType::SAPLING),
    (
        V7SignatureSelector::OrchardAction { index: 0 },
        BundleType::ORCHARD,
    ),
    (V7SignatureSelector::OrchardBinding, BundleType::ORCHARD),
    (
        V7SignatureSelector::IronwoodAction { index: 0 },
        BundleType::IRONWOOD,
    ),
    (V7SignatureSelector::IronwoodBinding, BundleType::IRONWOOD),
];

fn scripts() -> [Script; 2] {
    let mut second = vec![0x76, 0xa9, 0x14];
    second.extend_from_slice(&[0xab; 22]);
    [
        TransparentScriptBytes::from_bytes(vec![0x51, 0x52, 0x53]).into(),
        TransparentScriptBytes::from_bytes(second).into(),
    ]
}

fn signing_context() -> TransparentSigningContext<Zatoshis> {
    TransparentSigningContext::new(previous_outputs(), vec![])
}

fn previous_outputs() -> Vec<(OutPoint, TxOut<Zatoshis>)> {
    scripts()
        .into_iter()
        .enumerate()
        .map(|(index, script)| {
            (
                OutPoint::new(OUTPOINTS[index].0, OUTPOINTS[index].1),
                TxOut::new(AMOUNTS[index], script),
            )
        })
        .collect()
}

fn transparent_effects() -> V7EffectBundleBytes {
    V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
        OUTPOINTS
            .iter()
            .zip(SEQUENCES)
            .map(|((hash, index), sequence)| {
                TransparentInputEffectingBytes::from_parts(
                    TransparentOutPointBytes::from_parts(TxId::from_bytes(*hash), *index),
                    sequence,
                )
            })
            .collect(),
        vec![TransparentOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(2_500),
            TransparentScriptBytes::default(),
        )],
        vec![],
        vec![],
        0,
    ))
}

fn transparent_auth(info: [Vec<u8>; 2]) -> V7AuthBundleBytes {
    V7AuthBundleBytes::Transparent(TransparentAuthBytes::from_parts(
        info.into_iter().map(input_auth).collect(),
        vec![],
    ))
}

/// Builds the `sighashInfo` value whose encoding is `raw`.
///
/// `raw` is `[0]` for sighash variant 0, or a nonzero variant byte followed by
/// associated data.
fn sighash_info(raw: &[u8]) -> SighashInfo {
    match raw {
        [0] => SighashInfo::V0,
        [variant, associated_data @ ..] => SighashInfo::Unrecognized {
            variant: NonZeroU8::new(*variant)
                .expect("a test sighashInfo with associated data has a nonzero variant"),
            associated_data: associated_data.to_vec(),
        },
        [] => panic!("a test sighashInfo has a variant byte"),
    }
}

fn input_auth(info: Vec<u8>) -> TransparentInputAuthBytes {
    TransparentInputAuthBytes::from_parts(sighash_info(&info), TransparentScriptBytes::default())
}

fn transaction(
    branch_id: u32,
    effects: Vec<V7EffectBundleBytes>,
    auth: Vec<V7AuthBundleBytes>,
) -> TransactionBytes {
    TransactionBytes::from_v7_parts(
        branch_id,
        BlockHeight::from(100u32),
        V7TransactionBodyBytes::from_parts(vec![], effects, auth).unwrap(),
    )
    .unwrap()
}

fn mixed_fixture() -> TransactionBytes {
    let mut effects = vec![transparent_effects()];
    for line in include_str!("../src/transaction/tests/data/zip_0248/signature_effects.txt").lines()
    {
        let (name, payload) = line.split_once('=').unwrap();
        let payload = hex::decode(payload).unwrap();
        effects.push(match name {
            "sapling" => {
                V7EffectBundleBytes::Sapling(V7SaplingBundleBytes::read(&payload).unwrap())
            }
            "orchard" => {
                V7EffectBundleBytes::Orchard(V7OrchardBundleBytes::read(&payload).unwrap())
            }
            "ironwood" => {
                V7EffectBundleBytes::Ironwood(V7OrchardBundleBytes::read(&payload).unwrap())
            }
            _ => panic!("unexpected fixture bundle"),
        });
    }
    TransactionBytes::from_v7_parts(
        BranchId::Nu8.into(),
        BlockHeight::from(100u32),
        V7TransactionBodyBytes::from_parts(
            vec![
                ValuePoolDeltaBytes::from_parts(
                    BundleType::TRANSPARENT,
                    BundleVariant::DEFAULT,
                    -3_000,
                )
                .unwrap(),
                ValuePoolDeltaBytes::from_parts(BundleType::FEE, BundleVariant::DEFAULT, -500)
                    .unwrap(),
            ],
            effects,
            vec![],
        )
        .unwrap(),
    )
    .unwrap()
}

fn expected(name: &str) -> [u8; 32] {
    vectors::TEST_VECTORS
        .iter()
        .find(|vector| vector.name == name)
        .expect("named ZIP 248 fixture")
        .digest
}

#[test]
fn owned_cache_matches_pinned_vectors_and_typed_transparent_api() {
    let cache = {
        let bytes = mixed_fixture();
        let context = signing_context();
        bytes.precompute_v7_sighash(&(), &context).unwrap()
    };
    // Neither the byte transaction nor the previous-output context is alive here.
    let selectors = [
        (
            "transparent-0",
            V7SignatureSelector::Transparent { index: 0 },
        ),
        (
            "transparent-1",
            V7SignatureSelector::Transparent { index: 1 },
        ),
        (
            "sapling-spend-0",
            V7SignatureSelector::SaplingSpend { index: 0 },
        ),
        (
            "sapling-spend-1",
            V7SignatureSelector::SaplingSpend { index: 1 },
        ),
        ("sapling-binding", V7SignatureSelector::SaplingBinding),
        (
            "orchard-action-0",
            V7SignatureSelector::OrchardAction { index: 0 },
        ),
        (
            "orchard-action-1",
            V7SignatureSelector::OrchardAction { index: 1 },
        ),
        ("orchard-binding", V7SignatureSelector::OrchardBinding),
        (
            "ironwood-action-0",
            V7SignatureSelector::IronwoodAction { index: 0 },
        ),
        (
            "ironwood-action-1",
            V7SignatureSelector::IronwoodAction { index: 1 },
        ),
        ("ironwood-binding", V7SignatureSelector::IronwoodBinding),
    ];
    let typed =
        TransactionData::<EffectsOnly>::from_effects_bytes(mixed_fixture(), BranchId::Nu8).unwrap();
    let typed =
        PrecomputedSighashData::new_zip244_with_context(typed, &(), &signing_context()).unwrap();
    for (index, script) in scripts().iter().enumerate() {
        let input = TransparentInput::from_inputs(
            typed.tx().transparent_bundle().unwrap().vin(),
            SighashType::ALL,
            index,
            script,
            script,
            AMOUNTS[index],
        )
        .unwrap();
        assert_eq!(
            cache
                .signature_hash(&V7SignatureSelector::Transparent { index })
                .unwrap()
                .as_ref(),
            typed
                .signature_hash(&SignableInput::V7(V7SignatureContext::Transparent(input)))
                .unwrap()
                .as_ref(),
        );
    }
    for (name, selector) in selectors {
        assert_eq!(
            cache.signature_hash(&selector).unwrap().as_ref(),
            &expected(&format!("signature-mixed.{name}")),
            "{name}",
        );
    }
}

#[test]
fn unknown_branch_id_can_be_hashed_without_typed_conversion() {
    let unknown_branch = 0xdead_beef;
    assert!(BranchId::try_from(unknown_branch).is_err());
    let bytes = transaction(unknown_branch, vec![transparent_effects()], vec![]);
    assert!(matches!(
        TransactionData::<EffectsOnly>::from_effects_bytes(bytes.clone(), BranchId::Nu8),
        Err(EffectsBytesError::UnrecognizedBranchId { branch_id }) if branch_id == unknown_branch
    ));
    let context = signing_context();
    let unknown = bytes.precompute_v7_sighash(&(), &context).unwrap();
    let known = transaction(BranchId::Nu8.into(), vec![transparent_effects()], vec![])
        .precompute_v7_sighash(&(), &context)
        .unwrap();
    let selector = V7SignatureSelector::Transparent { index: 0 };
    assert_ne!(unknown.txid(), known.txid());
    assert_ne!(
        unknown.signature_hash(&selector).unwrap().as_ref(),
        known.signature_hash(&selector).unwrap().as_ref(),
    );
}

/// A structurally valid spend whose curve-point encodings are invalid.
fn undecodable_sapling_effects(nullifier: [u8; 32]) -> V7EffectBundleBytes {
    V7EffectBundleBytes::Sapling(V7SaplingBundleBytes::from_parts(
        vec![SaplingSpendBytes::from_parts(
            [0xff; 32], nullifier, [0xff; 32],
        )],
        vec![],
    ))
}

fn sapling_auth(spend_info: Vec<u8>, binding_info: Vec<u8>) -> V7AuthBundleBytes {
    let signature = |info: Vec<u8>| SaplingSignatureBytes::from_parts(sighash_info(&info), [0; 64]);
    V7AuthBundleBytes::Sapling(V7SaplingAuthBytes::from_parts(
        Some([0; 32]),
        vec![[0; GROTH_PROOF_SIZE]],
        vec![signature(spend_info)],
        vec![],
        Some(signature(binding_info)),
    ))
}

#[test]
fn invalid_shielded_points_are_hashed_without_decoding() {
    let make_bytes = |nullifier| {
        transaction(
            BranchId::Nu8.into(),
            vec![undecodable_sapling_effects(nullifier)],
            vec![],
        )
    };
    let bytes = make_bytes([0; 32]);
    assert!(matches!(
        TransactionData::<EffectsOnly>::from_effects_bytes(bytes.clone(), BranchId::Nu8),
        Err(EffectsBytesError::Conversion(_))
    ));
    let context = TransparentSigningContext::new(vec![], vec![]);
    let original = bytes.precompute_v7_sighash(&(), &context).unwrap();
    let changed = make_bytes([1; 32])
        .precompute_v7_sighash(&(), &context)
        .unwrap();
    for selector in [
        V7SignatureSelector::SaplingSpend { index: 0 },
        V7SignatureSelector::SaplingBinding,
    ] {
        assert_ne!(
            original.signature_hash(&selector).unwrap().as_ref(),
            changed.signature_hash(&selector).unwrap().as_ref(),
        );
    }
}

#[test]
fn transparent_sighash_info_is_checked_only_for_selected_input() {
    let make_cache = |auth| {
        transaction(BranchId::Nu8.into(), vec![transparent_effects()], auth)
            .precompute_v7_sighash(&(), &signing_context())
            .unwrap()
    };
    let absent = make_cache(vec![]);
    let present = make_cache(vec![transparent_auth([vec![0], vec![0]])]);
    for index in 0..AMOUNTS.len() {
        let selector = V7SignatureSelector::Transparent { index };
        assert_eq!(
            absent.signature_hash(&selector).unwrap().as_ref(),
            present.signature_hash(&selector).unwrap().as_ref(),
        );
    }
    for unsupported in [vec![1], vec![2, 0xAA]] {
        let cache = make_cache(vec![transparent_auth([vec![0], unsupported])]);
        assert_eq!(
            cache
                .signature_hash(&V7SignatureSelector::Transparent { index: 0 })
                .unwrap()
                .as_ref(),
            absent
                .signature_hash(&V7SignatureSelector::Transparent { index: 0 })
                .unwrap()
                .as_ref(),
        );
        assert_eq!(
            cache
                .signature_hash(&V7SignatureSelector::Transparent { index: 1 })
                .unwrap_err(),
            SighashError::UnsupportedV7SighashInfo(BundleId::new(
                BundleType::TRANSPARENT,
                BundleVariant::DEFAULT,
            )),
        );
    }
}

#[test]
fn pq_only_bundle_uses_pq_indices_and_has_no_legacy_indices() {
    let vector = pq_vectors::TEST_VECTORS
        .iter()
        .find(|vector| vector.name == "PQ_ONLY")
        .unwrap();
    let bytes = TransactionBytes::read(vector.tx).unwrap();
    let transparent = bytes.body().as_v7().unwrap().transparent().unwrap();
    assert!(transparent.inputs().is_empty());
    let pq_count = transparent.pq_inputs().len();
    assert_eq!(pq_count, vector.pq_spent_outputs.len());
    assert_eq!(pq_count, vector.signature_digests.len());
    let context = TransparentSigningContext::new(
        vec![],
        transparent
            .pq_inputs()
            .iter()
            .zip(vector.pq_spent_outputs)
            .map(|(input, coin)| {
                (
                    (*input.prevout()).into(),
                    PqOutputBytes::read(&coin[..]).unwrap().try_into().unwrap(),
                )
            })
            .collect(),
    );
    let cache = bytes.precompute_v7_sighash(&(), &context).unwrap();
    assert_eq!(cache.txid().as_ref(), &vector.txid);
    for (index, expected) in vector.signature_digests.iter().enumerate() {
        assert_eq!(
            cache
                .signature_hash(&V7SignatureSelector::Pq { index })
                .unwrap()
                .as_ref(),
            expected,
        );
    }
    for (selector, count) in [
        (V7SignatureSelector::Transparent { index: 0 }, 0),
        (V7SignatureSelector::Pq { index: pq_count }, pq_count),
    ] {
        assert_eq!(
            cache.signature_hash(&selector).unwrap_err(),
            SighashError::IndexOutOfRange {
                bundle_type: BundleType::TRANSPARENT,
                index: count,
                count,
            },
        );
    }
}

#[test]
fn legacy_and_pq_lists_have_independent_bounds_and_authorization() {
    let V7EffectBundleBytes::Transparent(legacy) = transparent_effects() else {
        unreachable!()
    };
    let pq_prevout = OutPoint::new([0x33; 32], 1);
    let pq_coin = pq::Output::new(
        Zatoshis::const_from_u64(3_000),
        pq::Scheme::BONSAI,
        pq::Commitment::from_bytes([0x44; pq::COMMITMENT_BYTES]),
    );
    let transparent = V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
        legacy.inputs().to_vec(),
        legacy.outputs().to_vec(),
        vec![TransparentInputEffectingBytes::from_parts(
            (&pq_prevout).into(),
            u32::MAX,
        )],
        vec![],
        legacy.lock_time(),
    ));
    let fixture = mixed_fixture();
    let sapling = fixture.body().as_v7().unwrap().sapling().unwrap();
    let effects = vec![transparent, V7EffectBundleBytes::Sapling(sapling.clone())];
    let context = TransparentSigningContext::new(previous_outputs(), vec![(pq_prevout, pq_coin)]);
    let make_cache = |auth| {
        transaction(BranchId::Nu8.into(), effects.clone(), auth)
            .precompute_v7_sighash(&(), &context)
            .unwrap()
    };
    let absent = make_cache(vec![]);
    let selectors = [
        V7SignatureSelector::Transparent { index: 0 },
        V7SignatureSelector::Transparent { index: 1 },
        V7SignatureSelector::Pq { index: 0 },
        V7SignatureSelector::SaplingSpend { index: 0 },
        V7SignatureSelector::SaplingBinding,
    ];
    for unsupported in [None, Some(0), Some(1), Some(2)] {
        let auth = |position| input_auth(vec![u8::from(unsupported == Some(position))]);
        let cache = make_cache(vec![V7AuthBundleBytes::Transparent(
            TransparentAuthBytes::from_parts(vec![auth(0), auth(1)], vec![auth(2)]),
        )]);
        for (position, selector) in selectors.iter().enumerate() {
            let result = cache.signature_hash(selector);
            if unsupported == Some(position) {
                assert_eq!(
                    result.unwrap_err(),
                    SighashError::UnsupportedV7SighashInfo(BundleId::new(
                        BundleType::TRANSPARENT,
                        BundleVariant::DEFAULT,
                    )),
                    "{selector:?}",
                );
            } else {
                assert_eq!(
                    result.unwrap().as_ref(),
                    absent.signature_hash(selector).unwrap().as_ref(),
                    "{selector:?}",
                );
            }
        }
        for (selector, count) in [
            (V7SignatureSelector::Transparent { index: 2 }, 2),
            (V7SignatureSelector::Pq { index: 1 }, 1),
        ] {
            assert_eq!(
                cache.signature_hash(&selector).unwrap_err(),
                SighashError::IndexOutOfRange {
                    bundle_type: BundleType::TRANSPARENT,
                    index: count,
                    count,
                },
            );
        }
    }
}

#[test]
fn shielded_signatures_use_empty_input_commitments_with_or_without_transparent_outputs() {
    let fixture = mixed_fixture();
    let body = fixture.body().as_v7().unwrap();
    let sapling = V7EffectBundleBytes::Sapling(body.sapling().unwrap().clone());
    let output_only = V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
        vec![],
        body.transparent().unwrap().outputs().to_vec(),
        vec![],
        vec![],
        0,
    ));
    let context = TransparentSigningContext::new(vec![], vec![]);
    let make_cache = |effects| {
        transaction(BranchId::Nu8.into(), effects, vec![])
            .precompute_v7_sighash(&(), &context)
            .unwrap()
    };
    let absent = make_cache(vec![sapling.clone()]);
    let output_only = make_cache(vec![output_only, sapling]);
    assert_ne!(absent.txid(), output_only.txid());

    // ZIP 248 §S.1–S.7: an empty-list commitment is a personalized hash of
    // empty bytes, and the Sapling binding context has no trailing index.
    let hasher = |personal| {
        blake2b_simd::Params::new()
            .hash_length(32)
            .personal(personal)
            .to_state()
    };
    for cache in [absent, output_only] {
        let mut hash = hasher(b"ZcashSigHash_v7_");
        hash.update(&[0]); // Variant 0 sighash.
        hash.update(cache.txid().as_ref());
        for personal in [
            b"ZTxTrAmountsHash",
            b"ZTxTrScriptsHash",
            b"ZTxPqSpentOutHsh",
        ] {
            hash.update(hasher(personal).finalize().as_bytes());
        }
        hash.update(&[2, 0]); // Sapling bundle type and default bundle variant.
        assert_eq!(
            cache
                .signature_hash(&V7SignatureSelector::SaplingBinding)
                .unwrap()
                .as_ref(),
            hash.finalize().as_bytes(),
        );
    }
}

#[test]
fn shielded_sighash_info_is_checked_only_for_selected_signature() {
    let make_cache = |auth| {
        transaction(
            BranchId::Nu8.into(),
            vec![undecodable_sapling_effects([0; 32])],
            auth,
        )
        .precompute_v7_sighash(&(), &TransparentSigningContext::new(vec![], vec![]))
        .unwrap()
    };
    let absent = make_cache(vec![]);
    let present = make_cache(vec![sapling_auth(vec![0], vec![0])]);
    let spend = V7SignatureSelector::SaplingSpend { index: 0 };
    let binding = V7SignatureSelector::SaplingBinding;
    for selector in [spend, binding] {
        assert_eq!(
            absent.signature_hash(&selector).unwrap().as_ref(),
            present.signature_hash(&selector).unwrap().as_ref(),
        );
    }
    for unsupported in [vec![1], vec![2, 0xAA]] {
        for (spend_info, binding_info, supported, rejected) in [
            (vec![0], unsupported.clone(), spend, binding),
            (unsupported, vec![0], binding, spend),
        ] {
            let cache = make_cache(vec![sapling_auth(spend_info, binding_info)]);
            assert_eq!(
                cache.signature_hash(&supported).unwrap().as_ref(),
                absent.signature_hash(&supported).unwrap().as_ref(),
            );
            assert_eq!(
                cache.signature_hash(&rejected).unwrap_err(),
                SighashError::UnsupportedV7SighashInfo(BundleId::new(
                    BundleType::SAPLING,
                    BundleVariant::DEFAULT,
                )),
            );
        }
    }
}

#[test]
fn unrelated_opaque_effects_use_provider_and_commit_to_supplied_digest() {
    let key = BundleId::new(BundleType::new(100).unwrap(), BundleVariant::DEFAULT);
    let bytes = transaction(
        BranchId::Nu8.into(),
        vec![
            undecodable_sapling_effects([0; 32]),
            V7EffectBundleBytes::Opaque(OpaqueEffectBundleBytes::from_parts(key, vec![1]).unwrap()),
        ],
        vec![],
    );
    let context = TransparentSigningContext::new(vec![], vec![]);
    assert!(matches!(
        bytes.precompute_v7_sighash(&(), &context),
        Err(V7DigestError::MissingEffectsDigest { key: actual }) if actual == key
    ));
    let sign = |payload: &[u8]| {
        let mut provider = SuppliedBundleDigests::new();
        provider
            .insert_effects(
                key,
                blake2b_simd::Params::new().hash_length(32).hash(payload),
            )
            .unwrap();
        let cache = bytes.precompute_v7_sighash(&provider, &context).unwrap();
        *cache
            .signature_hash(&V7SignatureSelector::SaplingBinding)
            .unwrap()
            .as_ref()
    };
    assert_ne!(sign(b"first"), sign(b"other"));
}

#[test]
fn opaque_transparent_effects_block_all_selectors_but_not_the_txid() {
    let key = BundleId::new(BundleType::TRANSPARENT, BundleVariant::new(1).unwrap());
    let mut provider = SuppliedBundleDigests::new();
    provider
        .insert_effects(
            key,
            blake2b_simd::Params::new().hash_length(32).hash(b"opaque"),
        )
        .unwrap();
    let fixture = mixed_fixture();
    let body = fixture.body().as_v7().unwrap();
    let shielded = [
        V7EffectBundleBytes::Sapling(body.sapling().unwrap().clone()),
        V7EffectBundleBytes::Orchard(body.orchard().unwrap().clone()),
        V7EffectBundleBytes::Ironwood(body.ironwood().unwrap().clone()),
    ];
    let selectors = [
        V7SignatureSelector::Transparent { index: 0 },
        V7SignatureSelector::Pq { index: 0 },
    ]
    .into_iter()
    .chain(SHIELDED_SELECTORS.map(|(selector, _)| selector));
    for shielded in [&[][..], &shielded[..]] {
        let mut effects = vec![V7EffectBundleBytes::Opaque(
            OpaqueEffectBundleBytes::from_parts(key, vec![1]).unwrap(),
        )];
        effects.extend_from_slice(shielded);
        let bytes = transaction(BranchId::Nu8.into(), effects, vec![]);
        let cache = bytes
            .precompute_v7_sighash(&provider, &TransparentSigningContext::new(vec![], vec![]))
            .unwrap();
        assert_eq!(cache.txid(), &bytes.v7_txid(&provider).unwrap());
        for selector in selectors.clone() {
            assert_eq!(
                cache.signature_hash(&selector).unwrap_err(),
                SighashError::RetainedTransparentInputs,
                "{selector:?}; shielded bundle count: {}",
                shielded.len(),
            );
        }
    }
}

#[test]
fn previous_output_context_must_match_input_count_and_order() {
    let bytes = transaction(BranchId::Nu8.into(), vec![transparent_effects()], vec![]);
    let mut missing = previous_outputs();
    missing.pop();
    let mut extra = previous_outputs();
    extra.push(extra[0].clone());
    for outputs in [missing, extra] {
        let count = outputs.len();
        assert_eq!(
            bytes
                .precompute_v7_sighash(&(), &TransparentSigningContext::new(outputs, vec![]))
                .unwrap_err(),
            V7DigestError::MissingTransparentInputContext {
                expected: OUTPOINTS.len(),
                amounts: count,
                scripts: count,
            },
        );
    }
    let mut reordered = previous_outputs();
    reordered.reverse();
    assert_eq!(
        bytes
            .precompute_v7_sighash(&(), &TransparentSigningContext::new(reordered, vec![]))
            .unwrap_err(),
        V7DigestError::MismatchedTransparentInputContext { index: 0 },
    );
    assert_eq!(
        transaction(BranchId::Nu8.into(), vec![], vec![])
            .precompute_v7_sighash(&(), &signing_context())
            .unwrap_err(),
        V7DigestError::MissingTransparentInputContext {
            expected: 0,
            amounts: AMOUNTS.len(),
            scripts: AMOUNTS.len(),
        },
    );
}

#[test]
fn byte_selector_rejects_absent_bundles_and_out_of_range_indices() {
    let cache = transaction(BranchId::Nu8.into(), vec![transparent_effects()], vec![])
        .precompute_v7_sighash(&(), &signing_context())
        .unwrap();
    for (selector, bundle_type) in SHIELDED_SELECTORS {
        assert_eq!(
            cache.signature_hash(&selector).unwrap_err(),
            SighashError::MissingBundle(bundle_type),
        );
    }
    assert_eq!(
        cache
            .signature_hash(&V7SignatureSelector::Transparent {
                index: OUTPOINTS.len()
            })
            .unwrap_err(),
        SighashError::IndexOutOfRange {
            bundle_type: BundleType::TRANSPARENT,
            index: OUTPOINTS.len(),
            count: OUTPOINTS.len(),
        },
    );
}

#[test]
fn byte_precomputation_rejects_v5_and_v6() {
    for (version, body) in [
        (
            TxVersion::V5,
            TransactionBodyBytes::V5(V5TransactionBodyBytes::from_parts(
                Default::default(),
                None,
                None,
            )),
        ),
        (
            TxVersion::V6,
            TransactionBodyBytes::V6(V6TransactionBodyBytes::from_parts(
                Default::default(),
                None,
                None,
                None,
            )),
        ),
    ] {
        let bytes = TransactionBytes::from_parts(
            version,
            Some(BranchId::Nu8.into()),
            0,
            BlockHeight::from(0u32),
            body,
        )
        .unwrap();
        assert_eq!(
            bytes
                .precompute_v7_sighash(&(), &TransparentSigningContext::new(vec![], vec![]))
                .unwrap_err(),
            V7DigestError::NotV7,
        );
    }
}

#[test]
fn orchard_and_ironwood_check_only_selected_signature_info() {
    let TransactionBodyBytes::V7(body) = mixed_fixture().into_body() else {
        unreachable!()
    };
    for (bundle_type, effects, selectors) in [
        (
            BundleType::ORCHARD,
            V7EffectBundleBytes::Orchard(body.orchard().unwrap().clone()),
            [
                V7SignatureSelector::OrchardAction { index: 0 },
                V7SignatureSelector::OrchardAction { index: 1 },
                V7SignatureSelector::OrchardBinding,
            ],
        ),
        (
            BundleType::IRONWOOD,
            V7EffectBundleBytes::Ironwood(body.ironwood().unwrap().clone()),
            [
                V7SignatureSelector::IronwoodAction { index: 0 },
                V7SignatureSelector::IronwoodAction { index: 1 },
                V7SignatureSelector::IronwoodBinding,
            ],
        ),
    ] {
        let make_cache = |auth| {
            transaction(BranchId::Nu8.into(), vec![effects.clone()], auth)
                .precompute_v7_sighash(&(), &TransparentSigningContext::new(vec![], vec![]))
                .unwrap()
        };
        let absent = make_cache(vec![]);
        for info in [vec![0], vec![1], vec![2, 0xAA]] {
            for selected in 0..selectors.len() {
                let mut signatures: Vec<_> = selectors
                    .iter()
                    .enumerate()
                    .map(|(index, _)| {
                        OrchardSignatureBytes::from_parts(
                            sighash_info(if index == selected { &info } else { &[0] }),
                            [0; 64],
                        )
                    })
                    .collect();
                let binding = signatures.pop().unwrap();
                let auth = V7OrchardAuthBytes::from_parts(
                    Some([0; 32]),
                    vec![0; orchard::Proof::expected_proof_size(signatures.len())],
                    signatures,
                    Some(binding),
                );
                let auth = if bundle_type == BundleType::ORCHARD {
                    V7AuthBundleBytes::Orchard(auth)
                } else {
                    V7AuthBundleBytes::Ironwood(auth)
                };
                let cache = make_cache(vec![auth]);
                for (index, selector) in selectors.iter().enumerate() {
                    if index == selected && info != [0] {
                        assert_eq!(
                            cache.signature_hash(selector).unwrap_err(),
                            SighashError::UnsupportedV7SighashInfo(BundleId::new(
                                bundle_type,
                                BundleVariant::DEFAULT,
                            )),
                        );
                    } else {
                        assert_eq!(
                            cache.signature_hash(selector).unwrap().as_ref(),
                            absent.signature_hash(selector).unwrap().as_ref(),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn typed_retained_transparent_adapter_checks_selected_signature_info() {
    let auth = transparent_auth([vec![0], vec![1]]);
    let bytes = transaction(
        BranchId::Nu8.into(),
        vec![transparent_effects()],
        vec![auth.clone()],
    );
    let effects =
        TransactionData::<EffectsOnly>::from_effects_bytes(bytes.clone(), BranchId::Nu8).unwrap();
    let retained = TransactionData::<Authorized>::from_bytes(bytes.clone(), BranchId::Nu8).unwrap();
    assert!(retained.transparent_bundle().is_none());
    let bundle = &retained.uninterpreted_bundles()[&BundleType::TRANSPARENT];
    assert_eq!(bundle.effects(), &transparent_effects());
    assert_eq!(bundle.auth(), Some(&auth));

    let context = signing_context();
    let typed = PrecomputedSighashData::new_zip244_with_context(retained, &(), &context).unwrap();
    let byte_cache = bytes.precompute_v7_sighash(&(), &context).unwrap();
    let vin = effects.transparent_bundle().unwrap().vin();
    let scripts = scripts();
    for (index, script) in scripts.iter().enumerate() {
        let input = TransparentInput::from_inputs(
            vin,
            SighashType::ALL,
            index,
            script,
            script,
            AMOUNTS[index],
        )
        .unwrap();
        let result =
            typed.signature_hash(&SignableInput::V7(V7SignatureContext::Transparent(input)));
        if index == 0 {
            assert_eq!(
                result.unwrap().as_ref(),
                byte_cache
                    .signature_hash(&V7SignatureSelector::Transparent { index })
                    .unwrap()
                    .as_ref(),
            );
        } else {
            assert_eq!(
                result.unwrap_err(),
                SighashError::UnsupportedV7SighashInfo(BundleId::new(
                    BundleType::TRANSPARENT,
                    BundleVariant::DEFAULT,
                )),
            );
        }
    }

    // For the unsupported input, validate the requested signing context before
    // checking the authorization's sighashInfo.
    let index = 1;
    let script = &scripts[index];
    let value = AMOUNTS[index];
    let prevout = vin[index].prevout();
    let sequence = vin[index].sequence();
    let sign = |inputs: &[TxIn<_>], hash_type, script_pubkey, value| {
        let input =
            TransparentInput::from_inputs(inputs, hash_type, index, script, script_pubkey, value)
                .unwrap();
        typed
            .signature_hash(&SignableInput::V7(V7SignatureContext::Transparent(input)))
            .unwrap_err()
    };
    for (kind, script_pubkey, value) in [
        ("value", script, Zatoshis::ZERO),
        ("scriptPubKey", &scripts[0], value),
    ] {
        assert_eq!(
            sign(vin, SighashType::ALL, script_pubkey, value),
            SighashError::TransparentInputMismatch { index },
            "{kind}",
        );
    }
    for (kind, prevout, sequence) in [
        ("prevout", vin[0].prevout(), sequence),
        ("sequence", prevout, vin[0].sequence()),
    ] {
        let mut wrong_vin = vin.to_vec();
        wrong_vin[index] = TxIn::from_parts(prevout.clone(), (), sequence);
        assert_eq!(
            sign(&wrong_vin, SighashType::ALL, script, value),
            SighashError::TransparentInputMismatch { index },
            "{kind}",
        );
    }
    assert_eq!(
        sign(vin, SighashType::NONE, script, value),
        SighashError::UnsupportedV7SighashType(SighashType::NONE),
    );
}
