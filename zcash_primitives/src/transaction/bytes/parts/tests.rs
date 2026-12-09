use alloc::{vec, vec::Vec};

use zcash_protocol::{consensus::BranchId, value::MAX_MONEY};

use super::*;
use crate::transaction::{
    bytes::{
        LegacyTransactionBodyBytes, LegacyTransparentBundleBytes, OrchardActionBytes,
        OrchardSignatureBytes, SaplingOutputBytes, SaplingOutputV4Bytes, SaplingSignatureBytes,
        SighashInfo, TransactionBodyBytes, TransactionBytes, TransparentAuthBytes,
        TransparentInputAuthBytes, TransparentInputEffectingBytes, TransparentOutPointBytes,
        TransparentOutputValueBytes, TransparentScriptBytes, TransparentSighashInfo,
        V4SaplingBundleBytes, V5TransactionBodyBytes, V7OrchardAuthBytes, V7SaplingAuthBytes,
        orchard::expected_proof_size,
    },
    components::GROTH_PROOF_SIZE,
    parts::{DecodeSprout, EncodeSprout, LegacySproutContext},
    representation_tests::data::{tx_read_write::TX_READ_WRITE, zip_0243, zip_0244},
    zip248::{BundleId, BundleType, BundleVariant},
};

fn context(version: TxVersion, branch: BranchId, slot: BundleType) -> BundleContext {
    BundleContext::new(
        version,
        branch,
        BundleId::new(slot, BundleVariant::DEFAULT),
        0,
    )
}

fn transcode<M, W, B>(wire: W, context: BundleContext) -> W
where
    M: DecodeBundle<W, B> + EncodeBundle<W, B>,
{
    let bundle = M::decode_bundle(wire, context).unwrap();
    M::encode_bundle(&bundle, context).unwrap()
}

fn transcode_legacy_transparent(
    wire: LegacyTransparentBundleBytes,
    version: TxVersion,
    branch: BranchId,
) -> LegacyTransparentBundleBytes {
    if wire.is_empty() {
        // The transaction layer normalizes empty slots before decoding.
        return wire;
    }
    let TransparentWire::Legacy(wire) = transcode::<ByteTransparent, _, _>(
        TransparentWire::Legacy(wire),
        context(version, branch, BundleType::TRANSPARENT),
    ) else {
        panic!("legacy transparent bundle changed format");
    };
    wire
}

#[test]
fn byte_parts_v4_corpus_preserves_split_binding_signature() {
    let examples = zip_0243::make_test_vectors();
    let mut found_sapling = false;
    let mut found_sprout = false;
    for (tx, branch) in core::iter::once((&TX_READ_WRITE[..], BranchId::Sapling)).chain(
        examples
            .iter()
            .map(|vector| (vector.tx.as_slice(), vector.consensus_branch_id)),
    ) {
        let raw = TransactionBytes::read(tx).unwrap();
        let TransactionBodyBytes::Legacy(body) = raw.body() else {
            panic!("expected a V4 transaction");
        };
        let (transparent, sapling, sprout, binding_sig) = body.clone().into_parts();
        let transparent = transcode_legacy_transparent(transparent, TxVersion::V4, branch);
        let (sapling, binding_sig) = match (sapling, binding_sig) {
            (Some(wire), Some(signature)) => {
                found_sapling = true;
                let SaplingWire::V4(wire, signature) = transcode::<ByteSapling, _, _>(
                    SaplingWire::V4(wire, signature),
                    context(TxVersion::V4, branch, BundleType::SAPLING),
                ) else {
                    panic!("V4 Sapling bundle changed format");
                };
                (Some(wire), Some(signature))
            }
            (empty, None) => (empty, None),
            (None, Some(_)) => panic!("binding signature without V4 Sapling components"),
        };
        let sprout = sprout.map(|wire| {
            found_sprout = true;
            let context = LegacySproutContext::new(TxVersion::V4, branch);
            let bundle = ByteSprout::decode_sprout(wire, context).unwrap();
            ByteSprout::encode_sprout(&bundle, context).unwrap()
        });
        let body =
            LegacyTransactionBodyBytes::from_parts(transparent, sapling, sprout, binding_sig)
                .unwrap();
        let encoded = TransactionBytes::from_parts(
            TxVersion::V4,
            None,
            raw.lock_time(),
            raw.expiry_height(),
            TransactionBodyBytes::Legacy(body),
        )
        .unwrap();
        let mut out = Vec::new();
        encoded.write(&mut out).unwrap();
        assert_eq!(out, tx);
    }
    assert!(found_sapling && found_sprout);
}

#[test]
fn byte_parts_v5_corpus_preserves_arbitrary_encoded_branch_and_proofs() {
    /// A branch ID not assigned by the consensus registry.
    const UNKNOWN_BRANCH_ID: u32 = 0xdead_beef;
    /// The V5 branch follows the version header and version group ID.
    const BRANCH_ID_OFFSET: usize = 2 * size_of::<u32>();

    let vectors = zip_0244::make_test_vectors();
    let mut unknown_branch_tx = vectors
        .iter()
        .find_map(|vector| {
            let raw = TransactionBytes::read(&vector.tx[..]).unwrap();
            let body = raw.body().as_v5().unwrap();
            (body.sapling().is_some() && body.orchard().is_some()).then(|| vector.tx.clone())
        })
        .expect("ZIP 244 includes a transaction with both shielded bundles");
    unknown_branch_tx[BRANCH_ID_OFFSET..][..size_of::<u32>()]
        .copy_from_slice(&UNKNOWN_BRANCH_ID.to_le_bytes());

    let mut found_orchard = false;
    let mut found_sapling = false;
    for (tx, unrecognized) in vectors
        .iter()
        .map(|vector| (vector.tx.as_slice(), false))
        .chain(core::iter::once((unknown_branch_tx.as_slice(), true)))
    {
        let raw = TransactionBytes::read(tx).unwrap();
        assert_eq!(raw.try_consensus_branch_id().is_err(), unrecognized);
        if unrecognized {
            assert_eq!(raw.raw_consensus_branch_id(), Some(UNKNOWN_BRANCH_ID));
        }
        let TransactionBodyBytes::V5(body) = raw.body() else {
            panic!("expected a V5 transaction");
        };
        let (transparent, sapling, orchard) = body.clone().into_parts();
        // The wire codecs do not use a native circuit version to decode either shielded slot.
        let branch = BranchId::Nu5;
        let transparent = transcode_legacy_transparent(transparent, TxVersion::V5, branch);
        let sapling = sapling.map(|wire| {
            found_sapling = true;
            let SaplingWire::V5OrV6(wire) = transcode::<ByteSapling, _, _>(
                SaplingWire::V5OrV6(wire),
                context(TxVersion::V5, branch, BundleType::SAPLING),
            ) else {
                panic!("V5 Sapling bundle changed format");
            };
            wire
        });
        let orchard = orchard.map(|wire| {
            found_orchard = true;
            let OrchardWire::V5OrV6(wire) = transcode::<ByteOrchard, _, _>(
                OrchardWire::V5OrV6(wire),
                context(TxVersion::V5, branch, BundleType::ORCHARD),
            ) else {
                panic!("V5 Orchard bundle changed format");
            };
            assert!(
                ByteIronwood::decode_bundle(
                    OrchardWire::V5OrV6(wire.clone()),
                    context(TxVersion::V5, branch, BundleType::IRONWOOD),
                )
                .is_err()
            );
            assert_eq!(
                transcode::<ByteIronwood, _, _>(
                    OrchardWire::V5OrV6(wire.clone()),
                    context(TxVersion::V6, BranchId::Nu6_3, BundleType::IRONWOOD),
                ),
                OrchardWire::V5OrV6(wire.clone()),
            );
            wire
        });
        let body = V5TransactionBodyBytes::from_parts(transparent, sapling, orchard);
        let encoded = TransactionBytes::from_parts(
            TxVersion::V5,
            raw.raw_consensus_branch_id(),
            raw.lock_time(),
            raw.expiry_height(),
            TransactionBodyBytes::V5(body),
        )
        .unwrap();
        let mut out = Vec::new();
        encoded.write(&mut out).unwrap();
        assert_eq!(out, tx);
    }
    assert!(found_sapling && found_orchard);
}

#[test]
fn byte_parts_transparent_bounds_values_for_complete_and_effects_accounting() {
    for value in [-1, 0, MAX_MONEY as i64, MAX_MONEY as i64 + 1] {
        let output = TransparentOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(value),
            TransparentScriptBytes::from_bytes(vec![]),
        );
        let effects = TransparentEffectsBytes::from_parts(vec![], vec![output], vec![], vec![], 0);
        let context = context(TxVersion::V7, BranchId::Nu8, BundleType::TRANSPARENT);
        let wire = TransparentBundleBytes::from_parts(effects.clone(), None).unwrap();
        let full = ByteTransparent::decode_bundle(TransparentWire::V7(wire), context);
        let pruned = V7ByteTransparentEffects::decode_bundle(effects, context);
        if let Ok(value) = Zatoshis::from_nonnegative_i64_le_bytes(value.to_le_bytes()) {
            assert_eq!(full.unwrap().output_values(), &[value]);
            assert_eq!(pruned.unwrap().output_values(), &[value]);
        } else {
            assert!(matches!(full, Err(BundleCodecError::InvalidEncoding(_))));
            assert!(matches!(pruned, Err(BundleCodecError::InvalidEncoding(_))));
        }
    }
}

#[test]
fn byte_parts_v7_sapling_checks_auth_shape_without_interpreting_fields() {
    let effects = V7SaplingBundleBytes::from_parts(
        vec![],
        vec![SaplingOutputBytes::from_parts(
            [0xff; 32], [0xff; 32], [0; 32], [0; 580], [0; 80],
        )],
    );
    let context = context(TxVersion::V7, BranchId::Nu8, BundleType::SAPLING);
    let effects = V7ShieldedEffects::new(effects, ZatBalance::from_i64(-1).unwrap());
    let signature = SaplingSignatureBytes::from_parts(SighashInfo::V0, [0; 64]);
    assert_eq!(
        V7ByteSaplingEffects::decode_bundle(effects.clone(), context).unwrap(),
        effects
    );
    for has_proof in [false, true] {
        let auth = V7SaplingAuthBytes::from_parts(
            None,
            vec![],
            vec![],
            if has_proof {
                vec![[0; GROTH_PROOF_SIZE]]
            } else {
                vec![]
            },
            Some(signature.clone()),
        );
        let wire = SaplingWire::V7(effects.clone(), auth);
        let checked = ByteSapling::decode_bundle(wire.clone(), context);
        if has_proof {
            let checked = checked.unwrap();
            assert_eq!(checked.value_balance(), effects.value_balance());
            assert_eq!(ByteSapling::encode_bundle(&checked, context).unwrap(), wire);
            #[cfg(feature = "sapling")]
            assert!(Sapling::<SaplingAuthorized>::decode_bundle(wire, context).is_err());
        } else {
            assert!(matches!(checked, Err(BundleCodecError::InvalidEncoding(_))));
        }
    }
}

#[test]
fn byte_parts_v7_transparent_requires_auth_for_inputs_and_preserves_lock_time() {
    let input = TransparentInputEffectingBytes::from_parts(
        TransparentOutPointBytes::from_parts(crate::transaction::TxId::from_bytes([0; 32]), 0),
        0,
    );
    let lock_time = 42;
    let effects = TransparentEffectsBytes::from_parts(vec![input], vec![], vec![], vec![], 0)
        .with_lock_time(lock_time);
    let slot = BundleType::TRANSPARENT;
    let context = BundleContext::new(
        TxVersion::V7,
        BranchId::Nu8,
        BundleId::new(slot, BundleVariant::DEFAULT),
        lock_time,
    );
    let missing = TransparentBundleBytes::from_parts(effects.clone(), None).unwrap();
    assert!(matches!(
        ByteTransparent::decode_bundle(TransparentWire::V7(missing), context),
        Err(BundleCodecError::InvalidEncoding(_))
    ));
    assert!(V7ByteTransparentEffects::decode_bundle(effects.clone(), context).is_ok());

    let auth = TransparentAuthBytes::from_parts(
        vec![TransparentInputAuthBytes::from_parts(
            TransparentSighashInfo::V0,
            TransparentScriptBytes::from_bytes(vec![]),
        )],
        vec![],
    );
    let wire =
        TransparentWire::V7(TransparentBundleBytes::from_parts(effects, Some(auth)).unwrap());
    let checked = ByteTransparent::decode_bundle(wire.clone(), context).unwrap();
    assert_eq!(
        ByteTransparent::encode_bundle(&checked, context).unwrap(),
        wire
    );
    assert!(ByteTransparent::encode_bundle(
        &checked,
        self::context(TxVersion::V7, BranchId::Nu8, slot),
    )
    .is_err());
    let native = Transparent::<Authorized>::decode_bundle(wire.clone(), context).unwrap();
    assert_eq!(
        Transparent::<Authorized>::encode_bundle(&native, context).unwrap(),
        wire
    );
}

#[test]
fn byte_parts_v7_orchard_rejects_mismatched_proofs_signatures_and_anchors() {
    let action = OrchardActionBytes::from_parts(
        [0; 32], [0; 32], [0; 32], [0; 32], [0; 32], [0; 580], [0; 80],
    );
    let effects = V7ShieldedEffects::new(
        V7OrchardBundleBytes::from_parts(vec![action], 0),
        ZatBalance::zero(),
    );
    let context = context(TxVersion::V7, BranchId::Nu8, BundleType::ORCHARD);
    let signature = OrchardSignatureBytes::from_parts(SighashInfo::V0, [0; 64]);
    let canonical_len = expected_proof_size(1).unwrap();
    for malformed in [
        V7OrchardAuthBytes::from_parts(
            None,
            vec![0; canonical_len],
            vec![signature.clone()],
            Some(signature.clone()),
        ),
        V7OrchardAuthBytes::from_parts(
            Some([0; 32]),
            vec![0; canonical_len - 1],
            vec![signature.clone()],
            Some(signature.clone()),
        ),
        V7OrchardAuthBytes::from_parts(
            Some([0; 32]),
            vec![0; canonical_len],
            vec![],
            Some(signature.clone()),
        ),
        V7OrchardAuthBytes::from_parts(
            Some([0; 32]),
            vec![0; canonical_len],
            vec![signature.clone()],
            None,
        ),
    ] {
        let mut out = Vec::new();
        assert!(malformed.write_auth(&mut out).is_err());
        assert!(out.is_empty());
        assert!(matches!(
            ByteOrchard::decode_bundle(OrchardWire::V7(effects.clone(), malformed), context),
            Err(BundleCodecError::InvalidEncoding(_))
        ));
    }
    let valid = OrchardWire::V7(
        effects,
        V7OrchardAuthBytes::from_parts(
            Some([0; 32]),
            vec![0; canonical_len],
            vec![signature.clone()],
            Some(signature),
        ),
    );
    assert_eq!(
        transcode::<ByteOrchard, _, _>(valid.clone(), context),
        valid
    );
}

#[test]
fn byte_parts_v4_sapling_rejects_wire_balance_outside_monetary_range() {
    let wire = V4SaplingBundleBytes::from_parts(
        MAX_MONEY as i64 + 1,
        vec![],
        vec![SaplingOutputV4Bytes::from_parts(
            [0; 32],
            [0; 32],
            [0; 32],
            [0; 580],
            [0; 80],
            [0; GROTH_PROOF_SIZE],
        )],
    );
    let mut bytes = Vec::new();
    wire.write(&mut bytes).unwrap();
    let wire = V4SaplingBundleBytes::read(&bytes[..]).unwrap();
    assert!(matches!(
        ByteSapling::decode_bundle(
            SaplingWire::V4(wire, [0; 64]),
            context(TxVersion::V4, BranchId::Sapling, BundleType::SAPLING),
        ),
        Err(BundleCodecError::InvalidEncoding(_))
    ));
}
