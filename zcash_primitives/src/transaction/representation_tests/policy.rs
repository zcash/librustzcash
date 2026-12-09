use alloc::{vec, vec::Vec};
use core::num::NonZeroU8;

use zcash_protocol::{consensus::BranchId, value::ZatBalance};

use super::{EXPIRY_HEIGHT, conversion};
use crate::transaction::{
    RepresentationConversionError, Transaction, TransactionData, TxVersion,
    bytes::{
        OpaqueAuthBundleBytes, OpaqueEffectBundleBytes, OrchardSignatureBytes,
        SaplingSignatureBytes, SighashInfo, TransactionBytes, TransparentAuthBytes,
        TransparentInputAuthBytes, TransparentScriptBytes, V7AuthBundleBytes, V7EffectBundleBytes,
        V7OrchardAuthBytes, V7OrchardBundleBytes, V7SaplingAuthBytes, V7SaplingBundleBytes,
        V7TransactionBodyBytes, ValuePoolDeltaBytes,
    },
    parts::{
        Absent, BundleSet, ByteBundles, ByteIronwood, ByteOrchard, ByteSapling, ByteSprout,
        Transparent, UnsupportedSighashInfoPolicy,
    },
    zip248::{BundleId, BundleType, BundleVariant},
};

#[cfg(any(feature = "sapling", feature = "orchard"))]
use crate::transaction::parts::ByteTransparent;

type NonePresent = BundleSet<Absent, Absent, Absent, Absent, Absent>;
type NativeTransparent = BundleSet<
    Transparent<transparent::bundle::Authorized>,
    ByteSprout,
    ByteSapling,
    ByteOrchard,
    ByteIronwood,
>;

/// Encoded length of a Sapling Groth16 proof.
const GROTH_PROOF_SIZE: usize = 192;

fn unsupported() -> SighashInfo {
    SighashInfo::Unrecognized {
        variant: NonZeroU8::MIN,
        associated_data: vec![0x12, 0x34],
    }
}

fn unsupported_bundle(bundle_type: BundleType) -> TransactionBytes {
    bundle_with_info(bundle_type, unsupported())
}

fn fixture_effects(name: &str) -> Vec<u8> {
    let encoded = include_str!("../tests/data/zip_0248/signature_effects.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name).and_then(|s| s.strip_prefix('=')))
        .expect("the shared fixture contains this pool");
    hex::decode(encoded).unwrap()
}

fn bundle_with_info(bundle_type: BundleType, info: SighashInfo) -> TransactionBytes {
    let (effects, auth) = match bundle_type {
        BundleType::TRANSPARENT => {
            let raw = conversion::source(TxVersion::V7).to_bytes().unwrap();
            let effects = raw.body().as_v7().unwrap().transparent().unwrap().clone();
            let inputs = effects
                .inputs()
                .iter()
                .map(|_| {
                    TransparentInputAuthBytes::from_parts(
                        info.clone(),
                        TransparentScriptBytes::from_bytes(vec![0x51]),
                    )
                })
                .collect();
            (
                V7EffectBundleBytes::Transparent(effects),
                V7AuthBundleBytes::Transparent(TransparentAuthBytes::from_parts(inputs, vec![])),
            )
        }
        BundleType::SAPLING => {
            let fixture = V7SaplingBundleBytes::read(&fixture_effects("sapling")).unwrap();
            (
                V7EffectBundleBytes::Sapling(V7SaplingBundleBytes::from_parts(
                    vec![fixture.spends()[0].clone()],
                    vec![fixture.outputs()[0].clone()],
                )),
                V7AuthBundleBytes::Sapling(V7SaplingAuthBytes::from_parts(
                    Some([0; 32]),
                    vec![[0; GROTH_PROOF_SIZE]],
                    vec![SaplingSignatureBytes::from_parts(SighashInfo::V0, [0; 64])],
                    vec![[0; GROTH_PROOF_SIZE]],
                    Some(SaplingSignatureBytes::from_parts(info, [0; 64])),
                )),
            )
        }
        BundleType::ORCHARD | BundleType::IRONWOOD => {
            // Structurally valid wire data; no proof or signature verification is needed.
            let fixture = V7OrchardBundleBytes::read(&fixture_effects(
                if bundle_type == BundleType::ORCHARD {
                    "orchard"
                } else {
                    "ironwood"
                },
            ))
            .unwrap();
            /// Enable Orchard-family spends and outputs without cross-address transfers.
            const FLAGS: u8 = 0b0000_0011;
            let effects =
                V7OrchardBundleBytes::from_parts(vec![fixture.actions()[0].clone()], FLAGS);
            /// ZIP 248's encoded Orchard proof length for one action.
            const ONE_ACTION_PROOF_SIZE: usize = 4992;
            let auth = V7OrchardAuthBytes::from_parts(
                Some([0; 32]),
                vec![0; ONE_ACTION_PROOF_SIZE],
                vec![OrchardSignatureBytes::from_parts(SighashInfo::V0, [0; 64])],
                Some(OrchardSignatureBytes::from_parts(info, [0; 64])),
            );
            if bundle_type == BundleType::ORCHARD {
                (
                    V7EffectBundleBytes::Orchard(effects),
                    V7AuthBundleBytes::Orchard(auth),
                )
            } else {
                (
                    V7EffectBundleBytes::Ironwood(effects),
                    V7AuthBundleBytes::Ironwood(auth),
                )
            }
        }
        _ => unreachable!("only recognized complete slots are tested"),
    };
    let key = effects.digest_key();
    let body = V7TransactionBodyBytes::from_parts(
        vec![ValuePoolDeltaBytes::from_parts(key.bundle_type(), key.bundle_variant(), 1).unwrap()],
        vec![effects],
        vec![auth],
    )
    .unwrap();
    TransactionBytes::from_v7_parts(BranchId::Nu8.into(), EXPIRY_HEIGHT, body).unwrap()
}

macro_rules! check_policy_routes {
    ($raw:expr, $target:ty, $decodes:expr) => {{
        let raw = $raw;
        let body = raw.body().as_v7().unwrap();
        let key = body.effect_bundles()[0].digest_key();
        let mut encoded = Vec::new();
        raw.write(&mut encoded).unwrap();
        let expected_id = raw.v7_txid(&()).unwrap();
        let expected_auth = raw.v7_auth_commitment(&()).unwrap();
        let supported = bundle_with_info(key.bundle_type(), SighashInfo::V0);
        assert!(
            TransactionData::<$target>::from_bytes_with_policy(
                supported,
                BranchId::Sprout,
                UnsupportedSighashInfoPolicy::Decode,
            )
            .is_ok()
        );
        for policy in [
            UnsupportedSighashInfoPolicy::Decode,
            UnsupportedSighashInfoPolicy::Retain,
        ] {
            let direct = TransactionData::<$target>::from_bytes_with_policy(
                raw.clone(),
                BranchId::Sprout,
                policy,
            );
            let success = policy == UnsupportedSighashInfoPolicy::Retain || $decodes;
            assert_eq!(direct.is_ok(), success);
            for source_policy in [
                UnsupportedSighashInfoPolicy::Decode,
                UnsupportedSighashInfoPolicy::Retain,
            ] {
                let source = TransactionData::<ByteBundles>::from_bytes_with_policy(
                    raw.clone(),
                    BranchId::Sprout,
                    source_policy,
                )
                .unwrap();
                let converted = source.try_convert_bundles_with_policy::<$target>(policy);
                assert_eq!(converted.is_ok(), success);
                if success {
                    let converted = converted.unwrap();
                    assert_eq!(converted.version(), TxVersion::V7);
                    assert_eq!(converted.consensus_branch_id(), BranchId::Nu8);
                    assert_eq!(converted.expiry_height(), EXPIRY_HEIGHT);
                    assert_eq!(converted.lock_time(), raw.lock_time());
                    assert_eq!(
                        converted.value_pool_deltas().to_wire_entries(),
                        body.value_pool_deltas()
                    );
                    assert_eq!(
                        converted.value_pool_deltas().value_delta(key.bundle_type()),
                        Some(ZatBalance::const_from_i64(1)),
                    );
                    if policy == UnsupportedSighashInfoPolicy::Retain {
                        let entry = &converted.uninterpreted_bundles()[&key.bundle_type()];
                        assert_eq!(entry.effects(), &body.effect_bundles()[0]);
                        assert_eq!(entry.auth(), Some(&body.auth_bundles()[0]));
                        assert!(converted.to_bytes().is_err());
                    } else {
                        assert!(converted.uninterpreted_bundles().is_empty());
                        assert_eq!(converted.to_bytes().unwrap(), raw);
                    }
                }
                let transaction = Transaction::<ByteBundles>::read_with_policy(
                    encoded.as_slice(),
                    BranchId::Sprout,
                    source_policy,
                )
                .unwrap();
                let converted = transaction.try_convert_bundles_with_policy::<$target>(policy);
                assert_eq!(converted.is_ok(), success);
                if success {
                    let converted = converted.unwrap();
                    assert_eq!(converted.txid(), expected_id);
                    assert_eq!(converted.auth_commitment(&()).unwrap(), expected_auth);
                }
            }
            let read = Transaction::<$target>::read_with_policy(
                encoded.as_slice(),
                BranchId::Sprout,
                policy,
            );
            assert_eq!(read.is_ok(), success);
            let read = Transaction::<$target>::read_with_bundle_digests_and_policy(
                encoded.as_slice(),
                BranchId::Sprout,
                &(),
                policy,
            );
            assert_eq!(read.is_ok(), success);
        }
        let default =
            TransactionData::<$target>::from_bytes(raw.clone(), BranchId::Sprout).unwrap();
        assert!(
            default
                .uninterpreted_bundles()
                .contains_key(&key.bundle_type())
        );
        let source = TransactionData::<ByteBundles>::from_bytes_with_policy(
            raw.clone(),
            BranchId::Sprout,
            UnsupportedSighashInfoPolicy::Decode,
        )
        .unwrap();
        let converted = source.try_convert_bundles::<$target>().unwrap();
        assert_eq!(
            default.uninterpreted_bundles(),
            converted.uninterpreted_bundles()
        );
        let read = Transaction::<$target>::read(encoded.as_slice(), BranchId::Sprout).unwrap();
        let converted = Transaction::<ByteBundles>::read_with_policy(
            encoded.as_slice(),
            BranchId::Sprout,
            UnsupportedSighashInfoPolicy::Decode,
        )
        .unwrap()
        .try_convert_bundles::<$target>()
        .unwrap();
        assert_eq!(read.txid(), converted.txid());
        assert_eq!(
            read.uninterpreted_bundles(),
            converted.uninterpreted_bundles()
        );
    }};
}

#[test]
fn explicit_policy_matches_direct_and_staged_byte_and_native_transparent_routes() {
    check_policy_routes!(
        unsupported_bundle(BundleType::TRANSPARENT),
        ByteBundles,
        true
    );
    check_policy_routes!(
        unsupported_bundle(BundleType::TRANSPARENT),
        NativeTransparent,
        false
    );
}

#[test]
fn explicit_policy_matches_direct_and_staged_byte_shielded_routes() {
    for bundle_type in [
        BundleType::SAPLING,
        BundleType::ORCHARD,
        BundleType::IRONWOOD,
    ] {
        check_policy_routes!(unsupported_bundle(bundle_type), ByteBundles, true);
    }
}

#[cfg(feature = "sapling")]
#[test]
fn explicit_policy_matches_direct_and_staged_native_sapling_routes() {
    type Target = BundleSet<
        ByteTransparent,
        ByteSprout,
        crate::transaction::parts::Sapling<sapling::bundle::Authorized>,
        ByteOrchard,
        ByteIronwood,
    >;
    check_policy_routes!(unsupported_bundle(BundleType::SAPLING), Target, false);
}

#[cfg(feature = "orchard")]
#[test]
fn explicit_policy_matches_direct_and_staged_native_orchard_family_routes() {
    type Target = BundleSet<
        ByteTransparent,
        ByteSprout,
        ByteSapling,
        crate::transaction::parts::Orchard<orchard::bundle::Authorized>,
        crate::transaction::parts::Ironwood<orchard::bundle::Authorized>,
    >;
    for bundle_type in [BundleType::ORCHARD, BundleType::IRONWOOD] {
        check_policy_routes!(unsupported_bundle(bundle_type), Target, false);
    }
}

#[test]
fn explicit_policy_never_bypasses_absent_for_typed_or_retained_recognized_entries() {
    for bundle_type in [
        BundleType::TRANSPARENT,
        BundleType::SAPLING,
        BundleType::ORCHARD,
        BundleType::IRONWOOD,
    ] {
        let raw = unsupported_bundle(bundle_type);
        for policy in [
            UnsupportedSighashInfoPolicy::Decode,
            UnsupportedSighashInfoPolicy::Retain,
        ] {
            assert!(
                TransactionData::<NonePresent>::from_bytes_with_policy(
                    raw.clone(),
                    BranchId::Sprout,
                    policy,
                )
                .is_err()
            );
            for source_policy in [
                UnsupportedSighashInfoPolicy::Decode,
                UnsupportedSighashInfoPolicy::Retain,
            ] {
                let source = TransactionData::<ByteBundles>::from_bytes_with_policy(
                    raw.clone(),
                    BranchId::Sprout,
                    source_policy,
                )
                .unwrap();
                assert!(matches!(
                    source.try_convert_bundles_with_policy::<NonePresent>(policy),
                    Err(RepresentationConversionError::Codec {
                        source: crate::transaction::parts::BundleCodecError::BundleUnavailable { .. },
                        ..
                    }),
                ));
            }
        }
    }
}

#[test]
fn explicit_policy_conversion_rejects_typed_retained_collisions() {
    let mut source = conversion::source(TxVersion::V7);
    let raw = unsupported_bundle(BundleType::TRANSPARENT);
    let body = raw.body().as_v7().unwrap();
    source.uninterpreted_bundles.insert(
        BundleType::TRANSPARENT,
        crate::transaction::uninterpreted::Bundle::from_parts(
            body.effect_bundles()[0].clone(),
            Some(body.auth_bundles()[0].clone()),
        )
        .unwrap(),
    );
    assert!(matches!(
        source.try_convert_bundles_with_policy::<ByteBundles>(UnsupportedSighashInfoPolicy::Retain),
        Err(RepresentationConversionError::V7Effects(
            crate::transaction::zip248::V7DigestError::DuplicateBundleType { .. }
        )),
    ));
}

#[test]
fn explicit_policy_preserves_unknown_types_and_variants_even_in_absent_slots() {
    for key in [
        BundleId::new(BundleType::new(99).unwrap(), BundleVariant::DEFAULT),
        BundleId::new(BundleType::TRANSPARENT, BundleVariant::new(7).unwrap()),
    ] {
        let body = V7TransactionBodyBytes::from_parts(
            vec![
                ValuePoolDeltaBytes::from_parts(key.bundle_type(), key.bundle_variant(), 1)
                    .unwrap(),
            ],
            vec![V7EffectBundleBytes::Opaque(
                OpaqueEffectBundleBytes::from_parts(key, vec![1, 2]).unwrap(),
            )],
            vec![V7AuthBundleBytes::Opaque(
                OpaqueAuthBundleBytes::from_parts(key, vec![3, 4]).unwrap(),
            )],
        )
        .unwrap();
        let raw =
            TransactionBytes::from_v7_parts(BranchId::Nu8.into(), EXPIRY_HEIGHT, body).unwrap();
        for policy in [
            UnsupportedSighashInfoPolicy::Decode,
            UnsupportedSighashInfoPolicy::Retain,
        ] {
            let direct = TransactionData::<NonePresent>::from_bytes_with_policy(
                raw.clone(),
                BranchId::Sprout,
                policy,
            )
            .unwrap();
            let source = TransactionData::<ByteBundles>::from_bytes_with_policy(
                raw.clone(),
                BranchId::Sprout,
                policy,
            )
            .unwrap();
            let converted = source
                .try_convert_bundles_with_policy::<NonePresent>(policy)
                .unwrap();
            assert_eq!(
                converted.uninterpreted_bundles(),
                direct.uninterpreted_bundles()
            );
            assert_eq!(
                converted.value_pool_deltas().to_wire_entries(),
                direct.value_pool_deltas().to_wire_entries(),
            );
        }
    }
}
