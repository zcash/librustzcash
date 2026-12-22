use alloc::string::ToString;
use alloc::{vec, vec::Vec};

use zcash_encoding::MAX_COMPACT_SIZE;

use super::*;
use crate::transaction::{
    bytes::{
        LegacyTransparentInputBytes, OpaqueEffectBundleBytes, SaplingOutputBytes,
        SproutBundleBytes, SproutJoinSplitBytes, SproutProofBytes, TransparentInputAuthBytes,
        TransparentInputEffectingBytes, TransparentOutPointBytes, TransparentOutputBytes,
        TransparentOutputValueBytes, TransparentScriptBytes, TransparentSighashInfo,
    },
    parts::{Absent, BundleSet, ByteBundles, ByteTransparent},
};

#[cfg(all(feature = "sapling", feature = "orchard"))]
use crate::transaction::{Authorized, parts::NativeBundles};

fn transparent_output(value: i64) -> TransparentOutputBytes {
    TransparentOutputBytes::from_parts(
        TransparentOutputValueBytes::from_i64(value),
        TransparentScriptBytes::from_bytes(vec![0x51]),
    )
}

fn legacy_transparent_with_script(script: Vec<u8>) -> LegacyTransparentBundleBytes {
    LegacyTransparentBundleBytes::from_parts(
        vec![LegacyTransparentInputBytes::from_parts(
            TransparentOutPointBytes::from_parts(TxId::from_bytes([0; 32]), u32::MAX),
            TransparentScriptBytes::from_bytes(script),
            u32::MAX,
        )],
        vec![transparent_output(1)],
    )
}

fn unsupported_metadata(value: i64) -> V7TransactionBodyBytes {
    V7TransactionBodyBytes::from_parts(
        vec![],
        vec![V7EffectBundleBytes::Transparent(
            TransparentEffectsBytes::from_parts(
                vec![TransparentInputEffectingBytes::from_parts(
                    TransparentOutPointBytes::from_parts(TxId::from_bytes([1; 32]), 0),
                    0,
                )],
                vec![transparent_output(value)],
                vec![],
                vec![],
                0,
            )
            .with_lock_time(42),
        )],
        vec![V7AuthBundleBytes::Transparent(
            TransparentAuthBytes::from_parts(
                vec![TransparentInputAuthBytes::from_parts(
                    TransparentSighashInfo::Unrecognized {
                        variant: core::num::NonZeroU8::MIN,
                        associated_data: vec![],
                    },
                    TransparentScriptBytes::from_bytes(vec![0x51]),
                )],
                vec![],
            ),
        )],
    )
    .unwrap()
}

#[test]
fn byte_codec_checks_monies_even_with_unknown_sighash_metadata() {
    let result = decode_v7::<ByteBundles, Complete>(
        unsupported_metadata(-1),
        BranchId::Nu8,
        42,
        100.into(),
        UnsupportedSighashInfoPolicy::Decode,
    );
    assert!(matches!(
        result,
        Err(V7ConversionError::InvalidPayload { bundle, .. })
            if bundle == slot_id(BundleType::TRANSPARENT)
    ));
}

#[test]
fn byte_codec_round_trips_unsupported_sighash_metadata_in_its_slot() {
    let bytes =
        TransactionBytes::from_v7_parts(BranchId::Nu8.into(), 100.into(), unsupported_metadata(1))
            .unwrap();
    let mut source = Vec::new();
    bytes.write(&mut source).unwrap();
    let tx = Transaction::<ByteBundles>::read_with_policy(
        &source[..],
        BranchId::Sprout,
        UnsupportedSighashInfoPolicy::Decode,
    )
    .unwrap();
    assert!(tx.transparent_bundle().is_some());
    assert!(tx.uninterpreted_bundles().is_empty());
    assert_eq!(tx.txid(), bytes.v7_txid(&()).unwrap());
    assert_eq!(
        tx.auth_commitment(&()).unwrap(),
        bytes.v7_auth_commitment(&()).unwrap()
    );
    let mut output = Vec::new();
    tx.write(&mut output).unwrap();
    assert_eq!(output, source);
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
#[test]
fn native_codec_retains_unsupported_sighash_metadata_outside_the_slot() {
    let data = decode_v7::<NativeBundles<Authorized>, Complete>(
        unsupported_metadata(1),
        BranchId::Nu8,
        42,
        100.into(),
        UnsupportedSighashInfoPolicy::Retain,
    )
    .unwrap();
    assert!(data.transparent_bundle().is_none());
    assert!(
        data.uninterpreted_bundles()[&BundleType::TRANSPARENT]
            .auth()
            .is_some_and(V7AuthBundleBytes::has_unsupported_sighash_info)
    );
}

#[test]
fn absent_slot_rejects_recognized_bundle_with_unsupported_sighash_metadata() {
    type NonePresent = BundleSet<Absent, Absent, Absent, Absent, Absent>;
    let result = decode_v7::<NonePresent, Complete>(
        unsupported_metadata(1),
        BranchId::Nu8,
        42,
        100.into(),
        UnsupportedSighashInfoPolicy::Retain,
    );
    assert!(matches!(
        result,
        Err(V7ConversionError::BundleUnavailable { bundle })
            if bundle == slot_id(BundleType::TRANSPARENT)
    ));
}

#[test]
fn absent_shielded_slot_is_reported_before_missing_authorization() {
    type NonePresent = BundleSet<Absent, Absent, Absent, Absent, Absent>;
    let effects = V7SaplingBundleBytes::from_parts(
        vec![],
        vec![SaplingOutputBytes::from_parts(
            [0; 32], [0; 32], [0; 32], [0; 580], [0; 80],
        )],
    );
    let body = V7TransactionBodyBytes::from_parts(
        vec![],
        vec![V7EffectBundleBytes::Sapling(effects)],
        vec![],
    )
    .unwrap();
    assert!(matches!(
        decode_v7::<NonePresent, Complete>(body, BranchId::Nu8, 0, 100.into(), UnsupportedSighashInfoPolicy::Retain),
        Err(V7ConversionError::BundleUnavailable { bundle })
            if bundle == slot_id(BundleType::SAPLING)
    ));
}

#[test]
fn absent_slot_does_not_reject_unknown_bundle_variants() {
    type NonePresent = BundleSet<Absent, Absent, Absent, Absent, Absent>;
    let key = BundleId::new(BundleType::SAPLING, BundleVariant::new(1).unwrap());
    let effect = OpaqueEffectBundleBytes::from_parts(key, vec![0x5a]).unwrap();
    let body = V7TransactionBodyBytes::from_parts(
        vec![],
        vec![V7EffectBundleBytes::Opaque(effect.clone())],
        vec![],
    )
    .unwrap();
    let data = decode_v7::<NonePresent, Complete>(
        body,
        BranchId::Nu8,
        0,
        100.into(),
        UnsupportedSighashInfoPolicy::Retain,
    )
    .unwrap();
    assert_eq!(
        data.uninterpreted_bundles()
            .get(&BundleType::SAPLING)
            .unwrap()
            .effects()
            .as_opaque(),
        Some(&effect),
    );
}

#[test]
fn sprout_coinbase_target_height_is_not_a_wire_expiry_height() {
    let version = TxVersion::Sprout(1);
    let branch = BranchId::Sprout;
    let context = BundleContext::new(version, branch, slot_id(BundleType::TRANSPARENT), 0);
    let transparent = ByteTransparent::decode_bundle(
        TransparentWire::Legacy(legacy_transparent_with_script(vec![1, 23])),
        context,
    )
    .unwrap();
    let tx = TransactionData::<ByteBundles>::from_parts(
        version,
        branch,
        0,
        23.into(),
        Some(transparent),
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut wire = Vec::new();
    tx.write(&mut wire).unwrap();
    let parsed = Transaction::<ByteBundles>::read(&wire[..], branch).unwrap();
    assert_eq!(parsed.txid(), tx.txid());
    assert_eq!(u32::from(parsed.expiry_height()), 0);
}

#[test]
fn byte_codec_rejects_oversized_legacy_scriptsig_before_freeze() {
    let context = BundleContext::new(
        TxVersion::V5,
        BranchId::Nu5,
        slot_id(BundleType::TRANSPARENT),
        0,
    );
    let wire = legacy_transparent_with_script(vec![0; MAX_COMPACT_SIZE as usize + 1]);
    assert!(matches!(
        ByteTransparent::decode_bundle(TransparentWire::Legacy(wire), context),
        Err(BundleCodecError::InvalidEncoding(source)) if source.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn legacy_sprout_absence_has_its_own_error_and_normalizes_empty_wire() {
    type NonePresent = BundleSet<Absent, Absent, Absent, Absent, Absent>;
    let version = TxVersion::Sprout(2);
    let branch = BranchId::Sprout;
    let context = LegacySproutContext::new(version, branch);
    let js = SproutJoinSplitBytes::from_parts(
        0,
        0,
        [0; 32],
        [[0; 32]; 2],
        [[0; 32]; 2],
        [0; 32],
        [0; 32],
        [[0; 32]; 2],
        SproutProofBytes::Phgr([0; SproutProofBytes::PHGR_PROOF_SIZE]),
        [[0; SproutJoinSplitBytes::CIPHERTEXT_SIZE]; 2],
    );
    let sprout = SproutBundleBytes::from_parts(vec![js], [0; 32], [0; 64]).unwrap();
    assert!(matches!(
        Absent::decode_sprout(sprout.clone(), context),
        Err(BundleCodecError::SproutUnavailable)
    ));
    let raw = |sprout| {
        TransactionBytes::from_parts(
            version,
            None,
            0,
            0.into(),
            TransactionBodyBytes::Legacy(
                LegacyTransactionBodyBytes::from_parts(
                    LegacyTransparentBundleBytes::default(),
                    None,
                    sprout,
                    None,
                )
                .unwrap(),
            ),
        )
        .unwrap()
    };
    assert!(TransactionData::<NonePresent>::from_bytes(raw(None), branch).is_ok());
    let error = TransactionData::<NonePresent>::from_bytes(raw(Some(sprout)), branch).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("cannot hold a Sprout bundle"));
}
