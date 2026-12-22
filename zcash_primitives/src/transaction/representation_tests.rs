use alloc::{vec, vec::Vec};
use core::{convert::Infallible, num::NonZeroU8};

use transparent::{
    address::Script,
    bundle::{OutPoint, TxOut},
    sighash::TransparentSigningContext,
};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, BranchId},
    value::{MAX_MONEY, ZatBalance, Zatoshis},
};

use super::{
    BundleMapError, EffectsBytesError, EffectsTransactionError, Transaction,
    TransactionBalanceError, TransactionData, TxVersion, V7ConversionError, V7MapAccounting,
    bytes::{
        TransactionBytes, TransparentAuthBytes, TransparentBundleBytes, TransparentEffectsBytes,
        TransparentInputAuthBytes, TransparentInputEffectingBytes, TransparentOutPointBytes,
        TransparentOutputBytes, TransparentOutputValueBytes, TransparentScriptBytes,
        TransparentSighashInfo, V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes,
    },
    parts::{
        BundleCodecError, BundleContext, ByteBundles, ByteTransparent, DecodeBundle,
        TransparentPart, TransparentWire, V7ByteEffectsBundles, V7ByteTransparentEffects,
    },
    sighash::{SighashError, V7SighashData, V7SignatureContext},
    zip248::{BundleId, BundleType, BundleVariant},
};

#[cfg(all(feature = "sapling", feature = "orchard"))]
mod native;

mod conversion;
mod policy;
mod projection;
mod validation;

#[path = "tests/data.rs"]
// Native signature-hash adapters consume the corpus's additional expectations.
#[allow(dead_code)]
pub mod data;

/// A nonzero lock time with distinct bytes to detect endianness and omission.
const LOCK_TIME: u32 = 0x0102_0304;
/// A second valid spelling used to exercise the conflict checks.
const OTHER_LOCK_TIME: u32 = 0x0102_0305;
const EXPIRY_HEIGHT: BlockHeight = BlockHeight::from_u32(100);
/// A nonfinal sequence permitting the lock time to take effect.
const LOCK_TIME_SEQUENCE: u32 = u32::MAX - 1;

fn transparent_effects(lock_time: u32) -> TransparentEffectsBytes {
    TransparentEffectsBytes::from_parts(
        vec![TransparentInputEffectingBytes::from_parts(
            TransparentOutPointBytes::from_parts(TxId::from_bytes([1; 32]), 0),
            LOCK_TIME_SEQUENCE,
        )],
        vec![],
        vec![],
        vec![],
        0,
    )
    .with_lock_time(lock_time)
}

fn transparent_bundle(lock_time: u32) -> <ByteTransparent as TransparentPart>::Bundle {
    let auth = TransparentAuthBytes::from_parts(
        vec![TransparentInputAuthBytes::from_parts(
            TransparentSighashInfo::V0,
            TransparentScriptBytes::from_bytes(vec![]),
        )],
        vec![],
    );
    let wire =
        TransparentBundleBytes::from_parts(transparent_effects(lock_time), Some(auth)).unwrap();
    ByteTransparent::decode_bundle(TransparentWire::V7(wire), transparent_context(lock_time))
        .unwrap()
}

fn transparent_context(lock_time: u32) -> BundleContext {
    BundleContext::new(
        TxVersion::V7,
        BranchId::Nu8,
        BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
        lock_time,
    )
}

#[test]
fn v7_checked_signing_keeps_explicit_declarations_and_projection_rejects_them() {
    let coin = |index| {
        (
            OutPoint::new([1; 32], index),
            TxOut::new(Zatoshis::ZERO, Script::default()),
        )
    };
    let signing_context = TransparentSigningContext::new(vec![coin(0), coin(1)], vec![]);
    let body = V7TransactionBodyBytes::from_parts(
        vec![],
        vec![V7EffectBundleBytes::Transparent(
            TransparentEffectsBytes::from_parts(
                (0..2)
                    .map(|index| {
                        TransparentInputEffectingBytes::from_parts(
                            TransparentOutPointBytes::from_parts(TxId::from_bytes([1; 32]), index),
                            LOCK_TIME_SEQUENCE,
                        )
                    })
                    .collect(),
                vec![],
                vec![],
                vec![],
                LOCK_TIME,
            ),
        )],
        vec![V7AuthBundleBytes::Transparent(
            TransparentAuthBytes::from_parts(
                vec![
                    TransparentInputAuthBytes::from_parts(
                        TransparentSighashInfo::Unrecognized {
                            variant: NonZeroU8::MIN,
                            associated_data: vec![],
                        },
                        TransparentScriptBytes::from_bytes(vec![]),
                    ),
                    TransparentInputAuthBytes::from_parts(
                        TransparentSighashInfo::V0,
                        TransparentScriptBytes::from_bytes(vec![]),
                    ),
                ],
                vec![],
            ),
        )],
    )
    .unwrap();
    let bundle = body.auth_bundles()[0].digest_key();
    let retained_bundle = super::uninterpreted::Bundle::from_parts(
        body.effect_bundles()[0].clone(),
        Some(body.auth_bundles()[0].clone()),
    )
    .unwrap();
    let retained = TransactionData::<ByteBundles>::from_parts_with_value_pool_deltas(
        TxVersion::V7,
        BranchId::Nu8,
        LOCK_TIME,
        EXPIRY_HEIGHT,
        body.to_value_pool_deltas().unwrap(),
        None,
        None,
        None,
        None,
        None,
        None,
        [(BundleType::TRANSPARENT, retained_bundle)]
            .into_iter()
            .collect(),
    )
    .unwrap();
    assert!(matches!(
        retained.into_effects(),
        Err(EffectsTransactionError::UnsupportedSighashInfo(key)) if key == bundle,
    ));
    let bytes = TransactionBytes::from_v7_parts(BranchId::Nu8.into(), EXPIRY_HEIGHT, body).unwrap();
    let checked = TransactionData::<ByteBundles>::from_bytes_with_policy(
        bytes.clone(),
        BranchId::Sprout,
        super::parts::UnsupportedSighashInfoPolicy::Decode,
    )
    .unwrap();
    assert!(checked.transparent_bundle().is_some());
    assert!(checked.uninterpreted_bundles().is_empty());
    let raw = bytes.v7_sighash_data(&(), &signing_context).unwrap();
    let cache = V7SighashData::from_transaction(&checked, &(), &signing_context).unwrap();
    let unsupported = SighashError::UnsupportedSighashInfo {
        bundle,
        index: Some(0),
    };
    for cache in [&raw, &cache] {
        assert_eq!(
            cache
                .signature_hash(&V7SignatureContext::Transparent { index: 0 })
                .unwrap_err(),
            unsupported,
        );
    }
    let supported = V7SignatureContext::Transparent { index: 1 };
    assert_eq!(
        cache.signature_hash(&supported).unwrap().as_ref(),
        raw.signature_hash(&supported).unwrap().as_ref(),
    );
    assert!(matches!(
        checked.into_effects(),
        Err(EffectsTransactionError::UnsupportedSighashInfo(key)) if key == bundle,
    ));
    assert!(matches!(
        TransactionData::<V7ByteEffectsBundles>::from_effects_bytes(bytes),
        Err(EffectsBytesError::Conversion(V7ConversionError::UnsupportedSighashInfo { bundle: key }))
            if key == bundle,
    ));
}

fn v7_data(
    lock_time: u32,
    bundle_lock_time: u32,
) -> Result<TransactionData<ByteBundles>, TransactionBalanceError> {
    TransactionData::from_parts_v7_balanced(
        BranchId::Nu8,
        lock_time,
        EXPIRY_HEIGHT,
        ZatBalance::zero(),
        |_| Some(Zatoshis::ZERO),
        Zatoshis::ZERO,
        Some(transparent_bundle(bundle_lock_time)),
        None,
        None,
        None,
    )
}

#[test]
fn v7_byte_lock_time_conflicts_are_rejected_at_construction_and_mapping() {
    let expected = TransactionBalanceError::TransparentLockTimeMismatch {
        transaction_lock_time: LOCK_TIME,
        bundle_lock_time: OTHER_LOCK_TIME,
    };
    assert!(matches!(
        v7_data(LOCK_TIME, OTHER_LOCK_TIME),
        Err(error) if error == expected
    ));

    let data = v7_data(LOCK_TIME, LOCK_TIME).unwrap();
    assert_eq!(data.lock_time(), LOCK_TIME);
    assert!(matches!(
        data.try_map_bundles::<ByteBundles, Infallible>(
            Some(V7MapAccounting::new(
                ZatBalance::zero(),
                &mut |_| None,
                Zatoshis::ZERO,
                Zatoshis::ZERO,
            )),
            |_| Ok(Some(transparent_bundle(OTHER_LOCK_TIME))),
            Ok,
            Ok,
            Ok,
            Ok,
        ),
        Err(BundleMapError::Balance(error)) if error == expected
    ));
}

#[test]
fn v7_nonzero_byte_lock_time_is_encoded_and_committed() {
    let round_trip = |lock_time| {
        let data = v7_data(lock_time, lock_time).unwrap();
        let tx = data.freeze().unwrap();
        let mut wire = Vec::new();
        tx.write(&mut wire).unwrap();

        let raw = TransactionBytes::read(wire.as_slice()).unwrap();
        assert_eq!(raw.lock_time(), lock_time);
        assert_eq!(raw.v7_txid(&()).unwrap(), tx.txid());

        let parsed = Transaction::<ByteBundles>::read(wire.as_slice(), BranchId::Sprout).unwrap();
        assert_eq!(parsed.lock_time(), lock_time);
        assert_eq!(parsed.txid(), tx.txid());
        assert_eq!(
            parsed.auth_commitment(&()).unwrap(),
            raw.v7_auth_commitment(&()).unwrap()
        );
        let mut reencoded = Vec::new();
        parsed.write(&mut reencoded).unwrap();
        assert_eq!(reencoded, wire);
        (wire, tx.txid())
    };
    let (first_wire, first_txid) = round_trip(LOCK_TIME);
    let (second_wire, second_txid) = round_trip(OTHER_LOCK_TIME);
    assert_eq!(first_wire.len(), second_wire.len());
    assert_eq!(
        first_wire
            .iter()
            .zip(second_wire)
            .filter(|&(left, right)| *left != right)
            .count(),
        1
    );
    assert_ne!(first_txid, second_txid);
}

#[test]
fn v5_and_v6_empty_byte_slots_use_versioned_commitment_domains() {
    let branch = BranchId::Nu6_3;
    let v5 = TransactionData::<ByteBundles>::from_parts(
        TxVersion::V5,
        branch,
        LOCK_TIME,
        EXPIRY_HEIGHT,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let v6 = TransactionData::<ByteBundles>::from_parts_v6(
        branch,
        LOCK_TIME,
        EXPIRY_HEIGHT,
        None,
        None,
        None,
        None,
    );

    // Independently computed with hashlib's personalized BLAKE2b-256 per ZIP 244 and ZIP 229.
    // V6 hashes the empty Ironwood slot; V5 does not.
    for (data, txid, auth_commitment) in [
        (
            v5,
            "be1c8ab632bc4322938cfca9f7d8761285318f5a209f83409170f99ca060a83f",
            "9c9993057f14d158c8943ed9f463608c3b4fc49639eb027aff418e911404166e",
        ),
        (
            v6,
            "d0099664c4aed0a1664485217aa74ad60719b05096f370cc3ad7cd24658c8caa",
            "3830381d48c96abea86e4a8500706779a0d4a12f6181f09a17372234ab0aafcb",
        ),
    ] {
        let tx = data.freeze().unwrap();
        assert_eq!(
            hex::encode(tx.auth_commitment(&()).unwrap().as_bytes()),
            auth_commitment
        );
        assert_eq!(hex::encode(tx.txid().as_ref()), txid);
    }
}

#[test]
fn v7_absent_byte_slots_are_omitted_from_both_bundle_maps() {
    let tx = TransactionData::<ByteBundles>::from_parts_v7_balanced(
        BranchId::Nu8,
        0,
        EXPIRY_HEIGHT,
        ZatBalance::zero(),
        |_| None,
        Zatoshis::ZERO,
        None,
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut wire = Vec::new();
    tx.write(&mut wire).unwrap();
    let bytes = TransactionBytes::read(wire.as_slice()).unwrap();
    let body = bytes.body().as_v7().unwrap();
    assert!(body.effect_bundles().is_empty());
    assert!(body.auth_bundles().is_empty());
    assert_eq!(bytes.v7_txid(&()).unwrap(), tx.txid());
    assert_eq!(
        bytes.v7_auth_commitment(&()).unwrap(),
        tx.auth_commitment(&()).unwrap()
    );
}

fn output_only_transparent(value: i64) -> TransparentEffectsBytes {
    TransparentEffectsBytes::from_parts(
        vec![],
        vec![TransparentOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(value),
            TransparentScriptBytes::from_bytes(vec![]),
        )],
        vec![],
        vec![],
        0,
    )
}

#[test]
fn v7_effecting_transparent_data_does_not_supply_complete_authorization() {
    let raw = |effects, auth| {
        V7TransactionBodyBytes::from_parts(
            vec![],
            vec![V7EffectBundleBytes::Transparent(effects)],
            auth,
        )
        .and_then(|body| TransactionBytes::from_v7_parts(BranchId::Nu8.into(), EXPIRY_HEIGHT, body))
    };
    let input = transparent_effects(LOCK_TIME);
    assert!(
        raw(
            input.clone(),
            vec![V7AuthBundleBytes::Transparent(
                TransparentAuthBytes::from_parts(vec![], vec![])
            )],
        )
        .is_err()
    );

    let missing_auth = raw(input, vec![]).unwrap();
    let effects =
        TransactionData::<V7ByteEffectsBundles>::from_effects_bytes(missing_auth.clone()).unwrap();
    assert_eq!(effects.lock_time(), LOCK_TIME);
    assert!(TransactionData::<ByteBundles>::from_bytes(missing_auth, BranchId::Sprout).is_err());

    // Output-only transparent effects do not require an authorization entry.
    let output_only = raw(output_only_transparent(0), vec![]).unwrap();
    let projected =
        TransactionData::<V7ByteEffectsBundles>::from_effects_bytes(output_only.clone()).unwrap();
    let complete = TransactionData::<ByteBundles>::from_bytes(output_only, BranchId::Sprout)
        .unwrap()
        .freeze()
        .unwrap();
    let projected_digests = projected.txid_digests(&()).unwrap();
    assert_eq!(
        super::txid::to_txid(TxVersion::V7, BranchId::Nu8, &projected_digests).unwrap(),
        complete.txid()
    );
}

#[test]
fn v7_complete_and_effect_only_byte_amounts_are_checked_before_accounting() {
    let decode_complete = |effects| {
        let wire = TransparentBundleBytes::from_parts(effects, None).unwrap();
        ByteTransparent::decode_bundle(TransparentWire::V7(wire), transparent_context(0))
    };
    let decode_effects =
        |effects| V7ByteTransparentEffects::decode_bundle(effects, transparent_context(0));
    let upper_bound = i64::try_from(MAX_MONEY).unwrap();
    for amount in [-1, upper_bound + 1] {
        let effects = output_only_transparent(amount);
        assert!(matches!(
            decode_complete(effects.clone()),
            Err(BundleCodecError::InvalidEncoding(_))
        ));
        assert!(matches!(
            decode_effects(effects),
            Err(BundleCodecError::InvalidEncoding(_))
        ));
    }

    let effects = output_only_transparent(upper_bound);
    let expected = [Zatoshis::const_from_u64(MAX_MONEY)];
    assert_eq!(
        decode_complete(effects.clone()).unwrap().output_values(),
        expected
    );
    assert_eq!(decode_effects(effects).unwrap().output_values(), expected);
}
