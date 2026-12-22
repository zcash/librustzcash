use alloc::vec;
use core::num::NonZeroU8;

use zcash_protocol::consensus::BranchId;

use super::{EXPIRY_HEIGHT, LOCK_TIME, conversion, transparent_effects};
use crate::transaction::{
    EffectsTransactionError, Transaction, TransactionData, TxVersion,
    bytes::{
        TransactionBytes, TransparentAuthBytes, TransparentInputAuthBytes, TransparentScriptBytes,
        TransparentSighashInfo, V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes,
    },
    parts::{
        Absent, BundleSet, Bundles, ByteIronwood, ByteOrchard, ByteSapling, ByteSprout,
        ByteTransparent, EffectsOnlyBundles, Transparent, V7ByteEffectsBundles,
        V7ByteIronwoodEffects, V7ByteOrchardEffects, V7ByteSaplingEffects,
        V7ByteTransparentEffects,
    },
    uninterpreted,
    zip248::{BundleId, BundleType, BundleVariant},
};

#[cfg(feature = "sapling")]
mod sapling;

#[cfg(feature = "orchard")]
mod orchard;

type AllAbsent = BundleSet<Absent, Absent, Absent, Absent, Absent>;
type ByteSubset = BundleSet<ByteTransparent, Absent, Absent, Absent, Absent>;
type ByteSubsetEffects = BundleSet<V7ByteTransparentEffects, Absent, Absent, Absent, Absent>;
type NativeSubset =
    BundleSet<Transparent<transparent::bundle::Authorized>, Absent, Absent, Absent, Absent>;
type NativeSubsetEffects =
    BundleSet<Transparent<transparent::bundle::EffectsOnly>, Absent, Absent, Absent, Absent>;

pub(super) fn assert_absent_sprout<B: Bundles<Sprout = Absent>>(_: &TransactionData<B>) {}

fn unsupported_transparent() -> TransactionBytes {
    let body = V7TransactionBodyBytes::from_parts(
        vec![],
        vec![V7EffectBundleBytes::Transparent(transparent_effects(
            LOCK_TIME,
        ))],
        vec![V7AuthBundleBytes::Transparent(
            TransparentAuthBytes::from_parts(
                vec![TransparentInputAuthBytes::from_parts(
                    TransparentSighashInfo::Unrecognized {
                        variant: NonZeroU8::MIN,
                        associated_data: vec![1, 2, 3],
                    },
                    TransparentScriptBytes::from_bytes(vec![0x51]),
                )],
                vec![],
            ),
        )],
    )
    .unwrap();
    TransactionBytes::from_v7_parts(BranchId::Nu8.into(), EXPIRY_HEIGHT, body).unwrap()
}

#[test]
fn subset_projection_rejects_selected_unsupported_declarations_before_erasing_authorization() {
    let source = TransactionData::<ByteSubset>::from_bytes_with_policy(
        unsupported_transparent(),
        BranchId::Sprout,
        crate::transaction::parts::UnsupportedSighashInfoPolicy::Decode,
    )
    .unwrap();
    let bundle = BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT);
    assert!(source.transparent_bundle().is_some());
    assert!(source.uninterpreted_bundles().is_empty());
    assert!(matches!(
        source.clone().into_effects(),
        Err(EffectsTransactionError::UnsupportedSighashInfo(key)) if key == bundle,
    ));
    assert!(matches!(
        source.freeze().unwrap().into_effects(),
        Err(EffectsTransactionError::UnsupportedSighashInfo(key)) if key == bundle,
    ));
}

#[test]
fn absent_projection_rejects_retained_recognized_unsupported_declarations() {
    let raw = unsupported_transparent();
    let body = raw.body().as_v7().unwrap();
    let retained = uninterpreted::Bundle::from_parts(
        body.effect_bundles()[0].clone(),
        Some(body.auth_bundles()[0].clone()),
    )
    .unwrap();
    let bundle = retained.id();
    let source = TransactionData::<AllAbsent>::from_parts_with_value_pool_deltas(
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
        [(bundle.bundle_type(), retained)].into_iter().collect(),
    )
    .unwrap();
    assert!(source.transparent_bundle().is_none());
    assert_eq!(source.uninterpreted_bundles().len(), 1);
    assert!(
        source.uninterpreted_bundles()[&bundle.bundle_type()]
            .auth()
            .unwrap()
            .has_unsupported_sighash_info()
    );
    assert!(matches!(
        source.clone().into_effects(),
        Err(EffectsTransactionError::UnsupportedSighashInfo(key)) if key == bundle,
    ));
    let mut wire = vec![];
    raw.write(&mut wire).unwrap();
    let cached = Transaction::<NativeSubset>::read(wire.as_slice(), BranchId::Sprout).unwrap();
    assert!(cached.transparent_bundle().is_none());
    assert_eq!(cached.uninterpreted_bundles().len(), 1);
    assert!(matches!(
        cached.into_effects(),
        Err(EffectsTransactionError::UnsupportedSighashInfo(key)) if key == bundle,
    ));
}

#[test]
fn byte_subset_projection_is_v7_only_and_uses_the_projected_selection() {
    for version in [TxVersion::V5, TxVersion::V6] {
        let source = conversion::source(version)
            .try_convert_bundles::<ByteSubset>()
            .unwrap();
        assert!(source.transparent_bundle().is_some());
        assert!(matches!(
            source.into_effects(),
            Err(EffectsTransactionError::UnsupportedVersion(found)) if found == version,
        ));
        assert!(!ByteSubsetEffects::supports_effects_version(version));
    }
    let source = conversion::source(TxVersion::V7)
        .try_convert_bundles::<ByteSubset>()
        .unwrap();
    let complete = source.clone().freeze().unwrap();
    let projected: TransactionData<ByteSubsetEffects> = source.into_effects().unwrap();
    assert_absent_sprout(&projected);
    assert!(projected.transparent_bundle().is_some());
    assert!(ByteSubsetEffects::supports_effects(&projected));
    assert!(ByteSubsetEffects::supports_effects_version(TxVersion::V7));
    let repeated: TransactionData<ByteSubsetEffects> = projected.clone().into_effects().unwrap();
    assert_eq!(
        repeated.transparent_bundle(),
        projected.transparent_bundle()
    );
    assert_eq!(
        Transaction::from_effects(repeated, &()).unwrap().txid(),
        complete.txid()
    );
    assert_eq!(
        Transaction::from_effects(projected, &()).unwrap().txid(),
        complete.txid()
    );
    let projected: Transaction<ByteSubsetEffects> = complete.clone().into_effects().unwrap();
    assert_eq!(projected.txid(), complete.txid());
    let repeated: Transaction<ByteSubsetEffects> = projected.into_effects().unwrap();
    assert_eq!(repeated.txid(), complete.txid());
}

#[test]
fn empty_byte_slots_do_not_restrict_native_transparent_projection() {
    type Mixed = BundleSet<
        Transparent<transparent::bundle::Authorized>,
        ByteSprout,
        ByteSapling,
        ByteOrchard,
        ByteIronwood,
    >;
    type MixedEffects = BundleSet<
        Transparent<transparent::bundle::EffectsOnly>,
        Absent,
        V7ByteSaplingEffects,
        V7ByteOrchardEffects,
        V7ByteIronwoodEffects,
    >;

    for version in [TxVersion::V5, TxVersion::V6] {
        let source = conversion::source(version)
            .try_convert_bundles::<Mixed>()
            .unwrap();
        let complete = source.clone().freeze().unwrap();
        let projected: TransactionData<MixedEffects> = source.into_effects().unwrap();
        assert_absent_sprout(&projected);
        assert!(projected.transparent_bundle().is_some());
        assert!(projected.sapling_bundle().is_none());
        assert!(projected.orchard_bundle().is_none());
        assert!(projected.ironwood_bundle().is_none());
        assert!(projected.uninterpreted_bundles().is_empty());
        assert!(!MixedEffects::supports_effects_version(version));
        assert!(MixedEffects::supports_effects(&projected));
        let repeated = projected.clone().into_effects().unwrap();
        assert_eq!(
            repeated.transparent_bundle().unwrap().vout(),
            projected.transparent_bundle().unwrap().vout()
        );
        assert_eq!(
            Transaction::from_effects(repeated, &()).unwrap().txid(),
            complete.txid()
        );
        assert_eq!(
            Transaction::from_effects(projected, &()).unwrap().txid(),
            complete.txid()
        );
        let projected: Transaction<MixedEffects> = complete.clone().into_effects().unwrap();
        assert_eq!(projected.txid(), complete.txid());
        assert_eq!(projected.into_effects().unwrap().txid(), complete.txid());
    }
}

#[test]
fn effects_construction_checks_actual_byte_slot_presence() {
    let populated = conversion::source(TxVersion::V7).into_effects().unwrap();
    for version in [TxVersion::V4, TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let empty = TransactionData::<V7ByteEffectsBundles>::from_parts_with_value_pool_deltas(
            version,
            BranchId::Nu8,
            LOCK_TIME,
            EXPIRY_HEIGHT,
            crate::transaction::zip248::ValuePoolDeltas::empty(),
            None,
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        if version == TxVersion::V4 {
            assert!(!V7ByteEffectsBundles::supports_effects(&empty));
            assert!(matches!(
                Transaction::from_effects(empty, &()),
                Err(EffectsTransactionError::UnsupportedVersion(TxVersion::V4))
            ));
            continue;
        }
        assert!(V7ByteEffectsBundles::supports_effects(&empty));
        let complete = TransactionData::<AllAbsent>::from_parts_with_value_pool_deltas(
            version,
            BranchId::Nu8,
            LOCK_TIME,
            EXPIRY_HEIGHT,
            crate::transaction::zip248::ValuePoolDeltas::empty(),
            None,
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap()
        .freeze()
        .unwrap();
        assert_eq!(
            Transaction::from_effects(empty.clone().into_effects().unwrap(), &())
                .unwrap()
                .txid(),
            complete.txid()
        );
        assert_eq!(
            Transaction::from_effects(empty, &()).unwrap().txid(),
            complete.txid()
        );
        if version != TxVersion::V7 {
            let mut incompatible = populated.clone();
            incompatible.version = version;
            assert!(incompatible.transparent_bundle().is_some());
            assert!(!V7ByteEffectsBundles::supports_effects(&incompatible));
            assert!(matches!(
                incompatible.clone().into_effects(),
                Err(EffectsTransactionError::UnsupportedVersion(found)) if found == version,
            ));
            assert!(matches!(
                Transaction::from_effects(incompatible, &()),
                Err(EffectsTransactionError::UnsupportedVersion(found)) if found == version,
            ));
        }
    }
}

#[test]
fn native_and_absent_subset_projection_supports_v5_through_v7() {
    assert!(!NativeSubsetEffects::supports_effects_version(
        TxVersion::V4
    ));
    assert!(!AllAbsent::supports_effects_version(TxVersion::V4));
    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let source = conversion::source(version)
            .try_convert_bundles::<NativeSubset>()
            .unwrap();
        let complete = source.clone().freeze().unwrap();
        let projected: TransactionData<NativeSubsetEffects> = source.into_effects().unwrap();
        assert_absent_sprout(&projected);
        assert!(projected.transparent_bundle().is_some());
        assert!(NativeSubsetEffects::supports_effects_version(version));
        let repeated: TransactionData<NativeSubsetEffects> =
            projected.clone().into_effects().unwrap();
        let before = projected.transparent_bundle().unwrap();
        let after = repeated.transparent_bundle().unwrap();
        assert_eq!(after.vout(), before.vout());
        assert_eq!(after.vin().len(), before.vin().len());
        for (after, before) in after.vin().iter().zip(before.vin()) {
            assert_eq!(after.prevout(), before.prevout());
            assert_eq!(after.sequence(), before.sequence());
        }
        assert_eq!(
            Transaction::from_effects(repeated, &()).unwrap().txid(),
            complete.txid()
        );
        assert_eq!(
            Transaction::from_effects(projected, &()).unwrap().txid(),
            complete.txid()
        );
        let projected: Transaction<NativeSubsetEffects> = complete.clone().into_effects().unwrap();
        assert_eq!(projected.txid(), complete.txid());
        let repeated: Transaction<NativeSubsetEffects> = projected.into_effects().unwrap();
        assert_eq!(repeated.txid(), complete.txid());

        let absent = TransactionData::<AllAbsent>::from_parts_with_value_pool_deltas(
            version,
            complete.consensus_branch_id(),
            complete.lock_time(),
            EXPIRY_HEIGHT,
            crate::transaction::zip248::ValuePoolDeltas::empty(),
            None,
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let complete = absent.clone().freeze().unwrap();
        let projected: TransactionData<AllAbsent> = absent.into_effects().unwrap();
        assert_absent_sprout(&projected);
        assert!(AllAbsent::supports_effects_version(version));
        assert_eq!(
            Transaction::from_effects(projected, &()).unwrap().txid(),
            complete.txid()
        );
    }
}
