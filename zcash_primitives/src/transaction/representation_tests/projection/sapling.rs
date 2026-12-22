use alloc::{string::ToString, vec::Vec};

use corez::io;
use sapling::bundle::{Authorized, EffectsOnly};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};

use super::{super::data::zip_0244, EXPIRY_HEIGHT, LOCK_TIME, assert_absent_sprout};
use crate::transaction::{
    EffectsTransactionError, Transaction, TransactionData, TxVersion,
    bytes::TransactionBytes,
    parts::{
        Absent, BundleSet, ByteIronwood, ByteOrchard, ByteSprout, ByteTransparent,
        CheckLegacyEffects, EffectsOnlyBundles, Sapling, V7ByteIronwoodEffects,
        V7ByteOrchardEffects, V7ByteTransparentEffects,
    },
    zip248::ValuePoolDeltas,
};

type Native = BundleSet<Absent, Absent, Sapling<Authorized>, Absent, Absent>;
type Effects = BundleSet<Absent, Absent, Sapling<EffectsOnly>, Absent, Absent>;

fn corpus_sapling(minimum_spends: usize) -> sapling::Bundle<Authorized, ZatBalance> {
    zip_0244::make_test_vectors()
        .into_iter()
        .find_map(|vector| {
            let raw = TransactionBytes::read(vector.tx.as_slice()).unwrap();
            let bundle = raw.body().as_v5().unwrap().sapling()?;
            (bundle.spends().len() >= minimum_spends).then(|| bundle.to_authorized().unwrap())
        })
        .expect("the ZIP 244 corpus contains the required Sapling spends with a shared anchor")
}

#[test]
fn native_sapling_projection_retains_v5_effecting_anchors_but_not_v6_v7_authorizing_anchors() {
    let corpus = corpus_sapling(1);
    assert!(!corpus.shielded_spends().is_empty());
    let expected: Vec<_> = corpus
        .shielded_spends()
        .iter()
        .map(|spend| *spend.anchor())
        .collect();
    let mut versions_checked = 0;
    for (version, branch) in [
        (TxVersion::V5, BranchId::Nu5),
        (TxVersion::V6, BranchId::Nu6_3),
        (TxVersion::V7, BranchId::Nu8),
    ] {
        let bundle = sapling::Bundle::from_parts(
            corpus.shielded_spends().to_vec(),
            corpus.shielded_outputs().to_vec(),
            ZatBalance::zero(),
            *corpus.authorization(),
        )
        .unwrap();
        let source = TransactionData::<Native>::from_parts_with_value_pool_deltas(
            version,
            branch,
            LOCK_TIME,
            EXPIRY_HEIGHT,
            ValuePoolDeltas::empty(),
            None,
            None,
            Some(bundle),
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let complete = source.clone().freeze().unwrap();
        let projected: TransactionData<Effects> = source.into_effects().unwrap();
        assert_absent_sprout(&projected);
        assert!(Effects::supports_effects_version(version));
        let spends = projected.sapling_bundle().unwrap().shielded_spends();
        assert_eq!(spends.len(), expected.len());
        for (spend, anchor) in spends.iter().zip(&expected) {
            assert_eq!(
                *spend.anchor(),
                (version == TxVersion::V5).then_some(*anchor),
            );
        }
        let repeated: TransactionData<Effects> = projected.clone().into_effects().unwrap();
        let repeated_spends = repeated.sapling_bundle().unwrap().shielded_spends();
        assert_eq!(repeated_spends.len(), spends.len());
        for (repeated, first) in repeated_spends.iter().zip(spends) {
            assert_eq!(repeated.anchor(), first.anchor());
        }
        assert_eq!(
            Transaction::from_effects(repeated, &()).unwrap().txid(),
            complete.txid()
        );
        assert_eq!(
            Transaction::from_effects(projected, &()).unwrap().txid(),
            complete.txid()
        );
        let projected: Transaction<Effects> = complete.clone().into_effects().unwrap();
        assert_eq!(projected.txid(), complete.txid());
        let repeated: Transaction<Effects> = projected.into_effects().unwrap();
        assert_eq!(repeated.txid(), complete.txid());
        versions_checked += 1;
    }
    assert_eq!(versions_checked, 3);
}

#[test]
fn empty_byte_slots_do_not_restrict_native_sapling_projection() {
    type Mixed =
        BundleSet<ByteTransparent, ByteSprout, Sapling<Authorized>, ByteOrchard, ByteIronwood>;
    type MixedEffects = BundleSet<
        V7ByteTransparentEffects,
        Absent,
        Sapling<EffectsOnly>,
        V7ByteOrchardEffects,
        V7ByteIronwoodEffects,
    >;
    let corpus = corpus_sapling(1);
    let balance = ZatBalance::from_i64(7).unwrap();
    for (version, branch) in [
        (TxVersion::V5, BranchId::Nu5),
        (TxVersion::V6, BranchId::Nu6_3),
    ] {
        let bundle = sapling::Bundle::from_parts(
            corpus.shielded_spends().to_vec(),
            corpus.shielded_outputs().to_vec(),
            balance,
            *corpus.authorization(),
        )
        .unwrap();
        let source = TransactionData::<Mixed>::from_parts_with_value_pool_deltas(
            version,
            branch,
            LOCK_TIME,
            EXPIRY_HEIGHT,
            ValuePoolDeltas::empty(),
            None,
            None,
            Some(bundle),
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let complete = source.clone().freeze().unwrap();
        let projected: TransactionData<MixedEffects> = source.into_effects().unwrap();
        assert_absent_sprout(&projected);
        assert!(projected.transparent_bundle().is_none());
        assert!(projected.orchard_bundle().is_none());
        assert!(projected.ironwood_bundle().is_none());
        assert!(projected.uninterpreted_bundles().is_empty());
        assert!(!MixedEffects::supports_effects_version(version));
        assert!(MixedEffects::supports_effects(&projected));
        let sapling = projected.sapling_bundle().unwrap();
        assert_eq!(*sapling.value_balance(), balance);
        for (spend, original) in sapling
            .shielded_spends()
            .iter()
            .zip(corpus.shielded_spends())
        {
            assert_eq!(
                *spend.anchor(),
                (version == TxVersion::V5).then_some(*original.anchor())
            );
        }
        let repeated = projected.clone().into_effects().unwrap();
        let repeated_sapling = repeated.sapling_bundle().unwrap();
        assert_eq!(*repeated_sapling.value_balance(), balance);
        assert_eq!(
            repeated_sapling.shielded_spends().len(),
            sapling.shielded_spends().len()
        );
        for (after, before) in repeated_sapling
            .shielded_spends()
            .iter()
            .zip(sapling.shielded_spends())
        {
            assert_eq!(after.anchor(), before.anchor());
        }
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

fn assert_legacy_rejection(
    result: Result<TransactionData<Effects>, EffectsTransactionError>,
    expected: io::Error,
) {
    assert_eq!(expected.kind(), io::ErrorKind::InvalidInput);
    match result {
        Err(EffectsTransactionError::InconsistentData(actual)) => {
            assert_eq!(actual.kind(), expected.kind());
            assert_eq!(actual.to_string(), expected.to_string());
        }
        other => panic!("expected the legacy encodability cause, got {other:?}"),
    }
}

#[test]
fn native_v5_projection_rejects_inconsistent_sapling_spend_anchors() {
    let corpus = corpus_sapling(2);
    let valid = sapling::Bundle::from_parts(
        corpus.shielded_spends().to_vec(),
        corpus.shielded_outputs().to_vec(),
        ZatBalance::zero(),
        *corpus.authorization(),
    )
    .unwrap();
    Sapling::<Authorized>::check_legacy_effects(&valid, TxVersion::V5, BranchId::Nu5).unwrap();
    let mut spends = valid.shielded_spends().to_vec();
    let spend = &spends[1];
    spends[1] = sapling::bundle::SpendDescription::from_parts(
        spend.cv().clone(),
        *spend.anchor() + jubjub::Base::from(1),
        *spend.nullifier(),
        *spend.rk(),
        *spend.zkproof(),
        *spend.spend_auth_sig(),
    );
    assert_ne!(spends[0].anchor(), spends[1].anchor());
    let malformed = sapling::Bundle::from_parts(
        spends,
        valid.shielded_outputs().to_vec(),
        ZatBalance::zero(),
        *valid.authorization(),
    )
    .unwrap();
    let expected =
        Sapling::<Authorized>::check_legacy_effects(&malformed, TxVersion::V5, BranchId::Nu5)
            .unwrap_err();
    let source = TransactionData::<Native>::from_parts_with_value_pool_deltas(
        TxVersion::V5,
        BranchId::Nu5,
        LOCK_TIME,
        EXPIRY_HEIGHT,
        ValuePoolDeltas::empty(),
        None,
        None,
        Some(malformed),
        None,
        None,
        None,
        Default::default(),
    )
    .unwrap();
    assert_legacy_rejection(source.into_effects(), expected);
}

#[test]
fn effects_only_v5_projection_rejects_missing_sapling_effecting_anchors() {
    let corpus = corpus_sapling(1);
    let malformed = corpus.map_authorization_with_anchor(
        (),
        |_, _| None,
        |_, _| (),
        |_, _| (),
        |_, _| (),
        |_, _| EffectsOnly,
    );
    assert!(!malformed.shielded_spends().is_empty());
    assert!(
        malformed
            .shielded_spends()
            .iter()
            .all(|spend| spend.anchor().is_none())
    );
    let malformed = sapling::Bundle::from_parts(
        malformed.shielded_spends().to_vec(),
        malformed.shielded_outputs().to_vec(),
        ZatBalance::zero(),
        EffectsOnly,
    )
    .unwrap();
    let expected =
        Sapling::<EffectsOnly>::check_legacy_effects(&malformed, TxVersion::V5, BranchId::Nu5)
            .unwrap_err();
    let source = TransactionData::<Effects>::from_parts_with_value_pool_deltas(
        TxVersion::V5,
        BranchId::Nu5,
        LOCK_TIME,
        EXPIRY_HEIGHT,
        ValuePoolDeltas::empty(),
        None,
        None,
        Some(malformed),
        None,
        None,
        None,
        Default::default(),
    )
    .unwrap();
    assert_legacy_rejection(source.into_effects(), expected);
}
