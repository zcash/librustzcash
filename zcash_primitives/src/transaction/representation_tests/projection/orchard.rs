use alloc::vec;
use core::convert::Infallible;

use orchard::{
    Proof,
    bundle::{Authorized, BundleVersion, EffectsOnly},
};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};

use super::{super::data::zip_0244, EXPIRY_HEIGHT, LOCK_TIME, assert_absent_sprout};
use crate::transaction::{
    Transaction, TransactionData, TxVersion,
    bytes::{OrchardBundleBytes, TransactionBytes},
    components::orchard::testing::rebuild_with_version,
    parts::{Absent, BundleSet, EffectsOnlyBundles, Ironwood, Orchard},
    zip248::ValuePoolDeltas,
};

type Native = BundleSet<Absent, Absent, Absent, Orchard<Authorized>, Ironwood<Authorized>>;
type Effects = BundleSet<Absent, Absent, Absent, Orchard<EffectsOnly>, Ironwood<EffectsOnly>>;

fn corpus_orchard() -> orchard::Bundle<Authorized, ZatBalance> {
    zip_0244::make_test_vectors()
        .into_iter()
        .find_map(|vector| {
            let raw = TransactionBytes::read(vector.tx.as_slice()).unwrap();
            let bundle = raw.body().as_v5().unwrap().orchard()?;
            (!bundle.actions().is_empty()).then(|| {
                // The corpus uses arbitrary proof payloads; native decoding requires canonical length.
                OrchardBundleBytes::from_parts(
                    bundle.actions().to_vec(),
                    bundle.flags(),
                    bundle.value_balance(),
                    *bundle.anchor(),
                    vec![0; Proof::expected_proof_size(bundle.actions().len())],
                    bundle.spend_auth_sigs().to_vec(),
                    *bundle.binding_sig(),
                )
                .unwrap()
                .to_authorized(Some(BundleVersion::orchard_v2()))
                .unwrap()
            })
        })
        .expect("the ZIP 244 corpus contains Orchard actions with an anchor")
}

#[test]
fn native_orchard_projection_retains_v5_effecting_anchors_but_not_v6_v7_authorizing_anchors() {
    let corpus = corpus_orchard()
        .try_map_value_balance(|_| Ok::<_, Infallible>(ZatBalance::zero()))
        .unwrap();
    assert!(!corpus.actions().is_empty());
    let expected = *corpus.anchor();
    let mut anchors_checked = 0;
    for (version, branch) in [
        (TxVersion::V5, BranchId::Nu6_2),
        (TxVersion::V6, BranchId::Nu6_3),
        (TxVersion::V7, BranchId::Nu8),
    ] {
        let orchard = rebuild_with_version(
            corpus.clone(),
            match version {
                TxVersion::V5 => BundleVersion::orchard_v2(),
                _ => BundleVersion::orchard_v3(),
            },
        );
        let ironwood = version
            .has_ironwood()
            .then(|| rebuild_with_version(corpus.clone(), BundleVersion::ironwood_v3()));
        let source = TransactionData::<Native>::from_parts_with_value_pool_deltas(
            version,
            branch,
            LOCK_TIME,
            EXPIRY_HEIGHT,
            ValuePoolDeltas::empty(),
            None,
            None,
            None,
            Some(orchard),
            ironwood,
            None,
            Default::default(),
        )
        .unwrap();
        let complete = source.clone().freeze().unwrap();
        let projected: TransactionData<Effects> = source.into_effects().unwrap();
        assert_absent_sprout(&projected);
        assert!(Effects::supports_effects_version(version));
        let orchard = projected.orchard_bundle().unwrap();
        assert_eq!(orchard.actions().len(), corpus.actions().len());
        assert_eq!(
            *orchard.anchor(),
            (version == TxVersion::V5).then_some(expected),
        );
        anchors_checked += 1;
        match (version.has_ironwood(), projected.ironwood_bundle()) {
            (true, Some(ironwood)) => {
                assert_eq!(ironwood.actions().len(), corpus.actions().len());
                assert_eq!(*ironwood.anchor(), None);
                anchors_checked += 1;
            }
            (false, None) => {}
            _ => panic!("projection changed Ironwood presence"),
        }
        let repeated: TransactionData<Effects> = projected.clone().into_effects().unwrap();
        assert_eq!(
            repeated.orchard_bundle().unwrap().anchor(),
            projected.orchard_bundle().unwrap().anchor()
        );
        assert_eq!(
            repeated.ironwood_bundle().map(|bundle| *bundle.anchor()),
            projected.ironwood_bundle().map(|bundle| *bundle.anchor())
        );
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
    }
    assert_eq!(anchors_checked, 5);
}
