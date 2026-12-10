//! Protocol-independent wire and field checks for the upstream V1–V5 corpus.

use alloc::vec::Vec;

use crate::transaction::{
    TxVersion,
    bytes::{LegacyTransparentBundleBytes, SproutProofBytes, TransactionBytes},
};

#[allow(non_snake_case, dead_code)] // This module checks the wire layout, not the expected txid.
#[path = "data/legacy/transaction_legacy.rs"]
pub(super) mod transaction_legacy;

#[allow(non_snake_case, dead_code)] // The generated v5 txid is not used by the byte-layer test.
#[path = "data/legacy/transaction_v5.rs"]
pub(super) mod transaction_v5;

/// The high bit of a transaction version header indicates an Overwintered format.
const OVERWINTERED_FLAG: u32 = 1 << 31;

fn read_and_check_wire(tx: &[u8], index: usize) -> TransactionBytes {
    let mut reader = tx;
    let parsed = TransactionBytes::read(&mut reader)
        .unwrap_or_else(|err| panic!("vector {index}: byte-layer read failed: {err}"));
    assert!(
        reader.is_empty(),
        "vector {index}: unread transaction bytes"
    );

    let mut encoded = Vec::new();
    parsed.write(&mut encoded).unwrap();
    assert!(encoded == tx, "vector {index}: byte-layer encoding changed");
    parsed
}

fn check_transparent(
    bundle: &LegacyTransparentBundleBytes,
    inputs: usize,
    outputs: usize,
    index: usize,
) {
    assert_eq!(bundle.inputs().len(), inputs, "vector {index}");
    assert_eq!(bundle.outputs().len(), outputs, "vector {index}");
    // The vectors use in-range transparent amounts, even when their headers or
    // shielded fields cannot be interpreted as a typed transaction.
    let typed = bundle
        .to_authorized()
        .unwrap_or_else(|err| panic!("vector {index}: transparent conversion failed: {err}"));
    let round_trip = typed
        .as_ref()
        .map(LegacyTransparentBundleBytes::try_from)
        .transpose()
        .unwrap()
        .unwrap_or_default();
    assert_eq!(&round_trip, bundle, "vector {index}");
}

#[test]
fn upstream_legacy_transaction_structure() {
    for (i, vector) in transaction_legacy::TEST_VECTORS.iter().enumerate() {
        let bytes = read_and_check_wire(vector.tx, i);
        let version = bytes.version();
        let has_overwinter = version.has_overwinter();
        assert_eq!(has_overwinter, vector.fOverwintered, "vector {i}");
        assert_eq!(
            version.header(),
            vector.version | (u32::from(vector.fOverwintered) * OVERWINTERED_FLAG),
            "vector {i}",
        );
        assert_eq!(
            has_overwinter.then(|| version.version_group_id()),
            vector.nVersionGroupId,
            "vector {i}",
        );
        assert_eq!(bytes.raw_consensus_branch_id(), None, "vector {i}");
        assert_eq!(bytes.lock_time(), vector.lock_time, "vector {i}");
        assert_eq!(
            u32::from(bytes.expiry_height()),
            vector.nExpiryHeight.unwrap_or_default(),
            "vector {i}",
        );

        let body = bytes.body().as_legacy().unwrap();
        check_transparent(
            body.transparent(),
            vector.tx_in_count,
            vector.tx_out_count,
            i,
        );

        let sapling = body.sapling();
        assert_eq!(
            sapling.map(|b| b.value_balance()),
            vector.valueBalanceSapling,
            "vector {i}",
        );
        assert_eq!(
            sapling.map(|b| b.spends().len()),
            vector.nSpendsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map(|b| b.outputs().len()),
            vector.nOutputsSapling,
            "vector {i}"
        );
        assert_eq!(
            body.sapling_binding_sig(),
            vector.bindingSigSapling.as_ref(),
            "vector {i}"
        );

        let sprout = body.sprout();
        assert_eq!(
            version
                .has_sprout()
                .then(|| sprout.map_or(0, |b| b.joinsplits().len())),
            vector.nJoinSplit,
            "vector {i}",
        );
        assert_eq!(
            sprout.map(|b| b.joinsplit_pubkey()),
            vector.joinSplitPubKey.as_ref(),
            "vector {i}"
        );
        assert_eq!(
            sprout.map(|b| b.joinsplit_sig()),
            vector.joinSplitSig.as_ref(),
            "vector {i}"
        );
        if let Some(bundle) = sprout {
            for joinsplit in bundle.joinsplits() {
                assert_eq!(
                    matches!(joinsplit.proof(), SproutProofBytes::Groth(_)),
                    version == TxVersion::V4,
                    "vector {i}",
                );
            }
        }
    }
}

#[test]
fn upstream_v5_transaction_structure() {
    for (i, vector) in transaction_v5::TEST_VECTORS.iter().enumerate() {
        let bytes = read_and_check_wire(vector.tx, i);
        assert_eq!(bytes.version(), TxVersion::V5, "vector {i}");
        assert_eq!(
            bytes.version().header(),
            vector.version | OVERWINTERED_FLAG,
            "vector {i}"
        );
        assert_eq!(
            bytes.version().version_group_id(),
            vector.nVersionGroupId,
            "vector {i}"
        );
        // The corpus uses random branch IDs, so check the raw field without
        // requiring a recognized BranchId or converting the full transaction.
        assert_eq!(
            bytes.raw_consensus_branch_id(),
            Some(vector.nConsensusBranchId),
            "vector {i}"
        );
        assert_eq!(bytes.lock_time(), vector.lock_time, "vector {i}");
        assert_eq!(
            u32::from(bytes.expiry_height()),
            vector.nExpiryHeight,
            "vector {i}"
        );

        let body = bytes.body().as_v5().unwrap();
        check_transparent(
            body.transparent(),
            vector.tx_in_count,
            vector.tx_out_count,
            i,
        );

        let sapling = body.sapling();
        assert_eq!(
            sapling.is_some(),
            vector.nSpendsSapling + vector.nOutputsSapling > 0,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.spends().len()),
            vector.nSpendsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.spend_proofs().len()),
            vector.nSpendsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.spend_auth_sigs().len()),
            vector.nSpendsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.outputs().len()),
            vector.nOutputsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.output_proofs().len()),
            vector.nOutputsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.value_balance()),
            vector.valueBalanceSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.and_then(|b| b.anchor()),
            vector.anchorSapling.as_ref(),
            "vector {i}"
        );
        assert_eq!(
            sapling.and_then(|b| b.binding_sig()),
            vector.bindingSigSapling.as_ref(),
            "vector {i}"
        );

        let orchard = body.orchard();
        assert_eq!(orchard.is_some(), vector.nActionsOrchard > 0, "vector {i}");
        assert_eq!(
            orchard.map_or(0, |b| b.actions().len()),
            vector.nActionsOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map_or(0, |b| b.spend_auth_sigs().len()),
            vector.nActionsOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map(|b| b.flags()),
            vector.flagsOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map_or(0, |b| b.value_balance()),
            vector.valueBalanceOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map(|b| b.anchor()),
            vector.anchorOrchard.as_ref(),
            "vector {i}"
        );
        assert_eq!(
            orchard.map(|b| b.proof()),
            vector.proofsOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map(|b| b.binding_sig()),
            vector.bindingSigOrchard.as_ref(),
            "vector {i}"
        );
    }
}
