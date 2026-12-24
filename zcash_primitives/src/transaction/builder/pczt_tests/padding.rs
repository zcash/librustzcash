//! The bundles that padding adds or enlarges.

use core::convert::Infallible;

use incrementalmerkletree::Position;
use orchard::{keys::Scope, note::NoteVersion};
use proptest::prelude::*;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use sapling::{
    builder::{BundleType, Padding},
    zip32::testing::arb_extended_spending_key,
};
use zcash_protocol::{local_consensus::LocalNetwork, memo::MemoBytes, value::Zatoshis};

use super::{
    MAX_REQUIRED_ACTIONS, MAX_SAPLING_PADDING, NOTE_VALUE, TRANSFER_ACTIONS, action_counts,
    deferred, deferred_with_padding, fee_rule, shielded_fee,
};
use crate::transaction::{
    TxVersion,
    builder::{BundlePadding, DeferredPcztBuilder, PcztResult, tests::orchard_note_with_version},
    fees::zip317,
};

proptest! {
    /// A required Orchard bundle is built even when the transaction uses only Ironwood, and the
    /// fee pays for exactly the actions that are built.
    #[test]
    fn deferred_builder_builds_a_required_orchard_bundle(
        exp_orchard_actions in 1..=MAX_REQUIRED_ACTIONS,
    ) {
        let orchard_padding = BundlePadding {
            bundle_required: true,
            pad_to_minimum: Some(exp_orchard_actions),
        };
        let exp_counts = (usize::from(exp_orchard_actions), TRANSFER_ACTIONS);
        let sapling_spends = 0;
        let sapling_outputs = 0;
        let exp_fee = shielded_fee(sapling_spends, sapling_outputs, exp_counts.0, exp_counts.1);
        let output_value = (NOTE_VALUE - exp_fee).unwrap();
        let (fvk, note, _) = orchard_note_with_version(NoteVersion::V3, NOTE_VALUE);
        let recipient = fvk.address_at(0u32, Scope::External);
        let memo = MemoBytes::empty();
        let zip317_rule = zip317::FeeRule::standard();
        let mut builder =
            deferred_with_padding(TxVersion::V7, orchard_padding, BundlePadding::DEFAULT);
        builder.add_ironwood_spend::<Infallible>(fvk, note).unwrap();
        builder
            .add_ironwood_output::<Infallible>(None, recipient, output_value, memo)
            .unwrap();

        let fee = builder.get_fee(&zip317_rule).unwrap();
        let PcztResult { pczt_parts, .. } = builder
            .build_for_pczt(UnwrapErr(SysRng), &zip317_rule)
            .unwrap();
        let counts = action_counts(&pczt_parts);

        prop_assert_eq!(fee, exp_fee);
        prop_assert_eq!(counts, exp_counts);
    }

    /// A required Ironwood bundle is built even when the transaction uses only Orchard, and the
    /// fee pays for exactly the actions that are built.
    #[test]
    fn deferred_builder_builds_a_required_ironwood_bundle(
        exp_ironwood_actions in 1..=MAX_REQUIRED_ACTIONS,
    ) {
        let ironwood_padding = BundlePadding {
            bundle_required: true,
            pad_to_minimum: Some(exp_ironwood_actions),
        };
        let exp_counts = (TRANSFER_ACTIONS, usize::from(exp_ironwood_actions));
        let sapling_spends = 0;
        let sapling_outputs = 0;
        let exp_fee = shielded_fee(sapling_spends, sapling_outputs, exp_counts.0, exp_counts.1);
        let change_value = (NOTE_VALUE - exp_fee).unwrap();
        let (fvk, note, _) = orchard_note_with_version(NoteVersion::V2, NOTE_VALUE);
        let recipient = fvk.address_at(0u32, Scope::External);
        let change_fvk = fvk.clone();
        let memo = MemoBytes::empty();
        let zip317_rule = zip317::FeeRule::standard();
        let mut builder =
            deferred_with_padding(TxVersion::V7, BundlePadding::DEFAULT, ironwood_padding);
        builder.add_orchard_spend::<Infallible>(fvk, note).unwrap();
        builder
            .add_orchard_change_output::<Infallible>(
                change_fvk,
                None,
                recipient,
                change_value,
                memo,
            )
            .unwrap();

        let fee = builder.get_fee(&zip317_rule).unwrap();
        let PcztResult { pczt_parts, .. } = builder
            .build_for_pczt(UnwrapErr(SysRng), &zip317_rule)
            .unwrap();
        let counts = action_counts(&pczt_parts);

        prop_assert_eq!(fee, exp_fee);
        prop_assert_eq!(counts, exp_counts);
    }
}

/// Returns a V7 builder that moves one Ironwood note.
fn deferred_ironwood_transfer() -> DeferredPcztBuilder<LocalNetwork> {
    let (fvk, note, _) = orchard_note_with_version(NoteVersion::V3, NOTE_VALUE);
    let recipient = fvk.address_at(0u32, Scope::External);
    let memo = MemoBytes::empty();
    let mut builder = deferred(TxVersion::V7);
    builder.add_ironwood_spend::<Infallible>(fvk, note).unwrap();
    builder
        .add_ironwood_output::<Infallible>(None, recipient, NOTE_VALUE, memo)
        .unwrap();
    builder
}

proptest! {
    /// The Sapling bundle has the shape that the padding asks for, and the fee counts it.
    #[test]
    fn deferred_sapling_padding_sets_the_shape_and_the_fee(
        min_spends in 0..=MAX_SAPLING_PADDING,
        min_outputs in 0..=MAX_SAPLING_PADDING,
        extsk in arb_extended_spending_key(),
        rseed in any::<[u8; 32]>(),
        position in any::<u32>().prop_map(|p| Position::from(u64::from(p))),
    ) {
        let fvk = extsk.to_diversifiable_full_viewing_key().fvk().clone();
        let (_, recipient) = extsk.default_address();
        let value = sapling::value::NoteValue::from_raw(NOTE_VALUE.into_u64());
        let note =
            sapling::Note::from_parts(recipient, value, sapling::Rseed::AfterZip212(rseed));
        let padding = Padding::new(min_spends, min_outputs);
        let memo = MemoBytes::empty();
        let zip317_rule = zip317::FeeRule::standard();
        let zero_fee_rule = fee_rule();
        let mut builder = deferred(TxVersion::V7).with_sapling_padding(padding);
        builder
            .add_sapling_spend::<Infallible>(fvk, note, position)
            .unwrap();
        builder
            .add_sapling_output::<Infallible>(None, recipient, NOTE_VALUE, memo)
            .unwrap();
        let default_outputs = BundleType::DEFAULT.num_outputs(1, 1).unwrap();
        let exp_spends = min_spends.max(1);
        let exp_outputs = min_outputs.max(default_outputs);
        let ironwood_actions = 0;
        let orchard_actions = 0;
        let exp_fee = shielded_fee(exp_spends, exp_outputs, orchard_actions, ironwood_actions);

        let fee = builder.get_fee(&zip317_rule).unwrap();
        let parts = builder
            .build_for_pczt(UnwrapErr(SysRng), &zero_fee_rule)
            .unwrap()
            .pczt_parts;
        let bundle = parts.sapling.expect("the transaction has a Sapling bundle");

        prop_assert_eq!(fee, exp_fee);
        prop_assert_eq!(bundle.spends().len(), exp_spends);
        prop_assert_eq!(bundle.outputs().len(), exp_outputs);
    }

    /// Padding adds dummy spends to a Sapling bundle that has only outputs, and the fee counts
    /// them.
    #[test]
    fn deferred_sapling_padding_adds_spends_to_an_output_only_bundle(
        exp_spends in 0..=MAX_SAPLING_PADDING,
        min_outputs in 0..=MAX_SAPLING_PADDING,
        extsk in arb_extended_spending_key(),
    ) {
        let (_, recipient) = extsk.default_address();
        let padding = Padding::new(exp_spends, min_outputs);
        let memo = MemoBytes::empty();
        let zip317_rule = zip317::FeeRule::standard();
        let zero_fee_rule = fee_rule();
        let mut builder = deferred_ironwood_transfer().with_sapling_padding(padding);
        // From NU8, no value may enter Sapling.
        builder
            .add_sapling_output::<Infallible>(None, recipient, Zatoshis::ZERO, memo)
            .unwrap();
        let default_outputs = BundleType::DEFAULT.num_outputs(0, 1).unwrap();
        let exp_outputs = min_outputs.max(default_outputs);
        let orchard_actions = 0;
        let exp_fee = shielded_fee(exp_spends, exp_outputs, orchard_actions, TRANSFER_ACTIONS);

        let fee = builder.get_fee(&zip317_rule).unwrap();
        let parts = builder
            .build_for_pczt(UnwrapErr(SysRng), &zero_fee_rule)
            .unwrap()
            .pczt_parts;
        let bundle = parts.sapling.expect("the transaction has a Sapling bundle");

        prop_assert_eq!(fee, exp_fee);
        prop_assert_eq!(bundle.spends().len(), exp_spends);
        prop_assert_eq!(bundle.outputs().len(), exp_outputs);
    }

    /// Padding alone does not put a Sapling bundle in a transaction that moves only Ironwood
    /// notes, and does not change its fee.
    #[test]
    fn deferred_sapling_padding_does_not_create_a_bundle(
        min_spends in 0..=MAX_SAPLING_PADDING,
        min_outputs in 0..=MAX_SAPLING_PADDING,
    ) {
        let padding = Padding::new(min_spends, min_outputs);
        let zip317_rule = zip317::FeeRule::standard();
        let zero_fee_rule = fee_rule();
        let builder = deferred_ironwood_transfer();
        let exp_fee = builder.get_fee(&zip317_rule).unwrap();

        let padded = builder.with_sapling_padding(padding);
        let fee = padded.get_fee(&zip317_rule).unwrap();
        let parts = padded
            .build_for_pczt(UnwrapErr(SysRng), &zero_fee_rule)
            .unwrap()
            .pczt_parts;

        prop_assert_eq!(fee, exp_fee);
        prop_assert!(parts.sapling.is_none());
        prop_assert!(parts.ironwood.is_some());
    }

    /// A second padding replaces the first one, even where the first one asks for more.
    #[test]
    fn deferred_sapling_padding_is_replaced_by_a_later_call(
        first_spends in 0..=MAX_SAPLING_PADDING,
        first_outputs in 0..=MAX_SAPLING_PADDING,
        exp_spends in 0..=MAX_SAPLING_PADDING,
        min_outputs in 0..=MAX_SAPLING_PADDING,
        extsk in arb_extended_spending_key(),
    ) {
        let (_, recipient) = extsk.default_address();
        let first = Padding::new(first_spends, first_outputs);
        let second = Padding::new(exp_spends, min_outputs);
        let memo = MemoBytes::empty();
        let zip317_rule = zip317::FeeRule::standard();
        let mut builder = deferred_ironwood_transfer()
            .with_sapling_padding(first)
            .with_sapling_padding(second);
        builder
            .add_sapling_output::<Infallible>(None, recipient, Zatoshis::ZERO, memo)
            .unwrap();
        let default_outputs = BundleType::DEFAULT.num_outputs(0, 1).unwrap();
        let exp_outputs = min_outputs.max(default_outputs);
        let orchard_actions = 0;
        let exp_fee = shielded_fee(exp_spends, exp_outputs, orchard_actions, TRANSFER_ACTIONS);

        let fee = builder.get_fee(&zip317_rule).unwrap();

        prop_assert_eq!(fee, exp_fee);
    }
}
