//! `proptest` strategies for the forms of the shielded bundles of a transaction.
//!
//! Use [`arb_bundle_forms`] to generate the forms that [`Builder::new_with_forms`] and
//! [`BundleForms::shielded_counts`] take. The other strategies generate the parts of these forms. A
//! strategy with a `max_minimum` argument generates no padding that states a minimum number of
//! spends, outputs or actions above it. Pass [`u8::MAX`] to generate every form. Pass a small
//! number if the test builds the bundles, because a builder creates a dummy for each spend, output
//! or action that is missing.
//!
//! The argument does not bound a [`BundlePadding`] that states no minimum: one whose
//! `pad_to_minimum` is [`None`]. Such a padding has the default minimum of 2 actions, also if
//! `max_minimum` is 0 or 1.
//!
//! [`Builder::new_with_forms`]: super::Builder::new_with_forms

use proptest::{option, prelude::*, sample::select};
use sapling::builder::Padding;

use super::{ActionBundleForm, ActionOutputs, BundleForms, BundlePadding};

/// Generates a padding of a Sapling bundle, often the default padding or no padding.
///
/// Preconditions: None.
///
/// Inputs:
/// - `max_minimum`: the largest minimum number of spends and of outputs.
///
/// Outputs: a strategy for every padding with such minimums. If a minimum of [`Padding::DEFAULT`]
/// exceeds `max_minimum`, the strategy uses `max_minimum` in its place.
///
/// Side effects: None.
pub fn arb_sapling_padding(max_minimum: u8) -> impl Strategy<Value = Padding> {
    let default = Padding::new(
        Padding::DEFAULT.min_spends().min(max_minimum),
        Padding::DEFAULT.min_outputs().min(max_minimum),
    );
    let unpadded = BundleForms::UNPADDED.sapling();
    let arb_padding = (0..=max_minimum, 0..=max_minimum)
        .prop_map(|(min_spends, min_outputs)| Padding::new(min_spends, min_outputs));
    prop_oneof![
        1 => Just(default),
        1 => Just(unpadded),
        2 => arb_padding,
    ]
}

/// Generates a padding of an Orchard or an Ironwood bundle.
///
/// Preconditions: None.
///
/// Inputs:
/// - `max_minimum`: the largest minimum number of actions that a padding states.
///
/// Outputs: a strategy for every padding that states a minimum from 0 to `max_minimum`, or that
/// states no minimum. A padding without a stated minimum has the default minimum of 2 actions, also
/// if `max_minimum` is 0 or 1.
///
/// Side effects: None.
pub fn arb_bundle_padding(max_minimum: u8) -> impl Strategy<Value = BundlePadding> {
    (any::<bool>(), option::of(0..=max_minimum)).prop_map(|(bundle_required, pad_to_minimum)| {
        BundlePadding {
            bundle_required,
            pad_to_minimum,
        }
    })
}

/// Generates whether the outputs of an Orchard or an Ironwood bundle are enabled.
///
/// Preconditions: None.
///
/// Inputs: None.
///
/// Outputs: a strategy for both values.
///
/// Side effects: None.
pub fn arb_action_outputs() -> impl Strategy<Value = ActionOutputs> {
    select(&[ActionOutputs::Enabled, ActionOutputs::Disabled][..])
}

/// Generates a form of an Orchard or an Ironwood bundle.
///
/// Preconditions: None.
///
/// Inputs:
/// - `max_minimum`: the largest minimum number of actions that the padding of a form states.
///
/// Outputs: a strategy for the forms with a padding from [`arb_bundle_padding`], and with enabled
/// or disabled outputs. A padding without a stated minimum has the default minimum of 2 actions,
/// also if `max_minimum` is 0 or 1.
///
/// Side effects: None.
pub fn arb_action_bundle_form(max_minimum: u8) -> impl Strategy<Value = ActionBundleForm> {
    (arb_bundle_padding(max_minimum), arb_action_outputs())
        .prop_map(|(padding, outputs)| ActionBundleForm::new(padding, outputs))
}

/// Generates the forms of the shielded bundles of a transaction.
///
/// Preconditions: None.
///
/// Inputs:
/// - `max_minimum`: the largest minimum number of spends, outputs and actions that a form states.
///
/// Outputs: a strategy that takes the form of the Sapling bundle from [`arb_sapling_padding`], and
/// the forms of the other bundles from [`arb_action_bundle_form`]. An Orchard or an Ironwood bundle
/// without a stated minimum has the default minimum of 2 actions, also if `max_minimum` is 0 or 1.
///
/// Side effects: None.
pub fn arb_bundle_forms(max_minimum: u8) -> impl Strategy<Value = BundleForms> {
    (
        arb_sapling_padding(max_minimum),
        arb_action_bundle_form(max_minimum),
        arb_action_bundle_form(max_minimum),
    )
        .prop_map(|(sapling, orchard, ironwood)| BundleForms::new(sapling, orchard, ironwood))
}
