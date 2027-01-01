//! The fee that the builders compute, require, and record.

use core::convert::Infallible;

use incrementalmerkletree::Position;
use orchard::{
    keys::{FullViewingKey, Scope, SpendingKey},
    note::NoteVersion,
};
use proptest::prelude::*;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use sapling::{builder::Padding, zip32::ExtendedSpendingKey};
use zcash_protocol::{
    ShieldedPool,
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::{COIN, ZatBalance, Zatoshis},
};

use super::{
    MAX_REQUIRED_ACTIONS, MAX_SAPLING_PADDING, NOTE_VALUE, action_counts, deferred,
    deferred_with_forms, deferred_with_sapling_padding, network, shielded_fee,
};
use crate::transaction::{
    TxVersion,
    builder::{
        ActionBundleForm, ActionOutputs, BundleForms, BundlePadding, DeferredPcztBuilder, Error,
        PcztParts, tests::orchard_note_with_version,
    },
    fees::{fixed, zip317},
};

#[cfg(feature = "transparent-inputs")]
use {
    super::{ordinary, with_input},
    crate::transaction::TransactionBalanceError,
    transparent::{address::TransparentAddress, bundle::OutPoint},
};

/// The value of the only note with a value in a [`FeeCase`], which pays the fee of any of them.
const FUNDS: Zatoshis = Zatoshis::const_from_u64(COIN);

/// The largest number of zero-valued spends, and of zero-valued outputs, that a [`FeeCase`] adds to
/// a pool.
const MAX_EXTRA_NOTES: usize = 3;

/// The largest difference, in zatoshis, between the fee that a test leaves and the fee due.
const MAX_FEE_DIFFERENCE: u64 = 1_000;

/// Returns the ZIP 317 fee of the bundles that the PCZT contains.
fn built_fee(parts: &PcztParts<LocalNetwork>) -> Zatoshis {
    let sapling_spends = parts.sapling.as_ref().map_or(0, |b| b.spends().len());
    let sapling_outputs = parts.sapling.as_ref().map_or(0, |b| b.outputs().len());
    let (orchard_actions, ironwood_actions) = action_counts(parts);
    shielded_fee(
        sapling_spends,
        sapling_outputs,
        orchard_actions,
        ironwood_actions,
    )
}

/// The numbers of zero-valued spends and outputs to add to a pool.
#[derive(Clone, Copy, Debug)]
struct ExtraNotes {
    spends: usize,
    outputs: usize,
}

fn arb_extra_notes() -> impl Strategy<Value = ExtraNotes> {
    (0..=MAX_EXTRA_NOTES, 0..=MAX_EXTRA_NOTES)
        .prop_map(|(spends, outputs)| ExtraNotes { spends, outputs })
}

/// The contents of a V7 transaction that spends one note of value [`FUNDS`] and returns the change
/// to the same pool. All its other notes have no value, so that it obeys the rules on the value
/// that may enter or leave each pool.
#[derive(Clone, Debug)]
struct FeeCase {
    funding_pool: ShieldedPool,
    sapling: ExtraNotes,
    orchard: ExtraNotes,
    ironwood: ExtraNotes,
    sapling_padding: (u8, u8),
    orchard_padding: BundlePadding,
    ironwood_padding: BundlePadding,
}

impl FeeCase {
    /// Returns a builder with these contents, in which the change has the value `change`.
    fn builder(&self, change: Zatoshis) -> DeferredPcztBuilder<LocalNetwork> {
        let (min_spends, min_outputs) = self.sapling_padding;
        let sapling_padding = Padding::new(min_spends, min_outputs);
        let forms = BundleForms::new(
            sapling_padding,
            ActionBundleForm::new(self.orchard_padding, ActionOutputs::Enabled),
            ActionBundleForm::new(self.ironwood_padding, ActionOutputs::Enabled),
        );
        let mut builder = deferred_with_forms(TxVersion::V7, forms);
        for (pool, extra) in [
            (ShieldedPool::Sapling, self.sapling),
            (ShieldedPool::Orchard, self.orchard),
            (ShieldedPool::Ironwood, self.ironwood),
        ] {
            if pool == self.funding_pool {
                add_spend(&mut builder, pool, FUNDS);
                add_change(&mut builder, pool, change);
            }
            for _ in 0..extra.spends {
                add_spend(&mut builder, pool, Zatoshis::ZERO);
            }
            for _ in 0..extra.outputs {
                add_change(&mut builder, pool, Zatoshis::ZERO);
            }
        }
        builder
    }
}

fn arb_bundle_padding() -> impl Strategy<Value = BundlePadding> {
    let pad_to_minimum = proptest::option::of(1..=MAX_REQUIRED_ACTIONS);
    (any::<bool>(), pad_to_minimum).prop_map(|(bundle_required, pad_to_minimum)| BundlePadding {
        bundle_required,
        pad_to_minimum,
    })
}

fn arb_fee_case() -> impl Strategy<Value = FeeCase> {
    let pools = [
        ShieldedPool::Sapling,
        ShieldedPool::Orchard,
        ShieldedPool::Ironwood,
    ];
    (
        proptest::sample::select(pools.to_vec()),
        arb_extra_notes(),
        arb_extra_notes(),
        arb_extra_notes(),
        (0..=MAX_SAPLING_PADDING, 0..=MAX_SAPLING_PADDING),
        arb_bundle_padding(),
        arb_bundle_padding(),
    )
        .prop_map(
            |(
                funding_pool,
                sapling,
                orchard,
                ironwood,
                sapling_padding,
                orchard_padding,
                ironwood_padding,
            )| FeeCase {
                funding_pool,
                sapling,
                orchard,
                ironwood,
                sapling_padding,
                orchard_padding,
                ironwood_padding,
            },
        )
}

/// The key of the Sapling notes that [`add_spend`] spends and [`add_change`] creates.
fn sapling_key() -> ExtendedSpendingKey {
    ExtendedSpendingKey::master(&[1; 32]).expect("the seed yields a valid key")
}

/// Adds the spend of a note of the pool with this value.
fn add_spend(builder: &mut DeferredPcztBuilder<LocalNetwork>, pool: ShieldedPool, value: Zatoshis) {
    match pool {
        ShieldedPool::Sapling => {
            let extsk = sapling_key();
            let fvk = extsk.to_diversifiable_full_viewing_key().fvk().clone();
            let (_, recipient) = extsk.default_address();
            let value = sapling::value::NoteValue::from_raw(value.into_u64());
            let rseed = sapling::Rseed::AfterZip212([2; 32]);
            let note = sapling::Note::from_parts(recipient, value, rseed);
            let position = Position::from(0);
            builder
                .add_sapling_spend::<Infallible>(fvk, note, position)
                .unwrap();
        }
        ShieldedPool::Orchard => {
            let (fvk, note, _) = orchard_note_with_version(NoteVersion::V2, value);
            builder.add_orchard_spend::<Infallible>(fvk, note).unwrap();
        }
        ShieldedPool::Ironwood => {
            let (fvk, note, _) = orchard_note_with_version(NoteVersion::V3, value);
            builder.add_ironwood_spend::<Infallible>(fvk, note).unwrap();
        }
    }
}

/// Adds an output of the pool with this value, to the key that [`add_spend`] spends from.
fn add_change(
    builder: &mut DeferredPcztBuilder<LocalNetwork>,
    pool: ShieldedPool,
    value: Zatoshis,
) {
    let memo = MemoBytes::empty();
    let sk = SpendingKey::from_bytes([7; 32]).unwrap();
    let fvk = FullViewingKey::from(&sk);
    let recipient = fvk.address_at(0u32, Scope::External);
    match pool {
        ShieldedPool::Sapling => {
            let extsk = sapling_key();
            let (_, recipient) = extsk.default_address();
            builder
                .add_sapling_output::<Infallible>(None, recipient, value, memo)
                .unwrap();
        }
        ShieldedPool::Orchard => builder
            .add_orchard_change_output::<Infallible>(fvk, None, recipient, value, memo)
            .unwrap(),
        ShieldedPool::Ironwood => builder
            .add_ironwood_output::<Infallible>(None, recipient, value, memo)
            .unwrap(),
    }
}

proptest! {
    /// The fee pays for exactly the bundles that are built, whichever pools the transaction uses
    /// and however they are padded, and it is the fee that the PCZT records.
    #[test]
    fn deferred_fee_pays_for_the_built_bundles(case in arb_fee_case()) {
        let zip317_rule = zip317::FeeRule::standard();
        let fee = case.builder(FUNDS).get_fee(&zip317_rule).unwrap();
        let change = (FUNDS - fee).unwrap();

        let builder = case.builder(change);
        let fee_with_change = builder.get_fee(&zip317_rule).unwrap();
        let parts = builder
            .build_for_pczt(UnwrapErr(SysRng), &zip317_rule)
            .unwrap()
            .pczt_parts;
        let exp_fee = built_fee(&parts);

        prop_assert_eq!(fee, exp_fee);
        prop_assert_eq!(fee_with_change, exp_fee);
        prop_assert_eq!(parts.fee(), exp_fee);
    }

    /// A transaction that leaves more or less than the fee is refused, and the error gives the
    /// difference.
    #[test]
    fn deferred_build_refuses_an_inexact_fee(
        case in arb_fee_case(),
        exp_difference in 1..=MAX_FEE_DIFFERENCE,
    ) {
        let zip317_rule = zip317::FeeRule::standard();
        let difference = Zatoshis::const_from_u64(exp_difference);
        let exp_balance = ZatBalance::from(difference);
        let fee = case.builder(FUNDS).get_fee(&zip317_rule).unwrap();
        let change = (FUNDS - fee).unwrap();
        let too_much_change = (change + difference).unwrap();
        let too_little_change = (change - difference).unwrap();

        let underpaid = case
            .builder(too_much_change)
            .build_for_pczt(UnwrapErr(SysRng), &zip317_rule);
        let overpaid = case
            .builder(too_little_change)
            .build_for_pczt(UnwrapErr(SysRng), &zip317_rule);

        prop_assert!(matches!(underpaid, Err(Error::InsufficientFunds(b)) if b == exp_balance));
        prop_assert!(matches!(overpaid, Err(Error::ChangeRequired(b)) if b == exp_balance));
    }

    /// The fee is the marginal fee for each action of the padded bundles, and for the larger of the
    /// numbers of padded Sapling spends and outputs. An Ironwood spend and output share an action.
    /// An Orchard spend and output do not, because Orchard refuses cross-address transfers.
    #[test]
    fn deferred_fee_is_the_marginal_fee_per_padded_action(
        sapling in arb_extra_notes(),
        orchard in arb_extra_notes(),
        ironwood in arb_extra_notes(),
        sapling_padding in (0..=MAX_SAPLING_PADDING, 0..=MAX_SAPLING_PADDING),
        min_orchard_actions in 1..=MAX_REQUIRED_ACTIONS,
        min_ironwood_actions in 1..=MAX_REQUIRED_ACTIONS,
    ) {
        // Every bundle is present: the funds are in Sapling, and the other two are required.
        let required = |min_actions| BundlePadding {
            bundle_required: true,
            pad_to_minimum: Some(min_actions),
        };
        let case = FeeCase {
            funding_pool: ShieldedPool::Sapling,
            sapling,
            orchard,
            ironwood,
            sapling_padding,
            orchard_padding: required(min_orchard_actions),
            ironwood_padding: required(min_ironwood_actions),
        };
        let zip317_rule = zip317::FeeRule::standard();
        let (params, height) = network();
        let (min_spends, min_outputs) = sapling_padding;
        let sapling_spends = usize::from(min_spends).max(1 + sapling.spends);
        let sapling_outputs = usize::from(min_outputs).max(1 + sapling.outputs);
        let orchard_actions =
            usize::from(min_orchard_actions).max(orchard.spends + orchard.outputs);
        let ironwood_actions =
            usize::from(min_ironwood_actions).max(ironwood.spends.max(ironwood.outputs));
        let logical_actions =
            sapling_spends.max(sapling_outputs) + orchard_actions + ironwood_actions;
        let exp_fee = (zip317::marginal_fee(&params, height) * logical_actions).unwrap();

        let fee = case.builder(FUNDS).get_fee(&zip317_rule).unwrap();

        prop_assert_eq!(fee, exp_fee);
    }
}

/// A builder without spends or outputs reports the minimum fee, whatever Sapling padding it has.
#[test]
fn deferred_fee_without_bundles_is_the_minimum_fee() {
    let zip317_rule = zip317::FeeRule::standard();
    let (params, height) = network();
    let exp_fee = zip317::minimum_fee(&params, height);
    let padding = Padding::new(MAX_SAPLING_PADDING, MAX_SAPLING_PADDING);

    let fee = deferred(TxVersion::V7).get_fee(&zip317_rule).unwrap();
    let padded_fee = deferred_with_sapling_padding(TxVersion::V7, padding)
        .get_fee(&zip317_rule)
        .unwrap();

    assert_eq!(fee, exp_fee);
    assert_eq!(padded_fee, exp_fee);
}

#[cfg(feature = "transparent-inputs")]
#[test]
fn v7_pczt_rechecks_current_transparent_amounts_and_fee() {
    const FEE: Zatoshis = Zatoshis::const_from_u64(1);
    let mut builder = with_input(ordinary(TxVersion::V7), OutPoint::fake(), NOTE_VALUE);
    builder
        .add_transparent_output(
            &TransparentAddress::PublicKeyHash([0; 20]),
            (NOTE_VALUE - FEE).unwrap(),
        )
        .unwrap();
    let (_, height) = network();
    let mut parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &fixed::FeeRule::non_standard(FEE))
        .unwrap()
        .pczt_parts;
    parts
        .check_v7_builder_rules_inner::<Infallible>(height)
        .unwrap();
    assert_eq!(parts.fee(), FEE);
    parts = parts.with_v7_amounts(Zatoshis::ZERO, Zatoshis::ZERO);
    assert!(matches!(
        parts.check_v7_builder_rules_inner::<Infallible>(height),
        Err(Error::PcztBalance(TransactionBalanceError::ValueImbalance))
    ));
    parts = parts.with_v7_amounts(FEE, Zatoshis::ZERO);
    parts.transparent = None;
    assert!(matches!(
        parts.check_v7_builder_rules_inner::<Infallible>(height),
        Err(Error::PcztBalance(TransactionBalanceError::ValueImbalance))
    ));
}

#[cfg(feature = "transparent-inputs")]
#[test]
fn v7_pczt_validation_uses_stored_fee_and_zip233_amount() {
    const FEE: Zatoshis = Zatoshis::const_from_u64(3);
    const ZIP233: Zatoshis = Zatoshis::const_from_u64(7);
    let (_, height) = network();
    let mut builder = with_input(ordinary(TxVersion::V7), OutPoint::fake(), NOTE_VALUE);
    builder.set_zip233_amount(ZIP233);
    builder
        .add_transparent_output(
            &TransparentAddress::PublicKeyHash([0; 20]),
            ((NOTE_VALUE - FEE).unwrap() - ZIP233).unwrap(),
        )
        .unwrap();
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &fixed::FeeRule::non_standard(FEE))
        .unwrap()
        .pczt_parts;
    assert_eq!(parts.fee(), FEE);
    assert_eq!(parts.zip233_amount(), ZIP233);
    parts
        .check_v7_builder_rules_inner::<Infallible>(height)
        .unwrap();
    let parts = parts.with_v7_amounts(FEE, Zatoshis::ZERO);
    assert!(matches!(
        parts.check_v7_builder_rules_inner::<Infallible>(height),
        Err(Error::PcztBalance(TransactionBalanceError::ValueImbalance))
    ));
}

#[test]
fn deferred_v7_pczt_preserves_nonzero_fee() {
    const FEE: Zatoshis = Zatoshis::const_from_u64(3);
    let (fvk, note, _) = orchard_note_with_version(NoteVersion::V3, NOTE_VALUE);
    let recipient = fvk.address_at(0u32, Scope::External);
    let mut builder = deferred(TxVersion::V7);
    builder.add_ironwood_spend::<Infallible>(fvk, note).unwrap();
    builder
        .add_ironwood_output::<Infallible>(
            None,
            recipient,
            (NOTE_VALUE - FEE).unwrap(),
            MemoBytes::empty(),
        )
        .unwrap();
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &fixed::FeeRule::non_standard(FEE))
        .unwrap()
        .pczt_parts;
    assert_eq!(parts.fee(), FEE);
    assert_eq!(parts.zip233_amount(), Zatoshis::ZERO);
    let (_, height) = network();
    parts
        .check_v7_builder_rules_inner::<Infallible>(height)
        .unwrap();
}
