use core::convert::Infallible;

use incrementalmerkletree::{Position, witness::IncrementalWitness};
use orchard::{
    bundle::BundleVersion,
    keys::{FullViewingKey, Scope, SpendingKey},
    note::NoteVersion,
};
use proptest::prelude::*;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use sapling::{
    builder::{BundleType, Padding},
    zip32::{ExtendedSpendingKey, testing::arb_extended_spending_key},
};
use transparent::address::TransparentAddress;
use zcash_protocol::{
    ShieldedPool,
    consensus::{
        BlockHeight, MAX_TX_EXPIRY_HEIGHT, NetworkUpgrade, Parameters, ZIP212_GRACE_PERIOD,
    },
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::{COIN, ZatBalance, Zatoshis},
};

use super::{
    BuildConfig, Builder, BundlePadding, DeferredPcztBuilder, Error, PcztParts, PcztResult,
    tests::{nu6_3_test_network, nu8_test_network, orchard_note_with_version},
};
use crate::transaction::{
    TxVersion, V7ConsensusError,
    fees::{FeeRule, fixed, transparent::InputSize, zip317},
};

#[cfg(feature = "transparent-inputs")]
use {
    crate::transaction::TransactionBalanceError,
    transparent::{builder::TransparentSigningSet, bundle::OutPoint, bundle::TxOut},
};

/// A shielded note's value, transferred in full under the zero-fee fixture.
const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);

/// The largest number of Sapling spends or outputs that the tests pad a bundle to.
const MAX_SAPLING_PADDING: usize = 16;

/// The actions of a bundle with one spend and one output, under [`BundlePadding::DEFAULT`].
const TRANSFER_ACTIONS: usize = 2;

/// The largest number of actions that the tests pad a required bundle to.
const MAX_REQUIRED_ACTIONS: u8 = 8;

/// The value of the only note with a value in a [`FeeCase`], which pays the fee of any of them.
const FUNDS: Zatoshis = Zatoshis::const_from_u64(COIN);

/// The largest number of zero-valued spends, and of zero-valued outputs, that a [`FeeCase`] adds to
/// a pool.
const MAX_EXTRA_NOTES: usize = 3;

/// The largest difference, in zatoshis, between the fee that a test leaves and the fee due.
const MAX_FEE_DIFFERENCE: u64 = 1_000;

fn fee_rule() -> fixed::FeeRule {
    fixed::FeeRule::non_standard(Zatoshis::ZERO)
}

/// A network on which NU7 activates at the NU8 activation height of [`nu8_test_network`], and
/// NU8 activates [`ZIP212_GRACE_PERIOD`] blocks later, together with its NU8 activation height.
fn network() -> (LocalNetwork, BlockHeight) {
    let nu7 = nu8_test_network()
        .activation_height(NetworkUpgrade::Nu8)
        .expect("the NU8 test network activates NU8");
    let nu8 = nu7 + ZIP212_GRACE_PERIOD;
    let params = nu6_3_test_network()
        .activating_through(NetworkUpgrade::Nu7, nu7)
        .and_then(|network| network.activating_through(NetworkUpgrade::Nu8, nu8))
        .expect("the activation heights are in activation order");
    (params, nu8)
}

fn ordinary(version: TxVersion) -> Builder<LocalNetwork, ()> {
    let (params, height) = network();
    let mut builder = Builder::new(
        params,
        height,
        BuildConfig::Standard {
            sapling_anchor: Some(sapling::Anchor::empty_tree()),
            orchard_anchor: Some(orchard::Anchor::empty_tree()),
            ironwood_anchor: Some(orchard::Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder.propose_version::<Infallible>(version).unwrap();
    builder
}

fn deferred(version: TxVersion) -> DeferredPcztBuilder<LocalNetwork> {
    deferred_with_padding(version, BundlePadding::DEFAULT, BundlePadding::DEFAULT)
}

fn deferred_with_padding(
    version: TxVersion,
    orchard_padding: BundlePadding,
    ironwood_padding: BundlePadding,
) -> DeferredPcztBuilder<LocalNetwork> {
    let (params, height) = network();
    let mut builder =
        DeferredPcztBuilder::new::<Infallible>(params, height, orchard_padding, ironwood_padding)
            .unwrap();
    builder.propose_version::<Infallible>(version).unwrap();
    builder
}

/// Returns the ZIP 317 fee of a transaction with only these shielded spends, outputs and actions.
fn shielded_fee(
    sapling_spends: usize,
    sapling_outputs: usize,
    orchard_actions: usize,
    ironwood_actions: usize,
) -> Zatoshis {
    let (params, height) = network();
    let transparent_input_sizes: [InputSize; 0] = [];
    let transparent_output_sizes: [usize; 0] = [];
    zip317::FeeRule::standard()
        .fee_required(
            &params,
            height,
            transparent_input_sizes,
            transparent_output_sizes,
            sapling_spends,
            sapling_outputs,
            orchard_actions,
            ironwood_actions,
        )
        .unwrap()
}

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
    sapling_padding: (usize, usize),
    orchard_padding: BundlePadding,
    ironwood_padding: BundlePadding,
}

impl FeeCase {
    /// Returns a builder with these contents, in which the change has the value `change`.
    fn builder(&self, change: Zatoshis) -> DeferredPcztBuilder<LocalNetwork> {
        let (min_spends, min_outputs) = self.sapling_padding;
        let sapling_padding = Padding::new(min_spends, min_outputs);
        let mut builder =
            deferred_with_padding(TxVersion::V7, self.orchard_padding, self.ironwood_padding)
                .with_sapling_padding(sapling_padding);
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

/// Returns the numbers of Orchard and Ironwood actions of the PCZT.
fn action_counts(parts: &PcztParts<LocalNetwork>) -> (usize, usize) {
    let orchard_actions = parts.orchard.as_ref().map_or(0, |b| b.actions().len());
    let ironwood_actions = parts.ironwood.as_ref().map_or(0, |b| b.actions().len());
    (orchard_actions, ironwood_actions)
}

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

#[test]
fn deferred_v7_selection_checks_target_height() {
    let (params, height) = network();
    let before_v6 = params.activation_height(NetworkUpgrade::Nu6_3).unwrap() - 1;
    assert!(matches!(
        DeferredPcztBuilder::new::<Infallible>(
            params,
            before_v6,
            BundlePadding::DEFAULT,
            BundlePadding::DEFAULT,
        ),
        Err(Error::AnchorDeferralUnsupported(TxVersion::V5))
    ));
    for target in [height - 1, height, height + 1] {
        let mut builder = DeferredPcztBuilder::new::<Infallible>(
            params,
            target,
            BundlePadding::DEFAULT,
            BundlePadding::DEFAULT,
        )
        .unwrap()
        .with_expiry_height(height + 1);
        assert_eq!(builder.tx_version, TxVersion::V6);
        let result = builder.propose_version::<Infallible>(TxVersion::V7);
        if target < height {
            assert!(matches!(
                result,
                Err(Error::TargetIncompatible(_, TxVersion::V7, None))
            ));
            assert_eq!(builder.tx_version, TxVersion::V6);
        } else {
            result.unwrap();
            assert_eq!(builder.tx_version, TxVersion::V7);
            builder
                .propose_version::<Infallible>(TxVersion::V6)
                .unwrap();
        }
        assert!(matches!(
            builder.propose_version::<Infallible>(TxVersion::V5),
            Err(Error::AnchorDeferralUnsupported(TxVersion::V5))
        ));
        assert_eq!(builder.tx_version, TxVersion::V6);
    }
}

#[cfg(zcash_unstable = "nutachyon")]
#[test]
fn deferred_v7_selection_accepts_nutachyon() {
    let (params, nu8) = network();
    let height = nu8 + 1;
    let params = params
        .activating_through(NetworkUpgrade::NuTachyon, height)
        .expect("NuTachyon activates after NU8");
    let mut builder = DeferredPcztBuilder::new::<Infallible>(
        params,
        height,
        BundlePadding::DEFAULT,
        BundlePadding::DEFAULT,
    )
    .unwrap();
    assert_eq!(builder.tx_version, TxVersion::V7);
    builder
        .propose_version::<Infallible>(TxVersion::V6)
        .unwrap();
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    assert_eq!(builder.tx_version, TxVersion::V7);
}

/// From NU8, the deferred builder refuses Sapling outputs worth more than the Sapling spends in
/// every transaction version it supports. Just before NU8 it reaches the balance check instead.
#[test]
fn deferred_sapling_pool_deposit_is_refused_from_nu8() {
    let (params, nu8) = network();
    let recipient = ExtendedSpendingKey::master(&[1; 32])
        .expect("the seed yields a valid key")
        .default_address()
        .1;
    let build = |target_height, version| {
        let orchard_padding = BundlePadding::DEFAULT;
        let ironwood_padding = BundlePadding::DEFAULT;
        let mut builder = DeferredPcztBuilder::new::<Infallible>(
            params,
            target_height,
            orchard_padding,
            ironwood_padding,
        )
        .unwrap();
        builder.propose_version::<Infallible>(version).unwrap();
        let ovk = None;
        let memo = MemoBytes::empty();
        builder
            .add_sapling_output::<Infallible>(ovk, recipient, NOTE_VALUE, memo)
            .unwrap();
        builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule())
    };
    for version in [TxVersion::V6, TxVersion::V7] {
        assert!(matches!(
            build(nu8, version),
            Err(Error::SaplingPoolDeposit { value_balance })
                if value_balance == -ZatBalance::from(NOTE_VALUE)
        ));
    }
    assert!(matches!(
        build(nu8 - 1, TxVersion::V6),
        Err(Error::InsufficientFunds(missing)) if missing == ZatBalance::from(NOTE_VALUE)
    ));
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
        let sapling_spends = min_spends.max(1 + sapling.spends);
        let default_outputs = BundleType::DEFAULT
            .num_outputs(1 + sapling.spends, 1 + sapling.outputs)
            .unwrap();
        let sapling_outputs = min_outputs.max(default_outputs);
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
    let builder = deferred(TxVersion::V7);

    let fee = builder.get_fee(&zip317_rule).unwrap();
    let padded_fee = builder
        .with_sapling_padding(padding)
        .get_fee(&zip317_rule)
        .unwrap();

    assert_eq!(fee, exp_fee);
    assert_eq!(padded_fee, exp_fee);
}

/// A Sapling spend without its witness needs V7, whichever of the two is chosen first.
#[test]
fn deferred_sapling_spend_requires_v7() {
    let extsk = ExtendedSpendingKey::master(&[1; 32]).expect("the seed yields a valid key");
    let fvk = extsk.to_diversifiable_full_viewing_key().fvk().clone();
    let (_, recipient) = extsk.default_address();
    let value = sapling::value::NoteValue::from_raw(NOTE_VALUE.into_u64());
    let rseed = sapling::Rseed::AfterZip212([2; 32]);
    let note = sapling::Note::from_parts(recipient, value, rseed);
    let position = Position::from(0);
    let mut builder = deferred(TxVersion::V6);
    let result = builder.add_sapling_spend::<Infallible>(fvk.clone(), note.clone(), position);
    assert!(matches!(
        result,
        Err(Error::SaplingWitnessDeferralUnsupported(TxVersion::V6))
    ));

    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    builder
        .add_sapling_spend::<Infallible>(fvk, note, position)
        .unwrap();
    assert!(matches!(
        builder.propose_version::<Infallible>(TxVersion::V6),
        Err(Error::SaplingWitnessDeferralUnsupported(TxVersion::V6))
    ));
    assert_eq!(builder.tx_version, TxVersion::V7);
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

#[test]
fn deferred_v7_selection_checks_expiry_height() {
    for expiry in [BlockHeight::from_u32(0), MAX_TX_EXPIRY_HEIGHT] {
        let mut builder = deferred(TxVersion::V6).with_expiry_height(expiry);
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
    }
    let mut builder = deferred(TxVersion::V6).with_expiry_height(MAX_TX_EXPIRY_HEIGHT + 1);
    assert!(matches!(
        builder.propose_version::<Infallible>(TxVersion::V7),
        Err(Error::InvalidExpiryHeight { .. })
    ));
    assert_eq!(builder.tx_version, TxVersion::V6);
}

#[test]
fn v7_pczt_empty_parts_rejected_without_changing_legacy_formats() {
    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let result = ordinary(version).build_for_pczt(UnwrapErr(SysRng), &fee_rule());
        if version == TxVersion::V7 {
            assert!(matches!(
                result,
                Err(Error::V7Consensus(
                    V7ConsensusError::MissingInputSideCondition
                ))
            ));
        } else {
            assert_eq!(result.unwrap().pczt_parts.version, version);
        }
    }
    for version in [TxVersion::V6, TxVersion::V7] {
        let result = deferred(version).build_for_pczt(UnwrapErr(SysRng), &fee_rule());
        if version == TxVersion::V7 {
            assert!(matches!(
                result,
                Err(Error::V7Consensus(
                    V7ConsensusError::MissingInputSideCondition
                ))
            ));
        } else {
            assert_eq!(result.unwrap().pczt_parts.version, version);
        }
    }
}

#[test]
fn v7_pczt_output_only_requires_input_side() {
    let mut builder = ordinary(TxVersion::V7);
    builder
        .add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), Zatoshis::ZERO)
        .unwrap();
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        Err(Error::V7Consensus(
            V7ConsensusError::MissingInputSideCondition
        ))
    ));
}

#[cfg(feature = "transparent-inputs")]
fn with_input(
    mut builder: Builder<LocalNetwork, ()>,
    prevout: OutPoint,
    value: Zatoshis,
) -> Builder<LocalNetwork, ()> {
    let mut keys = TransparentSigningSet::new();
    let pubkey = keys.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
    builder
        .add_transparent_p2pkh_input(
            pubkey,
            prevout,
            TxOut::new(
                value,
                TransparentAddress::from_pubkey(&pubkey).script().into(),
            ),
        )
        .unwrap();
    builder
}

#[cfg(feature = "transparent-inputs")]
#[test]
fn v7_pczt_fee_only_requires_output_side() {
    let builder = with_input(ordinary(TxVersion::V7), OutPoint::fake(), NOTE_VALUE);
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &fixed::FeeRule::non_standard(NOTE_VALUE),),
        Err(Error::V7Consensus(
            V7ConsensusError::MissingOutputSideCondition
        ))
    ));
}

#[cfg(feature = "transparent-inputs")]
#[test]
fn v7_pczt_null_prevout_rejected() {
    let mut builder = with_input(ordinary(TxVersion::V7), OutPoint::NULL, NOTE_VALUE);
    builder
        .add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), NOTE_VALUE)
        .unwrap();
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        Err(Error::V7Consensus(V7ConsensusError::NullPrevout))
    ));
}

#[cfg(feature = "transparent-inputs")]
#[test]
fn v7_pczt_signature_index_boundaries() {
    let mut keys = TransparentSigningSet::new();
    let pubkey = keys.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
    let recipient = TransparentAddress::from_pubkey(&pubkey);
    let limit = super::MAX_V7_SIGNATURE_COUNT;
    let (_, height) = network();
    for (version, count) in [
        (TxVersion::V7, limit),
        (TxVersion::V7, limit + 1),
        (TxVersion::V6, limit + 1),
    ] {
        let mut builder = ordinary(version);
        for index in 0..count {
            builder
                .add_transparent_p2pkh_input(
                    pubkey,
                    OutPoint::new([1; 32], u32::try_from(index).unwrap()),
                    TxOut::new(Zatoshis::ZERO, recipient.script().into()),
                )
                .unwrap();
        }
        builder
            .add_transparent_output(&recipient, Zatoshis::ZERO)
            .unwrap();
        let result = builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule());
        let error = match (version, count == limit) {
            (TxVersion::V6, _) => {
                let mut parts = result.unwrap().pczt_parts;
                parts.version = TxVersion::V7;
                parts
                    .check_v7_builder_rules_inner::<Infallible>(height)
                    .unwrap_err()
            }
            (_, true) => {
                let parts = result.unwrap().pczt_parts;
                parts
                    .check_v7_builder_rules_inner::<Infallible>(height)
                    .unwrap();
                assert_eq!(parts.transparent.unwrap().inputs().len(), count);
                continue;
            }
            (_, false) => result.unwrap_err(),
        };
        assert!(matches!(
            error,
            Error::TooManySignatureIndices { bundle_type, count: actual }
                if bundle_type == crate::transaction::zip248::BundleType::TRANSPARENT
                    && actual == count
        ));
    }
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
fn v7_pczt_rejects_sapling_deposits() {
    let mut builder = with_input(ordinary(TxVersion::V7), OutPoint::fake(), NOTE_VALUE);
    let (_, sapling_recipient) = sapling::zip32::ExtendedSpendingKey::master(&[0; 32])
        .unwrap()
        .default_address();
    builder
        .add_sapling_output::<Infallible>(None, sapling_recipient, NOTE_VALUE, MemoBytes::empty())
        .unwrap();
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        Err(Error::SaplingPoolDeposit { value_balance }) if value_balance == -NOTE_VALUE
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

#[cfg(feature = "transparent-inputs")]
#[test]
fn v7_pczt_allows_ironwood_deposits_without_proofs() {
    let mut builder = with_input(ordinary(TxVersion::V7), OutPoint::fake(), NOTE_VALUE);
    let fvk = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
    builder
        .add_ironwood_output::<Infallible>(
            None,
            fvk.address_at(0u32, Scope::External),
            NOTE_VALUE,
            MemoBytes::empty(),
        )
        .unwrap();
    let ironwood = builder
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
        .unwrap()
        .pczt_parts
        .ironwood
        .unwrap();
    assert!(ironwood.zkproof().is_none());
}

#[test]
fn v7_pczt_allows_sapling_withdrawal_with_change_and_ironwood_deposit_without_proofs() {
    let (params, height) = network();
    let extsk = sapling::zip32::ExtendedSpendingKey::master(&[0; 32]).unwrap();
    let (_, recipient) = extsk.default_address();
    let note = recipient.create_note(
        sapling::value::NoteValue::from_raw(NOTE_VALUE.into_u64()),
        sapling::Rseed::AfterZip212([0; 32]),
    );
    let mut tree = sapling::CommitmentTree::empty();
    tree.append(sapling::Node::from_cmu(&note.cmu())).unwrap();
    let witness = IncrementalWitness::from_tree(tree).unwrap();
    let mut builder = Builder::new(
        params,
        height,
        BuildConfig::Standard {
            sapling_anchor: Some(witness.root().into()),
            orchard_anchor: None,
            ironwood_anchor: Some(orchard::Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    builder
        .add_sapling_spend::<Infallible>(
            extsk.to_diversifiable_full_viewing_key().fvk().clone(),
            note,
            witness.path().unwrap(),
        )
        .unwrap();
    let half = Zatoshis::from_u64(NOTE_VALUE.into_u64() / 2).unwrap();
    builder
        .add_sapling_output::<Infallible>(None, recipient, half, MemoBytes::empty())
        .unwrap();
    let fvk = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
    builder
        .add_ironwood_output::<Infallible>(
            None,
            fvk.address_at(0u32, Scope::External),
            half,
            MemoBytes::empty(),
        )
        .unwrap();
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
        .unwrap()
        .pczt_parts;
    let sapling = parts.sapling.unwrap();
    assert_eq!(sapling.value_sum().to_raw(), i128::from(half.into_u64()));
    assert_eq!(sapling.spends().len(), 1);
    assert!(!sapling.outputs().is_empty());
    assert!(
        sapling
            .spends()
            .iter()
            .all(|spend| spend.zkproof().is_none())
    );
    assert!(
        sapling
            .outputs()
            .iter()
            .all(|output| output.zkproof().is_none())
    );
    let ironwood = parts.ironwood.unwrap();
    assert_eq!(
        i64::try_from(*ironwood.value_sum()).unwrap(),
        i64::from(-half)
    );
    assert!(ironwood.zkproof().is_none());
}

#[test]
fn v7_pczt_deferred_checks_enabled_sides() {
    let (fvk, note, _) = orchard_note_with_version(NoteVersion::V3, NOTE_VALUE);
    let mut spend_only = deferred(TxVersion::V7);
    spend_only.ironwood_builder = orchard::builder::Builder::new_with_anchor_deferred(
        orchard::builder::BundleType::DEFAULT,
        BundleVersion::ironwood_v3(),
        orchard::bundle::Flags::OUTPUTS_DISABLED,
        orchard::bundle::TxVersion::V6,
    )
    .unwrap();
    spend_only
        .add_ironwood_spend::<Infallible>(fvk.clone(), note)
        .unwrap();
    assert!(matches!(
        spend_only.build_for_pczt(UnwrapErr(SysRng), &fixed::FeeRule::non_standard(NOTE_VALUE)),
        Err(Error::V7Consensus(
            V7ConsensusError::MissingOutputSideCondition
        ))
    ));

    let mut output_only = deferred(TxVersion::V7);
    output_only.ironwood_builder = orchard::builder::Builder::new_with_anchor_deferred(
        orchard::builder::BundleType::DEFAULT,
        BundleVersion::ironwood_v3(),
        orchard::bundle::Flags::SPENDS_DISABLED,
        orchard::bundle::TxVersion::V6,
    )
    .unwrap();
    output_only
        .add_ironwood_output::<Infallible>(
            None,
            fvk.address_at(0u32, Scope::External),
            Zatoshis::ZERO,
            MemoBytes::empty(),
        )
        .unwrap();
    assert!(matches!(
        output_only.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        Err(Error::V7Consensus(
            V7ConsensusError::MissingInputSideCondition
        ))
    ));
}

#[test]
fn v7_pczt_builders_reject_negative_orchard_balance() {
    let (fvk, note, path) = orchard_note_with_version(NoteVersion::V3, NOTE_VALUE);
    let recipient = fvk.address_at(0u32, Scope::External);
    let mut ordinary = ordinary(TxVersion::V7);
    ordinary.ironwood_builder = Some(
        orchard::builder::Builder::new(
            orchard::builder::BundleType::DEFAULT,
            BundleVersion::ironwood_v3(),
            BundleVersion::ironwood_v3().default_flags(),
            path.root(note.commitment().into()),
        )
        .unwrap(),
    );
    ordinary
        .add_ironwood_spend::<Infallible>(fvk.clone(), note, path)
        .unwrap();
    ordinary
        .add_orchard_change_output::<Infallible>(
            fvk.clone(),
            None,
            recipient,
            NOTE_VALUE,
            MemoBytes::empty(),
        )
        .unwrap();
    let mut deferred = deferred(TxVersion::V7);
    let (_, note, _) = orchard_note_with_version(NoteVersion::V3, NOTE_VALUE);
    deferred
        .add_ironwood_spend::<Infallible>(fvk.clone(), note)
        .unwrap();
    deferred
        .add_orchard_change_output::<Infallible>(
            fvk,
            None,
            recipient,
            NOTE_VALUE,
            MemoBytes::empty(),
        )
        .unwrap();
    for result in [
        ordinary.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        deferred.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
    ] {
        assert!(matches!(
            result,
            Err(Error::V7Consensus(V7ConsensusError::OrchardPoolBalanceNegative { value }))
                if value == -NOTE_VALUE
        ));
    }
}

fn assert_unproven_migration(parts: PcztParts<LocalNetwork>, deferred: bool) {
    let (_, height) = network();
    parts
        .check_v7_builder_rules_inner::<Infallible>(height)
        .unwrap();
    let orchard = parts.orchard.unwrap();
    let ironwood = parts.ironwood.unwrap();
    assert!(orchard.zkproof().is_none());
    assert!(ironwood.zkproof().is_none());
    assert!(orchard.bsk().is_none());
    assert!(ironwood.bsk().is_none());
    assert_eq!(orchard.anchor().is_none(), deferred);
    assert_eq!(ironwood.anchor().is_none(), deferred);
    assert_eq!(
        ZatBalance::from_i64(i64::try_from(*orchard.value_sum()).unwrap()).unwrap(),
        NOTE_VALUE.into(),
    );
    assert_eq!(
        ZatBalance::from_i64(i64::try_from(*ironwood.value_sum()).unwrap()).unwrap(),
        -NOTE_VALUE,
    );
}

#[test]
fn v7_pczt_builders_allow_proof_free_orchard_migration() {
    let (fvk, note, path) = orchard_note_with_version(NoteVersion::V2, NOTE_VALUE);
    let recipient = fvk.address_at(0u32, Scope::External);
    let mut ordinary = ordinary(TxVersion::V7);
    ordinary.orchard_builder = Some(
        orchard::builder::Builder::new(
            orchard::builder::BundleType::DEFAULT,
            BundleVersion::orchard_v3(),
            BundleVersion::orchard_v3().default_flags(),
            path.root(note.commitment().into()),
        )
        .unwrap(),
    );
    ordinary
        .add_orchard_spend::<Infallible>(fvk.clone(), note, path)
        .unwrap();
    ordinary
        .add_ironwood_output::<Infallible>(None, recipient, NOTE_VALUE, MemoBytes::empty())
        .unwrap();
    let mut deferred = deferred(TxVersion::V7);
    let (_, note, _) = orchard_note_with_version(NoteVersion::V2, NOTE_VALUE);
    deferred.add_orchard_spend::<Infallible>(fvk, note).unwrap();
    deferred
        .add_ironwood_output::<Infallible>(None, recipient, NOTE_VALUE, MemoBytes::empty())
        .unwrap();
    assert_unproven_migration(
        ordinary
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
            .unwrap()
            .pczt_parts,
        false,
    );
    assert_unproven_migration(
        deferred
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
            .unwrap()
            .pczt_parts,
        true,
    );
}

#[test]
fn v7_pczt_validation_checks_target_height_not_expiry() {
    let (params, height) = network();
    let mut parts = PcztParts::from_parts(
        params,
        TxVersion::V7,
        zcash_protocol::consensus::BranchId::Nu8,
        0,
        height + 1,
        None,
        None,
        None,
        None,
    );
    assert!(matches!(
        parts.check_v7_builder_rules_inner::<Infallible>(height - 1),
        Err(Error::V7Consensus(
            V7ConsensusError::NotActivatedAtHeight { .. }
        ))
    ));
    parts.expiry_height = MAX_TX_EXPIRY_HEIGHT + 1;
    assert!(matches!(
        parts.check_v7_builder_rules_inner::<Infallible>(height),
        Err(Error::V7Consensus(
            V7ConsensusError::InvalidExpiryHeight { .. }
        ))
    ));
}
