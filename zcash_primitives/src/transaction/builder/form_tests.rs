//! Tests of the builders that build the bundle forms that their caller states.

use alloc::vec::Vec;
use core::{convert::Infallible, fmt};

use incrementalmerkletree::witness::IncrementalWitness;
use orchard::{
    builder::testing::arb_shared_anchor_notes,
    bundle::BundleVersion,
    keys::{FullViewingKey, Scope, SpendingKey},
    note::NoteVersion,
    value::NoteValue,
};
use proptest::{array::uniform32, collection::vec, option, prelude::*, sample::select};
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use sapling::{
    builder::Padding,
    prover::mock::{MockOutputProver, MockSpendProver},
    zip32::{ExtendedSpendingKey, testing::arb_extended_spending_key},
};
use transparent::{
    address::{TransparentAddress, testing::arb_transparent_addr},
    builder::{NoPqKeys, TransparentSigningSet},
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters, ZIP212_GRACE_PERIOD},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::{ZatBalance, Zatoshis},
    zip218::ShieldedCounts,
};

use super::{
    ActionBundleForm, ActionOutputs, BuildConfig, BuildResult, Builder, BundleAnchors,
    BundleContents, BundleForms, BundlePadding, DeferredPcztBuilder, Error, FeeRule, PcztResult,
    ShieldedContents,
};
use crate::transaction::{
    Transaction, TxVersion,
    fees::{
        transparent::InputSize,
        zip317::{self, P2PKH_STANDARD_OUTPUT_SIZE},
    },
};

mod action_bundles;
mod counts;
mod refusals;
mod sapling_bundles;
mod sides;

/// Every shielded value pool.
const SHIELDED_POOLS: [ShieldedPool; 3] = [
    ShieldedPool::Sapling,
    ShieldedPool::Orchard,
    ShieldedPool::Ironwood,
];

/// The largest minimum number of spends, outputs or actions of a form for which these tests build a
/// bundle with arbitrary contents.
const MAX_PADDING: u8 = 5;

/// The value of each note that the tests spend. One note pays the fee of every transaction here.
const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000_000);

/// The most notes of one value pool that a test spends.
const MAX_SPENDS: usize = 3;

/// The epochs of [`network`] in which the Ironwood pool is active, with the transaction versions
/// that can hold an Orchard bundle there.
const IRONWOOD_EPOCHS: [(NetworkUpgrade, &[TxVersion]); 3] = [
    (NetworkUpgrade::Nu6_3, &[TxVersion::V5, TxVersion::V6]),
    (NetworkUpgrade::Nu7, &[TxVersion::V5, TxVersion::V6]),
    (
        NetworkUpgrade::Nu8,
        &[TxVersion::V5, TxVersion::V6, TxVersion::V7],
    ),
];

/// A network on which the grace period of ZIP 212 ends one block before NU6.3 activates, so that a
/// PCZT can have Sapling outputs at that block and from then on.
fn network() -> LocalNetwork {
    let nu6_2 = BlockHeight::from_u32(1);
    let nu6_3 = nu6_2 + ZIP212_GRACE_PERIOD + 1;
    LocalNetwork::new(&[
        (NetworkUpgrade::Nu6_2, nu6_2),
        (NetworkUpgrade::Nu6_3, nu6_3),
        (NetworkUpgrade::Nu7, nu6_3 + 1),
        (NetworkUpgrade::Nu8, nu6_3 + 2),
    ])
    .expect("the heights are in activation order")
}

/// Returns the height at which `upgrade` activates on [`network`].
fn activation(upgrade: NetworkUpgrade) -> BlockHeight {
    network()
        .activation_height(upgrade)
        .expect("the network activates the upgrade")
}

/// The notes of an account in the Orchard or in the Ironwood pool, with the anchor of their
/// witnesses.
#[derive(Clone, Debug)]
struct ActionNotes {
    sk: SpendingKey,
    notes: Vec<(orchard::Note, orchard::tree::MerklePath)>,
    anchor: orchard::Anchor,
}

/// Notes of one value in each shielded value pool.
#[derive(Clone, Debug)]
struct Wallet {
    extsk: ExtendedSpendingKey,
    sapling: Vec<(sapling::Note, sapling::MerklePath)>,
    sapling_anchor: sapling::Anchor,
    orchard: ActionNotes,
    ironwood: ActionNotes,
}

impl Wallet {
    /// Returns the notes in the Orchard or in the Ironwood pool.
    fn actions(&self, pool: ShieldedPool) -> &ActionNotes {
        match pool {
            ShieldedPool::Sapling => panic!("a Sapling note is not spent in an Action"),
            ShieldedPool::Orchard => &self.orchard,
            ShieldedPool::Ironwood => &self.ironwood,
        }
    }

    /// Returns the anchors of these notes.
    fn anchors(&self) -> BundleAnchors {
        BundleAnchors::NONE
            .with_sapling(Some(self.sapling_anchor))
            .with_orchard(Some(self.orchard.anchor))
            .with_ironwood(Some(self.ironwood.anchor))
    }

    /// Returns a configuration with the anchors of these notes and one padding for both bundles
    /// that have Actions.
    fn build_config(&self, padding: BundlePadding) -> BuildConfig {
        BuildConfig::Standard {
            sapling_anchor: Some(self.sapling_anchor),
            orchard_anchor: Some(self.orchard.anchor),
            ironwood_anchor: Some(self.ironwood.anchor),
            orchard_padding: padding,
            ironwood_padding: padding,
        }
    }

    /// Returns a builder with these forms.
    fn builder(
        &self,
        target_height: BlockHeight,
        version: TxVersion,
        forms: BundleForms,
    ) -> Builder<LocalNetwork, ()> {
        let mut builder =
            Builder::new_with_forms::<Infallible>(network(), target_height, self.anchors(), forms)
                .unwrap();
        builder.propose_version::<Infallible>(version).unwrap();
        builder
    }
}

/// Returns a deferred builder with these forms.
fn deferred_builder(
    target_height: BlockHeight,
    version: TxVersion,
    forms: BundleForms,
) -> DeferredPcztBuilder<LocalNetwork> {
    let mut builder =
        DeferredPcztBuilder::new_with_forms::<Infallible>(network(), target_height, forms).unwrap();
    builder.propose_version::<Infallible>(version).unwrap();
    builder
}

/// An arbitrary padding of a Sapling bundle, with minimums of at most `max_minimum`.
fn arb_sapling_padding(max_minimum: u8) -> impl Strategy<Value = Padding> {
    (0..=max_minimum, 0..=max_minimum)
        .prop_map(|(min_spends, min_outputs)| Padding::new(min_spends, min_outputs))
}

/// An arbitrary padding of an Orchard or an Ironwood bundle, with a minimum of at most
/// `max_minimum`. The minimum zero is possible too.
fn arb_action_padding(max_minimum: u8) -> impl Strategy<Value = BundlePadding> {
    (any::<bool>(), option::of(0..=max_minimum)).prop_map(|(bundle_required, pad_to_minimum)| {
        BundlePadding {
            bundle_required,
            pad_to_minimum,
        }
    })
}

fn arb_action_outputs() -> impl Strategy<Value = ActionOutputs> {
    select(vec![ActionOutputs::Enabled, ActionOutputs::Disabled])
}

/// The pools whose bundles have Actions.
fn arb_action_pool() -> impl Strategy<Value = ShieldedPool> {
    select(vec![ShieldedPool::Orchard, ShieldedPool::Ironwood])
}

/// Returns the forms in which the bundle of `pool` has the form `form`, and the other bundles have
/// their default forms.
fn with_action_form(pool: ShieldedPool, form: ActionBundleForm) -> BundleForms {
    let default = ActionBundleForm::DEFAULT;
    match pool {
        ShieldedPool::Sapling => panic!("a Sapling bundle has no Actions"),
        ShieldedPool::Orchard => BundleForms::new(Padding::DEFAULT, form, default),
        ShieldedPool::Ironwood => BundleForms::new(Padding::DEFAULT, default, form),
    }
}

/// Returns the default forms, except that the outputs of the bundle of `pool` are disabled.
fn disabling_outputs(pool: ShieldedPool) -> BundleForms {
    with_action_form(
        pool,
        ActionBundleForm::new(BundlePadding::DEFAULT, ActionOutputs::Disabled),
    )
}

/// The forms in which a Sapling bundle has no dummies, and the other bundles have their default
/// forms.
const WITHOUT_SAPLING_PADDING: BundleForms = BundleForms::new(
    Padding::new(0, 0),
    ActionBundleForm::DEFAULT,
    ActionBundleForm::DEFAULT,
);

fn arb_action_notes(value: Zatoshis, version: NoteVersion) -> impl Strategy<Value = ActionNotes> {
    let value = NoteValue::from_raw(value.into_u64());
    arb_shared_anchor_notes(vec![value; MAX_SPENDS], version)
        .prop_map(|(sk, notes, anchor)| ActionNotes { sk, notes, anchor })
}

/// A wallet with [`MAX_SPENDS`] notes of the value [`NOTE_VALUE`] in each value pool.
fn arb_wallet() -> impl Strategy<Value = Wallet> {
    arb_wallet_of(NOTE_VALUE)
}

/// A wallet with [`MAX_SPENDS`] notes of the given value in each value pool.
fn arb_wallet_of(value: Zatoshis) -> impl Strategy<Value = Wallet> {
    (
        arb_extended_spending_key(),
        vec(uniform32(any::<u8>()), MAX_SPENDS),
        arb_action_notes(value, NoteVersion::V2),
        arb_action_notes(value, NoteVersion::V3),
    )
        .prop_map(move |(extsk, rseeds, orchard, ironwood)| {
            let (_, recipient) = extsk.default_address();
            let value = sapling::value::NoteValue::from_raw(value.into_u64());
            let notes = rseeds
                .into_iter()
                .map(|rseed| recipient.create_note(value, sapling::Rseed::AfterZip212(rseed)))
                .collect::<Vec<_>>();
            let mut tree = sapling::CommitmentTree::empty();
            let mut witnesses: Vec<sapling::IncrementalWitness> = vec![];
            for note in &notes {
                let node = sapling::Node::from_cmu(&note.cmu());
                tree.append(node).unwrap();
                for witness in &mut witnesses {
                    witness.append(node).unwrap();
                }
                witnesses.push(IncrementalWitness::from_tree(tree.clone()).unwrap());
            }
            let sapling_anchor = tree.root().into();
            let sapling = notes
                .into_iter()
                .zip(witnesses.iter().map(|witness| witness.path().unwrap()))
                .collect();
            Wallet {
                extsk,
                sapling,
                sapling_anchor,
                orchard,
                ironwood,
            }
        })
}

/// The operations that [`Builder`] and [`DeferredPcztBuilder`] have in common.
trait AnyBuilder {
    /// Adds the note at `index` of the wallet in `pool` as a spend.
    fn spend(
        &mut self,
        pool: ShieldedPool,
        wallet: &Wallet,
        index: usize,
    ) -> Result<(), Error<Infallible>>;

    /// Adds an output of `value` in `pool`, to an address of the wallet. In the Orchard pool, the
    /// output is a change output, which is the only kind that the pool allows from NU6.3.
    fn output(
        &mut self,
        pool: ShieldedPool,
        wallet: &Wallet,
        value: Zatoshis,
    ) -> Result<(), Error<Infallible>>;

    /// Returns the fee that ZIP 317 gives.
    fn fee(&self) -> Zatoshis;

    fn pczt<FR: FeeRule>(self, fee_rule: &FR)
    -> Result<PcztResult<LocalNetwork>, Error<FR::Error>>;
}

macro_rules! output_method {
    () => {
        fn output(
            &mut self,
            pool: ShieldedPool,
            wallet: &Wallet,
            value: Zatoshis,
        ) -> Result<(), Error<Infallible>> {
            let memo = MemoBytes::empty();
            match pool {
                ShieldedPool::Sapling => {
                    let (_, recipient) = wallet.extsk.default_address();
                    self.add_sapling_output(None, recipient, value, memo)
                }
                ShieldedPool::Orchard => {
                    let fvk = FullViewingKey::from(&wallet.orchard.sk);
                    let recipient = fvk.address_at(0u32, Scope::Internal);
                    self.add_orchard_change_output(fvk, None, recipient, value, memo)
                }
                ShieldedPool::Ironwood => {
                    let fvk = FullViewingKey::from(&wallet.ironwood.sk);
                    let recipient = fvk.address_at(0u32, Scope::External);
                    self.add_ironwood_output(None, recipient, value, memo)
                }
            }
        }

        fn fee(&self) -> Zatoshis {
            self.get_fee(&zip317::FeeRule::standard()).unwrap()
        }

        fn pczt<FR: FeeRule>(
            self,
            fee_rule: &FR,
        ) -> Result<PcztResult<LocalNetwork>, Error<FR::Error>> {
            self.build_for_pczt(UnwrapErr(SysRng), fee_rule)
        }
    };
}

impl AnyBuilder for Builder<LocalNetwork, ()> {
    fn spend(
        &mut self,
        pool: ShieldedPool,
        wallet: &Wallet,
        index: usize,
    ) -> Result<(), Error<Infallible>> {
        match pool {
            ShieldedPool::Sapling => {
                let fvk = wallet
                    .extsk
                    .to_diversifiable_full_viewing_key()
                    .fvk()
                    .clone();
                let (note, path) = wallet.sapling[index].clone();
                self.add_sapling_spend(fvk, note, path)
            }
            ShieldedPool::Orchard => {
                let (note, path) = wallet.orchard.notes[index].clone();
                self.add_orchard_spend(FullViewingKey::from(&wallet.orchard.sk), note, path)
            }
            ShieldedPool::Ironwood => {
                let (note, path) = wallet.ironwood.notes[index].clone();
                self.add_ironwood_spend(FullViewingKey::from(&wallet.ironwood.sk), note, path)
            }
        }
    }

    output_method!();
}

impl AnyBuilder for DeferredPcztBuilder<LocalNetwork> {
    fn spend(
        &mut self,
        pool: ShieldedPool,
        wallet: &Wallet,
        index: usize,
    ) -> Result<(), Error<Infallible>> {
        match pool {
            ShieldedPool::Sapling => {
                let fvk = wallet
                    .extsk
                    .to_diversifiable_full_viewing_key()
                    .fvk()
                    .clone();
                let (note, path) = wallet.sapling[index].clone();
                self.add_sapling_spend(fvk, note, path.position())
            }
            ShieldedPool::Orchard => {
                let (note, _) = wallet.orchard.notes[index];
                self.add_orchard_spend(FullViewingKey::from(&wallet.orchard.sk), note)
            }
            ShieldedPool::Ironwood => {
                let (note, _) = wallet.ironwood.notes[index];
                self.add_ironwood_spend(FullViewingKey::from(&wallet.ironwood.sk), note)
            }
        }
    }

    output_method!();
}

/// A fee rule that gives a constant fee.
struct ConstantFee(Zatoshis);

impl FeeRule for ConstantFee {
    type Error = Infallible;

    fn fee_required<P: Parameters>(
        &self,
        _params: &P,
        _target_height: BlockHeight,
        _transparent_input_sizes: impl IntoIterator<Item = InputSize>,
        _transparent_output_sizes: impl IntoIterator<Item = usize>,
        _sapling_input_count: usize,
        _sapling_output_count: usize,
        _orchard_action_count: usize,
        _ironwood_action_count: usize,
    ) -> Result<Zatoshis, Infallible> {
        Ok(self.0)
    }
}

/// Builds the transaction with the given fee rule and with mock Sapling proofs, and without keys.
fn build_without_keys<FR: FeeRule>(
    builder: Builder<LocalNetwork, ()>,
    fee_rule: &FR,
) -> Result<BuildResult, Error<FR::Error>> {
    builder.build(
        &TransparentSigningSet::new(),
        &NoPqKeys,
        &[],
        &[],
        UnwrapErr(SysRng),
        &MockSpendProver,
        &MockOutputProver,
        fee_rule,
    )
}

/// Returns the counts of a transaction without Sapling bundle and JoinSplits.
fn action_counts(orchard_actions: usize, ironwood_actions: usize) -> ShieldedCounts {
    ShieldedCounts::new(0, 0, orchard_actions, ironwood_actions, 0)
}

/// Returns the ZIP 317 fee of a transaction with these counts and transparent output sizes, and
/// without transparent inputs.
fn fee_for(
    target_height: BlockHeight,
    counts: &ShieldedCounts,
    transparent_outputs: Vec<usize>,
) -> Zatoshis {
    let transparent_inputs: Vec<InputSize> = vec![];
    zip317::FeeRule::standard()
        .fee_required(
            &network(),
            target_height,
            transparent_inputs,
            transparent_outputs,
            counts.sapling_spends(),
            counts.sapling_outputs(),
            counts.orchard_actions(),
            counts.ironwood_actions(),
        )
        .unwrap()
}

/// Returns the counts of the bundles of a PCZT.
fn pczt_counts(result: &PcztResult<LocalNetwork>) -> ShieldedCounts {
    let parts = &result.pczt_parts;
    let sapling = parts.sapling.as_ref();
    ShieldedCounts::new(
        sapling.map_or(0, |b| b.spends().len()),
        sapling.map_or(0, |b| b.outputs().len()),
        parts.orchard.as_ref().map_or(0, |b| b.actions().len()),
        parts.ironwood.as_ref().map_or(0, |b| b.actions().len()),
        0,
    )
}

/// Returns the error of a result. Fails if the builder built the transaction.
fn refusal<T, E>(result: Result<T, E>) -> Result<E, TestCaseError> {
    match result {
        Ok(_) => Err(TestCaseError::fail("the builder built the transaction")),
        Err(e) => Ok(e),
    }
}

/// Returns a failure that describes an error that the test does not expect.
fn unexpected(error: impl fmt::Debug) -> TestCaseError {
    TestCaseError::fail(alloc::format!("{error:?}"))
}

/// Fails unless the transaction is encoded and decoded without a change.
fn check_round_trip(tx: &Transaction, branch: BranchId) -> Result<Transaction, TestCaseError> {
    let mut encoded = vec![];
    tx.write(&mut encoded).unwrap();
    let decoded = Transaction::read(&encoded[..], branch).unwrap();
    let mut encoded_again = vec![];
    decoded.write(&mut encoded_again).unwrap();
    prop_assert_eq!(decoded.txid(), tx.txid());
    prop_assert_eq!(encoded_again, encoded);
    Ok(decoded)
}
