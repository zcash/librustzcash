//! End-to-end, real-proving chain simulation of a whole migration over a genuine wallet.
//!
//! This drives a real (in-memory) [`WalletDb`] through the `zcash_client_backend` testing
//! framework, exercising the `zcash_pool_migration` engine against the wallet's OWN commitment
//! trees and its OWN pool-migration store instead of hand-built stand-ins:
//!
//! 1. fund an account with spendable notes of the source pool and commit a migration over the
//!    [`WalletMigration`] adapter (so the plan, the prep transactions, and the transfers all come
//!    from the real wallet), then persist it into [`PoolMigrations`], the SQLite store;
//! 2. drive the committed migration through [`advance_migration`] — the API a consuming
//!    application uses — performing each step it names against the simulated chain: proving
//!    installs the source anchor and its spends' witnesses through the PCZT `Updater` role, and
//!    broadcasting extracts the transaction, mines it, and scans it.
//!
//! Driving through `advance_migration` rather than hand-sequencing the steps is what puts the
//! SQLite satisfiability oracle in the loop: every step is verified against the wallet's live view
//! before it is performed, so a migration whose inputs the wallet has seen spent surfaces as a
//! replan instead of wasted proving work. [`WalletMigrationProver`] resolves every spend's tree
//! position from the wallet's own note store (no hand-supplied map), so this also covers that
//! production lookup path.
//!
//! Each simulation is generic over the crossing, and runs for every crossing: see
//! [`SimulatedCrossing`].
//!
//! [`WalletDb`]: zcash_client_sqlite::WalletDb
//! [`PoolMigrations`]: zcash_client_sqlite::pool_migration::orchard_ironwood::PoolMigrations
//! [`advance_migration`]: zcash_pool_migration::satisfiability::advance_migration
#![cfg(all(
    feature = "orchard",
    feature = "pczt-tests",
    feature = "test-dependencies",
    feature = "expensive-tests"
))]

use std::{collections::BTreeSet, convert::Infallible, num::NonZeroU32, sync::LazyLock};

use pczt::{Pczt, roles::tx_extractor::TransactionExtractor};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rand_chacha::ChaCha8Rng;
use rand_core::SeedableRng;
use rusqlite::Connection;
use zcash_client_backend::{
    data_api::{
        Account, InputSource, ReceivedNotes, WalletCommitmentTrees, WalletRead, WalletTest,
        anchor_retention::AnchorRetentionInterval,
        locking::{LockOwner, OutputLockStore},
        testing::{
            AddressType, TestBuilder, ironwood_active_network, orchard::OrchardPoolTester,
            pool::ShieldedPoolTester, sapling::SaplingPoolTester,
        },
        wallet::{
            TargetHeight,
            input_selection::{LockFilter, LockedInputPolicy, NonEmptyBTreeSet},
        },
    },
    wallet::OutputRef,
};
// The wallet, block cache, DB factory, and Orchard-checkpoint helper come from this crate's own
// test harness, exposed under its `test-dependencies` feature.
use zcash_client_sqlite::{
    AccountUuid,
    pool_migration::{
        CancelOutcome,
        orchard_ironwood::{self, Error},
        sapling_ironwood,
    },
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
        highest_rooted_orchard_checkpoint,
    },
    util::SystemClock,
};
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_pool_migration::{
    engine::{
        self, BuildOutcome, MigrationBackend, MigrationProver, MigrationState, MigrationStatus,
        MigrationTransferId, MigrationTxKind, MigrationTxState, PoolMigrationRead,
        PoolMigrationWrite, ProveError, ProveOutcome, build_planned_transaction,
    },
    pools::{
        Spendable,
        binding::BindingTime,
        crossing::{Crossing, OrchardToIronwood, Preparable, SaplingToIronwood, SourceSpendingKey},
    },
    satisfiability::{self, AdvanceConfig, DuenessTargets, ReorgSettleDepth, ReplanThreshold},
    scheduling::{AnchorBucketInterval, AnchorGrid, BlockSpacing, SchedulingParams},
    state::{AdvanceStep, Blocker},
    testing::{MIGRATION_SCENARIOS, MigrationScenario},
    wallet::{
        WalletMigration, WalletMigrationProver, WalletProveError, prover::SaplingProver,
        source::WalletSource,
    },
};
use zcash_pool_migration_memory::MemoryStore;
use zcash_primitives::{block::BlockHash, transaction::Transaction};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    PoolType, TxId,
    consensus::BlockHeight,
    local_consensus::LocalNetwork,
    value::{COIN, ZatBalance, Zatoshis, testing::zats},
    zip318::{Zip318Classification, Zip318TxKind},
};

mod common;
use common::{State, empty_sapling_wallet};

/// The error of a prover of the crossing `X` over the wallets of these simulations.
type SimulatedProveError<X> = WalletProveError<
    <TestDb as WalletCommitmentTrees>::Error,
    <TestDb as InputSource>::Error,
    <TestDb as WalletRead>::Error,
    <TestDb as OutputLockStore>::Error,
    <X as Crossing>::Nullifier,
>;

/// The notes that the wallets of these simulations select.
type WalletNotes = ReceivedNotes<<TestDb as InputSource>::NoteRef>;

/// The hash of the block before the first one of each wallet. It is fixed because no simulation
/// depends on it, and each one runs once, with real proofs.
const PRIOR_HASH: BlockHash = BlockHash([0; 32]);

/// The Sapling proving parameters.
static SAPLING_PARAMETERS: LazyLock<LocalTxProver> = LazyLock::new(LocalTxProver::bundled);

/// A crossing that the simulations run for: what they need to know about it that the engine and the
/// wallet do not already abstract.
trait SimulatedCrossing: Preparable<Source: WalletSource> {
    /// The source pool, in the wallet's testing framework.
    type Pool: ShieldedPoolTester<Sk = SourceSpendingKey<Self>>;

    /// The wallet's store of the migrations of this crossing.
    type Store<'a>: PoolMigrationWrite<Crossing = Self, Error = Error>;

    /// The prefix of the names of the wallet's tables for the source pool.
    const TABLE_PREFIX: &'static str;

    /// A wallet with an account and no notes, in which this crossing can migrate from the first
    /// block. It retains its anchor checkpoints on the grid `retention`.
    fn wallet(retention: AnchorRetentionInterval) -> State;

    /// The store of the migrations of `account`, over the connection of the wallet database.
    fn store(params: LocalNetwork, conn: &mut Connection, account: AccountUuid) -> Self::Store<'_>;

    /// The most recent migration in `store`, whatever its status.
    fn latest_migration(store: &Self::Store<'_>) -> Option<MigrationState<Self>>;

    /// Cancels the migration in progress in `store`.
    fn cancel_migration(store: &mut Self::Store<'_>) -> CancelOutcome;

    /// Records the proved transaction `id` in the wallet, and returns it for submission.
    fn take_for_broadcast(
        store: &mut Self::Store<'_>,
        state: &mut MigrationState<Self>,
        id: MigrationTransferId,
    ) -> Result<Transaction, Error>;

    /// The prover of the test account's migration transactions.
    fn prover(
        st: &mut State,
    ) -> impl MigrationProver<Crossing = Self, Error = SimulatedProveError<Self>>;

    /// The final transaction of the proven `pczt`, with its proofs verified.
    fn extract(pczt: Pczt) -> Transaction;

    /// The value balance of the source pool's bundle of `tx`, or `None` if `tx` has no such bundle.
    fn source_value_balance(tx: &Transaction) -> Option<ZatBalance>;

    /// The output and the value of each note of the source pool in `notes`.
    fn source_notes(notes: &WalletNotes) -> Vec<(OutputRef, Zatoshis)>;

    /// What the migration of `notes` along this crossing should produce.
    fn expected(notes: SourceNotes) -> Outcome;

    /// How the wallet classifies a transaction of the migration of the kind `kind`.
    fn classification(kind: Zip318TxKind) -> Zip318Classification;
}

impl SimulatedCrossing for OrchardToIronwood {
    type Pool = OrchardPoolTester;
    type Store<'a> =
        orchard_ironwood::PoolMigrations<&'a mut Connection, LocalNetwork, SystemClock>;

    const TABLE_PREFIX: &'static str = "orchard";

    fn wallet(retention: AnchorRetentionInterval) -> State {
        TestBuilder::new()
            .with_network(ironwood_active_network())
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_anchor_retention_interval(retention)
            .with_account_from_sapling_activation(PRIOR_HASH)
            .build()
    }

    fn store(params: LocalNetwork, conn: &mut Connection, account: AccountUuid) -> Self::Store<'_> {
        orchard_ironwood::PoolMigrations::for_account(params, SystemClock, conn, account)
            .expect("the account has a pool-migration store")
    }

    fn latest_migration(store: &Self::Store<'_>) -> Option<MigrationState<Self>> {
        store.latest_migration().expect("the history reads back")
    }

    fn cancel_migration(store: &mut Self::Store<'_>) -> CancelOutcome {
        store.cancel_migration().expect("cancel succeeds")
    }

    fn take_for_broadcast(
        store: &mut Self::Store<'_>,
        state: &mut MigrationState<Self>,
        id: MigrationTransferId,
    ) -> Result<Transaction, Error> {
        store.take_transaction_for_broadcast(UnwrapErr(SysRng), state, id)
    }

    fn prover(
        st: &mut State,
    ) -> impl MigrationProver<Crossing = Self, Error = SimulatedProveError<Self>> {
        let account = st.test_account().expect("the test account exists").id();
        let fvk = Self::Pool::test_account_fvk(st);
        WalletMigrationProver::new(st.wallet_mut(), UnwrapErr(SysRng), account, fvk)
    }

    fn extract(pczt: Pczt) -> Transaction {
        TransactionExtractor::new(pczt)
            .extract(UnwrapErr(SysRng))
            .expect("extracts and verifies the transaction's proofs")
    }

    fn source_value_balance(tx: &Transaction) -> Option<ZatBalance> {
        tx.orchard_bundle().map(|bundle| *bundle.value_balance())
    }

    fn source_notes(notes: &WalletNotes) -> Vec<(OutputRef, Zatoshis)> {
        notes
            .orchard()
            .iter()
            .map(|note| {
                let output =
                    OutputRef::new(*note.txid(), PoolType::ORCHARD, note.output_index().into());
                (output, Self::Pool::note_value(note.note()))
            })
            .collect()
    }

    fn expected(notes: SourceNotes) -> Outcome {
        match notes.shared() {
            Some(scenario) => Outcome {
                preparations: scenario.expected_preparations,
                transfers: scenario.expected_transfers,
                migrated: zats(scenario.expected_migrated),
            },
            None => Outcome {
                preparations: 7,
                transfers: 3,
                migrated: zats(17 * COIN / 100),
            },
        }
    }

    fn classification(kind: Zip318TxKind) -> Zip318Classification {
        Zip318Classification::Conforms(kind)
    }
}

impl SimulatedCrossing for SaplingToIronwood {
    type Pool = SaplingPoolTester;
    type Store<'a> =
        sapling_ironwood::PoolMigrations<&'a mut Connection, LocalNetwork, SystemClock>;

    const TABLE_PREFIX: &'static str = "sapling";

    fn wallet(retention: AnchorRetentionInterval) -> State {
        empty_sapling_wallet(PRIOR_HASH, retention)
    }

    fn store(params: LocalNetwork, conn: &mut Connection, account: AccountUuid) -> Self::Store<'_> {
        sapling_ironwood::PoolMigrations::for_account(params, SystemClock, conn, account)
            .expect("the account has a pool-migration store")
    }

    fn latest_migration(store: &Self::Store<'_>) -> Option<MigrationState<Self>> {
        store.latest_migration().expect("the history reads back")
    }

    fn cancel_migration(store: &mut Self::Store<'_>) -> CancelOutcome {
        store.cancel_migration().expect("cancel succeeds")
    }

    fn take_for_broadcast(
        store: &mut Self::Store<'_>,
        state: &mut MigrationState<Self>,
        id: MigrationTransferId,
    ) -> Result<Transaction, Error> {
        let (spend_vk, output_vk) = SAPLING_PARAMETERS.verifying_keys();
        store.take_transaction_for_broadcast(UnwrapErr(SysRng), &spend_vk, &output_vk, state, id)
    }

    fn prover(
        st: &mut State,
    ) -> impl MigrationProver<Crossing = Self, Error = SimulatedProveError<Self>> {
        let account = st.test_account().expect("the test account exists").id();
        let fvk = Self::Pool::test_account_fvk(st);
        let source = SaplingProver::new(&*SAPLING_PARAMETERS, &*SAPLING_PARAMETERS);
        let rng = UnwrapErr(SysRng);
        WalletMigrationProver::new_sapling(st.wallet_mut(), rng, account, fvk, source)
    }

    fn extract(pczt: Pczt) -> Transaction {
        let (spend_vk, output_vk) = SAPLING_PARAMETERS.verifying_keys();
        TransactionExtractor::new(pczt)
            .with_sapling(&spend_vk, &output_vk)
            .extract(UnwrapErr(SysRng))
            .expect("extracts and verifies the transaction's proofs")
    }

    fn source_value_balance(tx: &Transaction) -> Option<ZatBalance> {
        tx.sapling_bundle().map(|bundle| *bundle.value_balance())
    }

    fn source_notes(notes: &WalletNotes) -> Vec<(OutputRef, Zatoshis)> {
        notes
            .sapling()
            .iter()
            .map(|note| {
                let output =
                    OutputRef::new(*note.txid(), PoolType::SAPLING, note.output_index().into());
                (output, Self::Pool::note_value(note.note()))
            })
            .collect()
    }

    fn expected(notes: SourceNotes) -> Outcome {
        let (preparations, transfers, migrated) = match notes {
            SourceNotes::Smallest => (1, 1, COIN / 100),
            SourceNotes::SmallHolder => (1, 7, 199 * COIN / 100),
            SourceNotes::Exchange => (1, 5, 49 * COIN),
            SourceNotes::ManySmall => (7, 3, 17 * COIN / 100),
        };
        Outcome {
            preparations,
            transfers,
            migrated: zats(migrated),
        }
    }

    /// ZIP 318 specifies no migration out of Sapling.
    fn classification(_: Zip318TxKind) -> Zip318Classification {
        Zip318Classification::Nonconforming
    }
}

/// The reorg settle depth of every scenario here: the caller policy the satisfiability oracle
/// judges anchor displacements under.
const SETTLE_DEPTH: ReorgSettleDepth = ReorgSettleDepth::new(10);

/// A cap on the empty blocks a drive loop will mine waiting for the migration's schedule, so a
/// migration that can never make progress fails the test rather than spinning. The privacy
/// schedule spreads a migration's broadcasts over a few hundred blocks at the ZIP 318 grid.
const MAX_WAITING_BLOCKS: u32 = 5_000;

/// Empty blocks scanned after a note is received so its commitment-tree shard completes and an
/// anchor at that height is available.
const SHARD_COMPLETION_BLOCKS: usize = 5;

/// The source notes of a simulated wallet, which are the same whatever pool holds them.
#[derive(Clone, Copy, Debug)]
enum SourceNotes {
    /// One note, which funds one crossing of the least denomination: the cheapest migration that
    /// has both a preparation and a transfer, so a test that only needs a proved transaction pays
    /// for as few proofs as possible.
    Smallest,
    /// One note that funds several crossings.
    SmallHolder,
    /// Ten notes that fund several crossings.
    Exchange,
    /// More small notes than one preparation transaction can spend, in any source pool.
    ManySmall,
}

impl SourceNotes {
    /// The label of these notes: for all but [`Self::ManySmall`], that of the shared
    /// [`MIGRATION_SCENARIOS`] entry that defines them.
    fn label(self) -> &'static str {
        match self {
            Self::Smallest => "Gwen, 0.0152 ZEC (a single minimum-denomination note)",
            Self::SmallHolder => "small holder, 2 ZEC",
            Self::Exchange => "exchange, ten 5 ZEC notes",
            Self::ManySmall => "forty 0.005 ZEC notes",
        }
    }

    /// The shared scenario that defines these notes, whose expected outcome is that of a migration
    /// out of Orchard, or `None` for [`Self::ManySmall`].
    fn shared(self) -> Option<&'static MigrationScenario> {
        match self {
            Self::Smallest | Self::SmallHolder | Self::Exchange => {
                let scenario = MIGRATION_SCENARIOS
                    .iter()
                    .find(|scenario| scenario.label == self.label())
                    .expect("the shared scenarios include one with this label");
                Some(scenario)
            }
            Self::ManySmall => None,
        }
    }

    /// The values of the notes.
    fn values(self) -> Vec<Zatoshis> {
        const MANY: usize = 40;
        const SMALL: Zatoshis = Zatoshis::const_from_u64(COIN / 200);
        match self.shared() {
            Some(scenario) => scenario.source_notes.iter().map(|&z| zats(z)).collect(),
            None => vec![SMALL; MANY],
        }
    }
}

/// What a migration should produce. It depends on the crossing as well as on the notes: a
/// preparation transaction spends and creates at most [`Preparable::PREPARATION_LIMIT`] notes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Outcome {
    /// The number of preparation transactions.
    preparations: usize,
    /// The number of pool-crossing transfers, one per prepared funding note.
    transfers: usize,
    /// The total value that crosses into Ironwood.
    migrated: Zatoshis,
}

/// An end-to-end migration proving scenario: the source notes, and the outcome that the crossing
/// declares for them. [`Scenario::prove_end_to_end`] funds a real wallet, runs the whole migration,
/// and asserts that outcome phase by phase.
struct Scenario {
    label: &'static str,
    funding: Vec<Zatoshis>,
    expected: Outcome,
}

impl Scenario {
    /// The scenario of a wallet that migrates `notes` along the crossing `X`.
    fn new<X>(notes: SourceNotes) -> Self
    where
        X: SimulatedCrossing,
    {
        Self {
            label: notes.label(),
            funding: notes.values(),
            expected: X::expected(notes),
        }
    }

    /// Runs the whole migration for this scenario, asserting every declared expectation as it
    /// goes: setup, plan-and-commit, then the drive to completion through `advance_migration`.
    fn prove_end_to_end<X>(self)
    where
        X: SimulatedCrossing,
    {
        let mut run = Run::<X>::setup(&self);
        let mut committed = run.plan_and_commit(&self);
        run.drive_to_completion(&mut committed, &self);
    }
}

/// The running harness of one [`Scenario`]: a funded wallet plus the account identity, carried
/// across the proving phases. `signing_sessions` counts the times that the user signed: once at the
/// commit, then once for each build step.
struct Run<X>
where
    X: SimulatedCrossing,
{
    network: LocalNetwork,
    st: State,
    account_id: AccountUuid,
    usk: UnifiedSpendingKey,
    fvk: <X::Pool as ShieldedPoolTester>::Fvk,
    signing_sessions: usize,
}

/// The committed migration produced by [`Run::plan_and_commit`] and advanced by the proving phases,
/// with the planned amounts those phases hold the real chain state to.
struct Committed<X>
where
    X: SimulatedCrossing,
{
    state: MigrationState<X>,
    funding_notes: Vec<Zatoshis>,
    change: u64,
    preparation_layers: usize,
}

/// [`Run::perform_prove`]'s summary of the engine's `ProveOutcome`, with a successful proof's
/// `ProvedTransaction` already discharged through the store (the engine's own outcome carries the
/// proof by value, so it cannot survive the persistence the helper performs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProveStepOutcome {
    Proved,
    NotYetProvable,
    MarkedUnsatisfiable {
        #[allow(dead_code)]
        replan_required: bool,
    },
}

impl<X> Run<X>
where
    X: SimulatedCrossing,
{
    /// Phase 1 (setup): builds a wallet, funds the account with the scenario's source notes (one
    /// per block), and completes their shards so an anchor is available at the tip.
    fn setup(scenario: &Scenario) -> Self {
        Self::setup_retaining(scenario, AnchorRetentionInterval::ZIP_318)
    }

    /// [`Self::setup`] with a wallet that retains its anchor checkpoints on the grid `retention`.
    fn setup_retaining(scenario: &Scenario, retention: AnchorRetentionInterval) -> Self {
        let mut st = X::wallet(retention);
        let network = *st.network();

        let account = st.test_account().cloned().expect("the test account exists");
        let account_id = account.id();
        let usk = account.usk().clone();
        let fvk = X::Pool::test_account_fvk(&st);

        for &note in &scenario.funding {
            let (h, _, _) = st.generate_next_block(&fvk, AddressType::DefaultExternal, note);
            st.scan_cached_blocks(h, 1);
        }
        let funded_total: Zatoshis = scenario
            .funding
            .iter()
            .copied()
            .sum::<Option<Zatoshis>>()
            .expect("the funded total is a valid amount");
        assert_eq!(
            st.get_total_balance(account_id),
            funded_total,
            "{}: funded balance",
            scenario.label
        );
        for _ in 0..SHARD_COMPLETION_BLOCKS {
            let (h, _) = st.generate_empty_block();
            st.scan_cached_blocks(h, 1);
        }

        Self {
            network,
            st,
            account_id,
            usk,
            fvk,
            signing_sessions: 0,
        }
    }

    /// The account's pool-migration store, over the wallet database's own connection — the same
    /// borrow an application holding that connection would construct it from, with the wallet
    /// context (parameters and clock) `store_proved_transaction` finalizes under.
    fn store(&mut self) -> X::Store<'_> {
        let params = *self.st.network();
        X::store(params, self.st.wallet_mut().conn_mut(), self.account_id)
    }

    /// The account's most recent migration, whatever its status.
    fn latest_migration(&mut self) -> Option<MigrationState<X>> {
        X::latest_migration(&self.store())
    }

    /// The migration adapter of the account over the wallet, whose migration store holds `stored`.
    fn adapter(
        &self,
        stored: Option<MigrationState<X>>,
    ) -> WalletMigration<'_, TestDb, MemoryStore<X>> {
        WalletMigration::new(
            self.st.wallet(),
            self.account_id,
            self.usk.to_unified_full_viewing_key(),
            MemoryStore::new(stored),
        )
    }

    /// The unspent notes of the source pool that `filter` lets the account select.
    fn source_notes(&self, filter: LockFilter<'_>) -> Vec<(OutputRef, Zatoshis)> {
        let received = self
            .st
            .wallet()
            .select_unspent_notes(
                self.account_id,
                &[X::Pool::SHIELDED_PROTOCOL],
                self.target_height(),
                &[],
                filter,
            )
            .expect("selects the account's unspent notes");
        X::source_notes(&received)
    }

    /// Proves the preparation transaction `id` against a fresh checkpoint at the tip, and returns
    /// the engine's own answer.
    fn try_prove_preparation(
        &mut self,
        state: &mut MigrationState<X>,
        id: MigrationTransferId,
    ) -> Result<ProveOutcome, ProveError<SimulatedProveError<X>>> {
        let tip = self.tip();
        // The wallet checkpoints the trees of all pools at the same heights.
        let anchor = highest_rooted_orchard_checkpoint(self.st.wallet_mut(), tip)
            .expect("a rooted checkpoint exists");
        let mut prover = X::prover(&mut self.st);
        engine::prove_preparation(&mut prover, state, id, anchor)
    }

    /// Proves the transfer `id` against the boundary its schedule drew, and returns the engine's
    /// own answer. `seed` derives the re-draw of a boundary that passed too early.
    fn try_prove_transfer(
        &mut self,
        state: &mut MigrationState<X>,
        id: MigrationTransferId,
        seed: u64,
    ) -> Result<ProveOutcome, ProveError<SimulatedProveError<X>>> {
        // The proving-time boundary re-draw's inputs: the network (for the NU6.3 floor), the
        // scanned tip, and an rng for the ZIP 318 age draw.
        let params = *self.st.network();
        let scanned_tip = self.fully_scanned_height();
        let mut redraw_rng = ChaCha8Rng::seed_from_u64(seed);
        let mut prover = X::prover(&mut self.st);
        engine::prove_transfer(
            &params,
            &mut prover,
            state,
            id,
            scanned_tip,
            &mut redraw_rng,
        )
    }

    /// Perform an [`AdvanceStep::Build`] step: build and sign the transactions `ids`, whose inputs
    /// are now mined, and persist. Only a crossing that fixes the nullifiers of its notes once they
    /// are mined has such steps.
    fn perform_build(&mut self, state: &mut MigrationState<X>, ids: &[MigrationTransferId]) {
        assert_eq!(X::Source::NULLIFIER_BINDING, BindingTime::InputsMined);
        let adapter = self.adapter(Some(state.clone()));
        let sk = X::Pool::usk_to_sk(&self.usk);
        let mut rng = ChaCha8Rng::seed_from_u64(0xB1);
        for id in ids {
            let outcome =
                build_planned_transaction(&self.network, &adapter, sk, state, *id, &mut rng)
                    .expect("the backend answers for the planned transaction");
            assert!(matches!(outcome, BuildOutcome::Built(())));
        }
        self.signing_sessions += 1;
        self.persist(state);
    }

    /// Write `state` through to the SQLite store, as a consumer does after performing a step.
    fn persist(&mut self, state: &mut MigrationState<X>) {
        self.store()
            .replace_migration(state)
            .expect("persists the migration state");
    }

    /// Deletes every migration of this crossing from the SQLite store, so that the wallet no
    /// longer knows of one. [`Self::persist`] stores it again.
    fn forget_stored_migration(&mut self) {
        let pool = X::TABLE_PREFIX;
        let conn = self.st.wallet_mut().conn_mut();
        conn.execute(&format!("DELETE FROM {pool}_ironwood_migrations"), [])
            .expect("deletes the stored migrations");
        assert_eq!(self.stored_migration(), None);
    }

    /// The migration the SQLite store holds, read back through the store's own reader.
    fn stored_migration(&mut self) -> Option<MigrationState<X>> {
        self.store().get_migration().expect("reads the migration")
    }

    /// The height of the next block a transaction could be mined in, which is what
    /// `advance_migration` plans against.
    fn target_height(&self) -> TargetHeight {
        TargetHeight::from(
            self.st
                .wallet()
                .chain_height()
                .expect("reads the chain height")
                .expect("the wallet has a chain tip")
                + 1,
        )
    }

    /// The dueness targets the simulation drives at. The simulated wallet scans every block it
    /// mines, so its chain view IS its scanned frontier and the pair is degenerate: these
    /// scenarios exercise the migration flow, not the estimate/scan divergence (the kernel's own
    /// tests cover that).
    fn targets(&self) -> DuenessTargets {
        DuenessTargets::at(self.target_height())
    }

    /// Ask `advance_migration` for the next step, against the SQLite store and the simulated
    /// chain's current tip.
    fn advance(&mut self, state: &mut MigrationState<X>) -> AdvanceStep {
        let targets = self.targets();
        let config = AdvanceConfig::new(SETTLE_DEPTH, BlockSpacing::for_network(&self.network));
        let mut store = self.store();
        // A seeded RNG per drive call (only the overdue shift's anchor redraw consumes it), so
        // the simulation stays deterministic.
        let mut rng = ChaCha8Rng::seed_from_u64(0x318);
        satisfiability::advance_migration(&mut store, state, targets, &config, &mut rng)
            .expect("the store and its satisfiability oracle answer")
            .step()
            .clone()
    }

    /// Mine one empty block and scan it, so the chain reaches the migration's next scheduled
    /// height.
    fn mine_empty_block(&mut self) {
        let (h, _) = self.st.generate_empty_block();
        self.st.scan_cached_blocks(h, 1);
    }

    /// Perform an [`AdvanceStep::Prove`] step: install the transaction's deferred anchor and
    /// witnesses against the wallet's commitment trees, prove it, and persist. A PREPARATION
    /// anchors to a fresh checkpoint at the tip (the caller's choice, as for an ordinary
    /// transaction); a TRANSFER to the boundary its schedule drew. Returns [`ProveStepOutcome`]
    /// rather than the engine's own outcome because a successful proof's `ProvedTransaction` is
    /// consumed by the persistence this helper performs.
    ///
    /// A successful proof is persisted through [`PoolMigrations::store_proved_transaction`]: the
    /// migration state and the finalized transaction's wallet record (its `transactions` row,
    /// sent outputs, and input-spend marks) are written as one atomic update, which is the
    /// moment the wallet's own view starts protecting the migration's inputs from its other
    /// spends. Any other outcome persists the migration state alone.
    ///
    /// The engine's outcome is returned rather than asserted: a prove attempt whose input the
    /// wallet no longer holds unspent is not an error but a determination, and persisting is
    /// exactly as necessary then as it is after a successful proof.
    fn perform_prove(
        &mut self,
        state: &mut MigrationState<X>,
        id: MigrationTransferId,
        kind: MigrationTxKind,
    ) -> ProveStepOutcome {
        let outcome = match kind {
            MigrationTxKind::Preparation { .. } => self.try_prove_preparation(state, id),
            MigrationTxKind::Transfer { .. } => self.try_prove_transfer(state, id, 97),
        }
        .expect("the prover answers for the transaction");
        match outcome {
            engine::ProveOutcome::Proved(proven) => {
                self.store()
                    .store_proved_transaction(state, proven)
                    .expect("finalizes and persists the proved transaction");
                ProveStepOutcome::Proved
            }
            engine::ProveOutcome::NotYetProvable => {
                self.persist(state);
                ProveStepOutcome::NotYetProvable
            }
            engine::ProveOutcome::MarkedUnsatisfiable { replan_required } => {
                self.persist(state);
                ProveStepOutcome::MarkedUnsatisfiable { replan_required }
            }
        }
    }

    /// Perform an [`AdvanceStep::Broadcast`] step: obtain the broadcastable transaction through
    /// the store's broadcast seam — which finalizes the stored proven PCZT and records the
    /// wallet-side transaction in the same atomic step — and submit it, which in this simulation
    /// means mining and scanning it, then record both lifecycle transitions a consumer records
    /// (broadcast, then mined) and persist. Returns the extracted transaction and the height it
    /// mined at.
    fn perform_broadcast(
        &mut self,
        state: &mut MigrationState<X>,
        id: MigrationTransferId,
    ) -> (Transaction, BlockHeight) {
        let stored_txid = state
            .transactions()
            .iter()
            .find(|t| t.id() == id)
            .expect("the broadcast candidate is present")
            .txid()
            .expect("the broadcast candidate is built");
        let tx = X::take_for_broadcast(&mut self.store(), state, id)
            .expect("finalizes and records the broadcastable transaction");
        // The id the engine derived from the PCZT when it BUILT this transaction, against the id
        // the real extracted transaction actually has. This is the claim the stored txid rests
        // on — that deriving before signing and proving gives the same answer as extracting
        // afterwards — checked here against a genuinely proven artifact.
        assert_eq!(
            stored_txid,
            tx.txid(),
            "the stored id must be the extracted transaction's own",
        );
        let (height, _) = self.st.generate_next_block_from_tx(1, &tx);
        self.st.scan_cached_blocks(height, 1);
        state.mark_broadcast(id);
        state.mark_mined(id, height);
        self.persist(state);
        (tx, height)
    }

    /// Drive only the PREPARATION phase: perform every step the migration names until every
    /// preparation transaction is mined, mining empty blocks while its schedule has not come due.
    ///
    /// This stops with the transfers' anchor boundaries still ahead of the tip — every crossing
    /// depends on a preparation, so none is provable until the last one mines — which is where a
    /// test can interpose chain events of its own.
    fn drive_preparations(&mut self, committed: &mut Committed<X>) {
        let unmined_preparation = |state: &MigrationState<X>| {
            state.transactions().iter().any(|t| {
                matches!(t.kind(), MigrationTxKind::Preparation { .. })
                    && !matches!(t.state(), MigrationTxState::Mined { .. })
            })
        };
        let mut waited = 0u32;
        while unmined_preparation(&committed.state) {
            match self.advance(&mut committed.state) {
                AdvanceStep::Prove { transactions } => {
                    for target in transactions {
                        let (id, kind) = (target.id(), target.kind());
                        if matches!(kind, MigrationTxKind::Transfer { .. }) {
                            // The batch may carry a crossing alongside the preparations, but
                            // only once the preparation minting its funding note has mined.
                            let deps = committed
                                .state
                                .transactions()
                                .iter()
                                .find(|t| t.id() == id)
                                .expect("the step names stored transactions")
                                .depends_on()
                                .to_vec();
                            assert!(
                                committed.state.deps_mined(&deps),
                                "no crossing is provable while a preparation it depends on is unmined",
                            );
                        }
                        assert_eq!(
                            self.perform_prove(&mut committed.state, id, kind),
                            ProveStepOutcome::Proved,
                        );
                    }
                }
                AdvanceStep::Broadcast { id } => {
                    self.perform_broadcast(&mut committed.state, id);
                }
                AdvanceStep::Build { ids } => self.perform_build(&mut committed.state, &ids),
                AdvanceStep::Waiting => {
                    assert!(
                        waited < MAX_WAITING_BLOCKS,
                        "no preparation came due within {MAX_WAITING_BLOCKS} blocks",
                    );
                    waited += 1;
                    self.mine_empty_block();
                }
                other => panic!("a healthy migration never needs {other:?} while preparing"),
            }
        }
    }

    /// Drive until `advance_migration` first names a TRANSFER for proving, performing every
    /// preparation step along the way, and return that transfer's id without performing the step.
    ///
    /// This is the state a migration sits in for most of its life: its preparations mined, its
    /// funding notes spendable, and its crossings still to be proved and broadcast on a schedule
    /// spread over weeks — which is exactly the window in which an ordinary wallet spend can
    /// consume the notes it allocated.
    fn drive_to_first_transfer_step(
        &mut self,
        committed: &mut Committed<X>,
    ) -> MigrationTransferId {
        let mut waited = 0u32;
        loop {
            self.drive_preparations(committed);
            match self.advance(&mut committed.state) {
                AdvanceStep::Prove { transactions } => {
                    // `drive_preparations` has just proved and broadcast every due
                    // preparation, so what the batch carries here is transfers, earliest
                    // anchor boundary first.
                    assert!(
                        matches!(transactions[0].kind(), MigrationTxKind::Transfer { .. }),
                        "only transfers await proving once the preparations are driven"
                    );
                    return transactions[0].id();
                }
                AdvanceStep::Build { ids } => self.perform_build(&mut committed.state, &ids),
                AdvanceStep::Waiting => {
                    assert!(
                        waited < MAX_WAITING_BLOCKS,
                        "no transfer became provable within {MAX_WAITING_BLOCKS} blocks",
                    );
                    waited += 1;
                    self.mine_empty_block();
                }
                other => panic!("a healthy migration never needs {other:?} before its transfers"),
            }
        }
    }

    /// Drive until `advance_migration` offers a TRANSFER's broadcast, performing every step it
    /// names along the way (the preparations in full, each transfer's proof), and return that
    /// transfer's id WITHOUT broadcasting it.
    ///
    /// This is the moment a wallet wakes for a broadcast-only session: a proven crossing is due,
    /// and submitting it is the whole of the work.
    fn drive_to_first_transfer_broadcast(
        &mut self,
        committed: &mut Committed<X>,
    ) -> MigrationTransferId {
        let mut waited = 0u32;
        loop {
            match self.advance(&mut committed.state) {
                AdvanceStep::Prove { transactions } => {
                    for target in transactions {
                        assert_eq!(
                            self.perform_prove(&mut committed.state, target.id(), target.kind()),
                            ProveStepOutcome::Proved,
                        );
                    }
                }
                AdvanceStep::Broadcast { id } => {
                    let kind = committed
                        .state
                        .transactions()
                        .iter()
                        .find(|t| t.id() == id)
                        .expect("the broadcast candidate is present")
                        .kind();
                    match kind {
                        MigrationTxKind::Transfer { .. } => return id,
                        MigrationTxKind::Preparation { .. } => {
                            self.perform_broadcast(&mut committed.state, id);
                        }
                    }
                }
                AdvanceStep::Build { ids } => self.perform_build(&mut committed.state, &ids),
                AdvanceStep::Waiting => {
                    assert!(
                        waited < MAX_WAITING_BLOCKS,
                        "no transfer came due within {MAX_WAITING_BLOCKS} blocks",
                    );
                    waited += 1;
                    self.mine_empty_block();
                }
                other => panic!("a healthy migration never needs {other:?} before its transfers"),
            }
        }
    }

    /// The chain tip the wallet has seen.
    fn tip(&self) -> BlockHeight {
        self.target_height() - 1
    }

    /// Sweep every spendable note in the account to an EXTERNAL address through the wallet's own
    /// send-max machinery, then mine and scan the sweep so the spends are recorded exactly as the
    /// scanner records them.
    ///
    /// This is the ordinary user action a migration has to survive: a "send max" consumes the very
    /// notes the migration's pre-signed transfers were built to spend, and nothing tells the
    /// migration about it. The wallet's own proposal, transaction builder, and scanner are used
    /// throughout, so the spend evidence the satisfiability oracle later reads is genuine.
    fn sweep_to_external(&mut self) {
        let height = self.sweep_to_external_unscanned();
        self.st.scan_cached_blocks(height, 1);
        assert_eq!(
            self.st.get_total_balance(self.account_id),
            Zatoshis::ZERO,
            "the send-max sweep leaves the account empty",
        );
    }

    /// [`Self::sweep_to_external`] stopping one step short: the sweep is built and MINED, and the
    /// wallet has not scanned the block that carries it. Returns that block's height.
    ///
    /// This is the state a wallet is in when it wakes to broadcast without syncing (ZIP 318): the
    /// chain holds a spend of its notes, its own tables do not know about it yet, and the only
    /// thing that can tell it otherwise is the node it talks to.
    fn sweep_to_external_unscanned(&mut self) -> BlockHeight {
        use core::num::NonZeroU32;
        use zcash_client_backend::data_api::MaxSpendMode;
        use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
        use zcash_client_backend::fees::StandardFeeRule;
        use zcash_client_backend::wallet::OvkPolicy;
        use zcash_keys::address::Address;

        let recipient: Address = X::Pool::sk_default_address(&X::Pool::sk(&[0xf5; 32]));
        let recipient = recipient.to_zcash_address(self.st.network());
        let confirmations = ConfirmationsPolicy::new_symmetrical(
            NonZeroU32::new(1).expect("1 is not zero"),
            #[cfg(feature = "transparent-inputs")]
            false,
        );
        let proposal = self
            .st
            .propose_send_max_transfer(
                self.account_id,
                &StandardFeeRule::Zip317,
                recipient,
                None,
                MaxSpendMode::MaxSpendable,
                confirmations,
            )
            .expect("proposes a send-max sweep of the account's spendable notes");
        // The wallet's own builder, with the testing harness's mock provers: nothing here
        // verifies the sweep's proofs, and what the migration must react to is the SPENDS the
        // scanner records, which are as real as any other transaction's.
        let txids = self
            .st
            .create_proposed_transactions::<Infallible, _, Infallible, _>(
                &self.usk.clone(),
                OvkPolicy::Sender,
                &proposal,
            )
            .expect("builds the sweep");
        assert_eq!(txids.len(), 1, "the sweep is a single transaction");
        let txid = txids.head;

        let tx = self
            .st
            .wallet()
            .get_transaction(txid)
            .expect("reads the swept transaction")
            .expect("the sweep was stored");
        let (height, _) = self.st.generate_next_block_from_tx(1, &tx);
        height
    }

    /// Forget the wallet-side spend marks of a proved-but-unbroadcast migration transaction, so
    /// this wallet's own selection can play the role of a SIBLING wallet on the same seed: the
    /// sibling shares every note but holds no record of this wallet's unbroadcast crossing, so
    /// nothing excludes the crossing's inputs from ITS selection. Since
    /// `take_transaction_for_broadcast` records those marks at the broadcast seam — which is
    /// exactly what keeps this wallet's own sweeps off a migration input, the protection under
    /// test in `broadcast_persists_the_finalized_transaction_to_the_wallet` — simulating the
    /// sibling's independent view requires lifting them.
    fn forget_pending_spend_marks(&mut self, txid: TxId) {
        let conn = self.st.wallet_mut().conn_mut();
        let pool = X::TABLE_PREFIX;
        conn.execute(
            &format!(
                "DELETE FROM {pool}_received_note_spends
                 WHERE transaction_id IN (SELECT id_tx FROM transactions WHERE txid = :txid)"
            ),
            rusqlite::named_params![":txid": txid.as_ref()],
        )
        .expect("lifts the pending spend marks");
        // The sibling also knows nothing of THIS wallet's advisory note locks — they are local
        // database state, not chain state — so simulating its spend through this wallet's own
        // machinery must lift them too.
        conn.execute_batch(&format!(
            "UPDATE {pool}_received_notes
                SET lock_expiry_height = NULL, lock_owner = NULL
              WHERE lock_owner IS NOT NULL"
        ))
        .expect("lifts the advisory locks a sibling would not see");
    }

    /// The wallet's fully-scanned height: the chain state every satisfiability observation the
    /// oracle and the prove seam make rests on.
    fn fully_scanned_height(&self) -> BlockHeight {
        self.st
            .wallet()
            .block_fully_scanned()
            .expect("reads the fully-scanned block")
            .expect("the wallet is fully scanned")
            .block_height()
    }

    /// Phase 2 (plan and commit): plans and commits the migration over the wallet adapter (its plan,
    /// preparations, and transfers all drawn from the real wallet's notes), checks the planned
    /// funding-note count and migrated value against the scenario, persists it into the SQLite
    /// store, and returns the committed migration, with anchors and witnesses deferred. Every
    /// transaction whose inputs the crossing can already name is Signed; one that spends a note the
    /// migration has yet to mine is Planned if mining is what fixes the note's nullifier.
    fn plan_and_commit(&mut self, scenario: &Scenario) -> Committed<X> {
        let tip = self
            .st
            .wallet()
            .chain_height()
            .expect("reads the chain height")
            .expect("the wallet has a chain tip");
        let stored = self.stored_migration();
        let mut rng = ChaCha8Rng::seed_from_u64(0);
        let (mut state, funding_notes, migrated, change, preparation_layers) = {
            let adapter = self.adapter(stored);
            let plan = engine::plan_migration(&self.network, &adapter, &mut rng)
                .expect("plans the migration");
            let funding_notes = plan.funding_notes();
            let migrated = plan.denominations().total_migratable();
            let change = plan.denominations().change().map(u64::from).unwrap_or(0);
            let mut adapter = adapter;
            // The adapter holds viewing authority only; the spending key is the commit's own
            // argument, live for that call (and checked against the account's viewing key there).
            let sk = X::Pool::usk_to_sk(&self.usk);
            let (state, _) = engine::commit_preparation_with_funding(
                &self.network,
                TargetHeight::from(tip + 1),
                &mut adapter,
                sk,
                &plan,
                &mut rng,
                ReplanThreshold::DEFAULT,
            )
            .expect("commits the migration");
            let preparation_layers = plan.preparation_layer_count();
            (state, funding_notes, migrated, change, preparation_layers)
        };

        // The observable amounts match what this balance is expected to migrate: one funding note
        // (and one transfer) per crossing denomination, and the whole value carried into Ironwood.
        assert_eq!(
            funding_notes.len(),
            scenario.expected.transfers,
            "{}: prepared funding notes",
            scenario.label
        );
        assert_eq!(
            migrated, scenario.expected.migrated,
            "{}: total migrated value",
            scenario.label
        );
        let preparations = state
            .transactions()
            .iter()
            .filter(|t| matches!(t.kind(), MigrationTxKind::Preparation { .. }))
            .count();
        assert_eq!(
            preparations, scenario.expected.preparations,
            "{}: planned preparations",
            scenario.label
        );
        for tx in state.transactions() {
            let is_signable = match X::Source::NULLIFIER_BINDING {
                BindingTime::Plan => true,
                BindingTime::InputsMined => tx.depends_on().is_empty(),
            };
            let exp_state = if is_signable {
                MigrationTxState::Signed
            } else {
                MigrationTxState::Planned
            };
            assert_eq!(tx.state(), exp_state);
        }

        // The committed migration becomes the store's: everything after this point is driven from
        // persisted state, exactly as a wallet resuming after a restart would.
        self.signing_sessions += 1;
        self.persist(&mut state);

        Committed {
            state,
            funding_notes,
            change,
            preparation_layers,
        }
    }

    /// Phase 3 (drive): advances the committed migration to completion through
    /// [`satisfiability::advance_migration`], performing each step it names against the simulated
    /// chain, and asserts what the chain and the wallet should show at each one.
    ///
    /// A `Prove` step installs the transaction's deferred anchor and witnesses and proves it: a
    /// PREPARATION anchors to a fresh checkpoint at the tip (the caller's choice, as for an
    /// ordinary transaction), a TRANSFER to the boundary its schedule drew. A `Broadcast` step
    /// extracts the proven PCZT — asserting the bundle shape the kind implies, and for a transfer
    /// checking the wallet's own view of the mined crossing — and submits it, which in this
    /// simulation means mining and scanning it. `Waiting` means the migration's privacy schedule
    /// has not come due, so the chain advances a block. Nothing else may be named: a healthy
    /// migration over a wallet whose notes nothing else touches never needs a rebuild or a replan.
    ///
    /// The step-verifying oracle is the SQLite store's, so every step performed here was first
    /// checked against the wallet's live note and note-spend tables.
    fn drive_to_completion(&mut self, committed: &mut Committed<X>, scenario: &Scenario) {
        // The Ironwood output note each transfer creates, collected to check the destination pool.
        let mut ironwood_notes: Vec<Zatoshis> = Vec::new();
        // The caller may have driven the preparations already.
        let mut preparations_mined = committed
            .state
            .transactions()
            .iter()
            .filter(|t| matches!(t.kind(), MigrationTxKind::Preparation { .. }))
            .filter(|t| matches!(t.state(), MigrationTxState::Mined { .. }))
            .count();
        let mut transfers_mined = 0usize;
        let mut waited = 0u32;

        loop {
            match self.advance(&mut committed.state) {
                AdvanceStep::Prove { transactions } => {
                    for target in transactions {
                        let (id, kind) = (target.id(), target.kind());
                        assert_eq!(
                            self.perform_prove(&mut committed.state, id, kind),
                            ProveStepOutcome::Proved,
                            "{}: proving {id:?}",
                            scenario.label
                        );
                        let proven = committed
                            .state
                            .transactions()
                            .iter()
                            .find(|t| t.id() == id)
                            .expect("the proved transaction is present");
                        assert!(matches!(proven.state(), MigrationTxState::Proved));
                    }
                }

                AdvanceStep::Broadcast { id } => {
                    let kind = committed
                        .state
                        .transactions()
                        .iter()
                        .find(|t| t.id() == id)
                        .expect("the broadcast candidate is present")
                        .kind();
                    let (tx, _) = self.perform_broadcast(&mut committed.state, id);
                    assert!(
                        X::source_value_balance(&tx).is_some(),
                        "{}: every migration transaction spends notes of the source pool",
                        scenario.label
                    );

                    match kind {
                        MigrationTxKind::Preparation { .. } => {
                            // A preparation stays in the source pool: no Ironwood bundle.
                            assert!(
                                tx.ironwood_bundle().is_none(),
                                "{}: a preparation has no Ironwood bundle",
                                scenario.label
                            );
                            preparations_mined += 1;
                            if preparations_mined == scenario.expected.preparations {
                                // Every preparation is now mined and scanned, so its minted
                                // funding notes are spendable: the balance is the funding notes
                                // plus the plan's change, the source balance less the reserved
                                // preparation fees.
                                let funding_notes_total: u64 =
                                    committed.funding_notes.iter().map(|&v| u64::from(v)).sum();
                                assert_eq!(
                                    self.st.get_total_balance(self.account_id),
                                    Zatoshis::from_u64(funding_notes_total + committed.change)
                                        .expect("a valid balance"),
                                    "{}: balance after preparations",
                                    scenario.label
                                );
                            }
                        }
                        MigrationTxKind::Transfer { .. } => {
                            transfers_mined += 1;
                            ironwood_notes.push(self.assert_mined_crossing(&tx, scenario));
                        }
                    }
                }

                AdvanceStep::Build { ids } => self.perform_build(&mut committed.state, &ids),
                AdvanceStep::Waiting => {
                    assert!(
                        waited < MAX_WAITING_BLOCKS,
                        "{}: the migration made no progress within {MAX_WAITING_BLOCKS} blocks",
                        scenario.label
                    );
                    waited += 1;
                    self.mine_empty_block();
                }

                AdvanceStep::Complete => break,

                other => panic!(
                    "{}: a healthy migration never needs {other:?}",
                    scenario.label
                ),
            }
        }

        assert_eq!(
            preparations_mined, scenario.expected.preparations,
            "{}: preparation transactions",
            scenario.label
        );
        assert_eq!(
            transfers_mined, scenario.expected.transfers,
            "{}: transfers",
            scenario.label
        );
        assert_eq!(
            committed.state.status(),
            MigrationStatus::Complete,
            "{}: a fully mined migration is complete",
            scenario.label
        );
        // The drive's determinations are durable: what the store holds agrees with what the drive
        // returned.
        assert_eq!(
            self.latest_migration()
                .expect("the migration is in the store")
                .status(),
            MigrationStatus::Complete,
            "{}: the store agrees the migration is complete (as retained history: a terminal \
             migration leaves the pending-only read)",
            scenario.label
        );

        // After every transfer is mined and scanned, the wallet holds the migrated value (now in
        // the Ironwood pool) plus the plan's change.
        assert_eq!(
            self.st.get_total_balance(self.account_id),
            (scenario.expected.migrated
                + Zatoshis::from_u64(committed.change).expect("a valid change amount"))
            .expect("a valid final balance"),
            "{}: balance after transfers",
            scenario.label
        );

        // The destination pool holds exactly one Ironwood note per crossing, together carrying the
        // whole migrated value.
        let ironwood_total: u64 = ironwood_notes.iter().map(|&v| u64::from(v)).sum();
        assert_eq!(
            Zatoshis::from_u64(ironwood_total).expect("a valid balance"),
            scenario.expected.migrated,
            "{}: Ironwood balance",
            scenario.label
        );
    }

    /// Asserts everything a MINED transfer should show, and returns the value that crossed: its
    /// Ironwood bundle carries exactly one output (the crossing note), and the wallet's own
    /// transaction history reports the funding note spent, the crossing note received, a balance
    /// change of only the fee, and the transaction classified as a pool crossing carrying the
    /// crossing value — which is the amount a wallet should display for it.
    fn assert_mined_crossing(
        &mut self,
        tx: &zcash_primitives::transaction::Transaction,
        scenario: &Scenario,
    ) -> Zatoshis {
        let ironwood = tx
            .ironwood_bundle()
            .expect("the transfer has an Ironwood bundle");
        // A transfer creates exactly one Ironwood output: the migrated crossing note. Its value
        // is the magnitude of the (output-only) bundle's value balance.
        assert_eq!(
            ironwood.actions().len(),
            1,
            "{}: Ironwood outputs per transfer",
            scenario.label
        );
        let crossing_value = Zatoshis::from_u64(i64::from(ironwood.value_balance()).unsigned_abs())
            .expect("a valid Ironwood note value");

        // The transfer's source bundle is spend-only, so its value balance is the spent funding
        // note's value; the Ironwood bundle is output-only, so its value balance magnitude is the
        // crossing value. Their difference is the transfer's fee.
        let funding_value = Zatoshis::from_u64(
            i64::from(
                X::source_value_balance(tx).expect("the transfer spends from the source pool"),
            )
            .unsigned_abs(),
        )
        .expect("a valid funding note value");
        let transfer_fee =
            (funding_value - crossing_value).expect("the funding note covers the crossing");

        let history = self
            .st
            .wallet()
            .get_tx_history()
            .expect("reads the transaction history");
        let entry = history
            .iter()
            .find(|t| t.txid() == tx.txid())
            .expect("the mined transfer appears in the transaction history");
        assert_eq!(
            entry.total_spent(),
            funding_value,
            "{}: transfer total_spent",
            scenario.label
        );
        assert_eq!(
            entry.total_received(),
            crossing_value,
            "{}: transfer total_received",
            scenario.label
        );
        assert_eq!(
            entry.account_value_delta(),
            -ZatBalance::from(transfer_fee),
            "{}: transfer balance delta is only the fee",
            scenario.label
        );
        assert!(
            entry.is_pool_crossing(),
            "{}: the transfer is a pool crossing",
            scenario.label
        );
        assert_eq!(
            entry.pool_crossing_value(),
            Some(crossing_value),
            "{}: transfer pool_crossing_value",
            scenario.label
        );

        crossing_value
    }
}

fn migration_proves_end_to_end_against_a_funded_wallet<X>()
where
    X: SimulatedCrossing,
{
    // Proving dominates this test's cost: each preparation proves a bundle of the source pool, and
    // each transfer proves that and an Ironwood bundle, so proving every scenario in
    // `MIGRATION_SCENARIOS` is ~149 real proofs in a single test. The per-scenario accounting of
    // an Orchard migration (preparations, transfers, migrated value, signing rounds) is already
    // asserted for ALL scenarios without any proving by `migration_scenarios_end_to_end` in
    // `signing_rounds_e2e.rs`; the only thing this test adds is exercising the real proving path.
    // We therefore prove ONE representative scenario end to end: several notes that one
    // preparation merges, and several transfers. A preparation in several layers is covered by
    // `a_preparation_in_layers_is_signed_as_early_as_the_crossing_allows`.
    let scenario = Scenario::new::<X>(SourceNotes::Exchange);
    scenario.prove_end_to_end::<X>();
}

/// Proving a migration transaction persists its FINALIZED form to the wallet database, atomically
/// with the migration state that records it proved.
///
/// The wallet-side record is the one `store_transactions_to_be_sent` writes for the standard
/// spend flows: the raw transaction (queryable for broadcast), its outputs as sent notes — here
/// the Ironwood crossing output carrying the migrated value — and its input notes marked spent,
/// which is what stops the wallet's OWN later spends from consuming a migration input during the
/// deliberately long window between proving and broadcast. Atomicity is exercised from the
/// failure side: with the wallet-side half made to fail, the migration-store half must roll back
/// with it, so a transaction is never durably `Proved` without the wallet record.
fn broadcast_persists_the_finalized_transaction_to_the_wallet<X>()
where
    X: SimulatedCrossing,
{
    // The cheapest scenario with both a preparation and a crossing: one funding note, one
    // transfer, so the wallet-side record under test is a single transaction's.
    let scenario = Scenario::new::<X>(SourceNotes::Smallest);

    let mut run = Run::<X>::setup(&scenario);
    let mut committed = run.plan_and_commit(&scenario);
    let transfer_id = run.drive_to_first_transfer_step(&mut committed);

    let spendable_values = |run: &Run<X>| -> Vec<Zatoshis> {
        run.source_notes(LockFilter::Unfiltered)
            .into_iter()
            .map(|(_, value)| value)
            .collect()
    };
    let funding_value = committed.funding_notes[0];
    assert!(
        spendable_values(&run).contains(&funding_value),
        "premise: the funding note is spendable before the transfer is proved",
    );

    // Prove through the engine seam alone, so persistence can be exercised separately below. The
    // engine returns the proof as a value — nothing has moved the state to `Proved` yet.
    let outcome = run
        .try_prove_transfer(&mut committed.state, transfer_id, 29)
        .expect("the prover answers for the transfer");
    let engine::ProveOutcome::Proved(proven) = outcome else {
        panic!("expected a proof, got {outcome:?}");
    };
    let txid = committed
        .state
        .transactions()
        .iter()
        .find(|t| t.id() == transfer_id)
        .expect("the transfer is present")
        .txid()
        .expect("the transfer is built");

    // PROVE persists the migration store's half ONLY: the transfer is durably `Proved`, and the
    // wallet's transaction tables know nothing — the user's balance is untouched by a
    // transaction that is in no mempool, and the never-broadcast txid enters no retrieval
    // queue. The prove-to-broadcast reservation is the advisory lock, exercised by the locking
    // tests above.
    run.store()
        .store_proved_transaction(&mut committed.state, proven)
        .expect("records the proof in the migration store");
    assert!(
        matches!(
            run.stored_migration()
                .expect("the store holds the migration")
                .transactions()
                .iter()
                .find(|t| t.id() == transfer_id)
                .expect("the transfer is present")
                .state(),
            MigrationTxState::Proved
        ),
        "the store records the transfer proved",
    );
    assert!(
        run.st
            .wallet()
            .get_transaction(txid)
            .expect("queries the wallet")
            .is_none(),
        "proving leaves no record in the wallet's transaction tables",
    );

    // FAILURE SIDE of the BROADCAST seam: with the wallet-side half unable to write, no
    // broadcastable bytes are handed out and no partial record survives — the bytes bind to the
    // record, so there is no crash prefix in which the consumer holds a transaction the wallet
    // does not know about.
    run.st
        .wallet_mut()
        .conn_mut()
        .execute_batch("ALTER TABLE sent_notes RENAME TO sent_notes_hidden")
        .expect("hides the sent-notes table");
    assert!(
        X::take_for_broadcast(&mut run.store(), &mut committed.state, transfer_id).is_err(),
        "the wallet-side write cannot succeed without its table",
    );
    assert!(
        run.st
            .wallet()
            .get_transaction(txid)
            .expect("queries the wallet")
            .is_none(),
        "no wallet transaction record survives the rollback",
    );
    run.st
        .wallet_mut()
        .conn_mut()
        .execute_batch("ALTER TABLE sent_notes_hidden RENAME TO sent_notes")
        .expect("restores the sent-notes table");

    // SUCCESS SIDE: one atomic step records the wallet-side half and returns the transaction.
    let extracted = X::take_for_broadcast(&mut run.store(), &mut committed.state, transfer_id)
        .expect("finalizes, records, and returns the broadcastable transaction");
    assert_eq!(extracted.txid(), txid);

    // The wallet holds the raw finalized transaction under the txid the engine derived at build
    // time, with its Ironwood crossing bundle intact.
    let tx = run
        .st
        .wallet()
        .get_transaction(txid)
        .expect("queries the wallet")
        .expect("the finalized transaction is stored");
    assert_eq!(tx.txid(), txid);
    assert!(
        tx.ironwood_bundle().is_some(),
        "the crossing carries an Ironwood bundle",
    );

    // The wallet records the transaction with the target height it was scheduled for: the first
    // height at which it can be mined.
    let scheduled_height = committed
        .state
        .transactions()
        .iter()
        .find(|t| t.id() == transfer_id)
        .expect("the transfer is present")
        .scheduled_height();
    let stored_target_height: u32 = run
        .st
        .wallet_mut()
        .conn_mut()
        .query_row(
            "SELECT target_height FROM transactions WHERE txid = :txid",
            rusqlite::named_params![":txid": txid.as_ref()],
            |row| row.get(0),
        )
        .expect("reads the recorded target height");
    assert_eq!(
        stored_target_height,
        u32::from(scheduled_height),
        "the transaction is recorded with its scheduled target height",
    );

    // Its sent-output record is exactly the transfer's REAL outputs: the Ironwood crossing
    // output carrying the migrated value, plus the source-pool change returning the unspent share
    // of the funding note's fee buffer — together the funding note minus the fee. The padding
    // dummies decrypt under no key and are exactly what must NOT be recorded.
    let sent_values: Vec<Zatoshis> = {
        let conn = run.st.wallet_mut().conn_mut();
        let mut stmt = conn
            .prepare(
                "SELECT sent_notes.value
                 FROM sent_notes
                 JOIN transactions ON transactions.id_tx = sent_notes.transaction_id
                 WHERE transactions.txid = :txid",
            )
            .expect("prepares the sent-outputs query");
        let values = stmt
            .query_map(rusqlite::named_params![":txid": txid.as_ref()], |row| {
                row.get::<_, i64>(0)
            })
            .expect("queries the sent outputs")
            .collect::<Result<Vec<_>, _>>()
            .expect("reads the sent outputs");
        values
            .into_iter()
            .map(|v| Zatoshis::from_nonnegative_i64(v).expect("a valid recorded value"))
            .collect()
    };
    let fee = tx
        .fee_paid(|_| Ok::<_, zcash_protocol::value::BalanceError>(None))
        .expect("computes the fee")
        .expect("a migration transaction has no transparent inputs");
    assert!(
        sent_values.contains(&scenario.expected.migrated),
        "the Ironwood crossing output is recorded, carrying the migrated value",
    );
    assert_eq!(
        sent_values
            .iter()
            .try_fold(Zatoshis::ZERO, |acc, v| acc + *v)
            .expect("a valid total"),
        (funding_value - fee).expect("the fee is covered by the funding note"),
        "the recorded outputs account for the funding note minus the fee",
    );

    // RE-ENTRY: a consumer that crashed between obtaining the bytes and submitting them left the
    // transaction `Proved`, so the drive loop offers its broadcast again and it arrives back
    // here. The same bytes come out, and the record it left is neither duplicated nor disturbed.
    let sent_note_count = |run: &mut Run<X>| -> i64 {
        run.st
            .wallet_mut()
            .conn_mut()
            .query_row(
                "SELECT COUNT(*)
                 FROM sent_notes
                 JOIN transactions ON transactions.id_tx = sent_notes.transaction_id
                 WHERE transactions.txid = :txid",
                rusqlite::named_params![":txid": txid.as_ref()],
                |row| row.get(0),
            )
            .expect("counts the recorded sent outputs")
    };
    let recorded_outputs = sent_note_count(&mut run);
    let re_extracted = X::take_for_broadcast(&mut run.store(), &mut committed.state, transfer_id)
        .expect("re-entering after a crashed submission returns the transaction again");
    assert_eq!(re_extracted.txid(), txid);
    assert_eq!(
        sent_note_count(&mut run),
        recorded_outputs,
        "re-entering records no second copy of the transaction's outputs",
    );

    // The funding note is now marked spent, so the wallet's own input selection no longer offers
    // it: the double-spend window between proving and broadcast is closed.
    assert!(
        !spendable_values(&run).contains(&funding_value),
        "the funding note is spent in the wallet's view from the moment the proof is persisted",
    );

    // The stored row carries its ZIP 318 classification from this same atomic write — while the
    // transaction is still UNMINED. The enhance path only stamps classifications for transactions
    // the wallet learns about by scanning, i.e. after they mine; a scheduled transfer sits stored
    // and unmined until its scheduled height, and a wallet labeling (or holding back) its own
    // migration traffic during that window must not read "not classified" there.
    let (zip318_kind, mined_height): (i64, Option<i64>) = run
        .st
        .wallet_mut()
        .conn_mut()
        .query_row(
            "SELECT zip318_kind, mined_height FROM transactions WHERE txid = :txid",
            rusqlite::named_params![":txid": txid.as_ref()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("reads the stored transaction's classification");
    assert_eq!(
        mined_height, None,
        "premise: the transfer is still unmined when the classification must already be present",
    );
    assert_eq!(
        zip318_kind,
        X::classification(Zip318TxKind::Transfer).to_code(),
        "the stored transfer is classified against ZIP 318 at store time",
    );
}

/// Recording a PREPARATION transaction at the broadcast seam classifies it against ZIP 318 too,
/// and that classification survives the transaction being mined and scanned.
///
/// The transfer's case is covered by `broadcast_persists_the_finalized_transaction_to_the_wallet`;
/// the preparation is the other half, and it is not the same assertion twice. A preparation takes
/// the OTHER branch of the classifier — it carries no destination-pool action at all, so it is
/// judged as a padded send-to-self within the source pool rather than as a crossing carrying a
/// canonical denomination — and nothing in the transfer's case would notice that branch answering
/// wrongly (or answering `Nonconforming` because the built transaction's action count drifted from
/// the specified padding).
///
/// The post-mining half pins what the write's durability actually rests on: the classification is
/// written by a plain `UPDATE` of a column that `put_tx_data` does not mention, and scanning the
/// mined transaction re-upserts that very row. The re-upsert must not reset it.
///
/// Note what this does NOT cover: nothing here runs the enhance path, so the record written at the
/// broadcast seam is the only thing that ever classifies these transactions in this simulation.
/// That is the point rather than a gap — it is why recording must classify at all — but it means
/// the commit-time claim that the enhance path later re-stamps the same value is pinned by
/// `store_decrypted_tx`'s own tests, not by this one.
fn broadcast_persists_a_preparations_zip318_classification<X>()
where
    X: SimulatedCrossing,
{
    // The same single-crossing scenario the transfer's case uses, for the same reason: it is the
    // cheapest shape that has a preparation at all.
    let scenario = Scenario::new::<X>(SourceNotes::Smallest);

    let mut run = Run::<X>::setup(&scenario);
    let mut committed = run.plan_and_commit(&scenario);

    // The first step a healthy migration names is a preparation's proof: no crossing is provable
    // while a preparation it depends on is unmined. The batch is earliest-ready first, so its
    // head is that preparation; proving the one is all this test needs.
    let mut waited = 0u32;
    let (prep_id, kind) = loop {
        match run.advance(&mut committed.state) {
            AdvanceStep::Prove { transactions } => {
                break (transactions[0].id(), transactions[0].kind());
            }
            AdvanceStep::Waiting => {
                assert!(
                    waited < MAX_WAITING_BLOCKS,
                    "no preparation came due within {MAX_WAITING_BLOCKS} blocks",
                );
                waited += 1;
                run.mine_empty_block();
            }
            other => panic!("a healthy migration never needs {other:?} before its preparations"),
        }
    };
    assert!(
        matches!(kind, MigrationTxKind::Preparation { .. }),
        "premise: the first provable transaction is a preparation, not a crossing",
    );
    assert_eq!(
        run.perform_prove(&mut committed.state, prep_id, kind),
        ProveStepOutcome::Proved,
    );

    let txid = committed
        .state
        .transactions()
        .iter()
        .find(|t| t.id() == prep_id)
        .expect("the preparation is present")
        .txid()
        .expect("the preparation is built");
    let stored_classification = |run: &mut Run<X>| -> (i64, Option<i64>) {
        run.st
            .wallet_mut()
            .conn_mut()
            .query_row(
                "SELECT zip318_kind, mined_height FROM transactions WHERE txid = :txid",
                rusqlite::named_params![":txid": txid.as_ref()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("reads the stored transaction's classification")
    };
    let expected = X::classification(Zip318TxKind::Preparation).to_code();

    // Proving alone leaves no wallet-side record to classify: the migration store's half is all
    // that is written, and the transaction enters the wallet's view at the broadcast seam.
    assert!(
        run.st
            .wallet()
            .get_transaction(txid)
            .expect("queries the wallet")
            .is_none(),
        "premise: proving leaves no record in the wallet's transaction tables",
    );

    // Taking the transaction for broadcast is the write under test, and it is called here rather
    // than through `perform_broadcast` so that the record can be observed in the window the seam
    // opens: recorded, but not yet submitted and so still UNMINED.
    let tx = X::take_for_broadcast(&mut run.store(), &mut committed.state, prep_id)
        .expect("finalizes and records the broadcastable preparation");

    let (zip318_kind, mined_height) = stored_classification(&mut run);
    assert_eq!(
        mined_height, None,
        "premise: the preparation is still unmined when the classification must already be present",
    );
    assert_eq!(
        zip318_kind, expected,
        "the recorded preparation is classified against ZIP 318 before it mines",
    );

    // Submitting mines and scans the transaction, so the wallet now re-learns it the way it learns
    // about any transaction: through `put_tx_data` and the enhance path. This is the tail of
    // `perform_broadcast`, the transaction having already been taken above.
    let (height, _) = run.st.generate_next_block_from_tx(1, &tx);
    run.st.scan_cached_blocks(height, 1);
    committed.state.mark_broadcast(prep_id);
    committed.state.mark_mined(prep_id, height);
    run.persist(&mut committed.state);

    let (zip318_kind, mined_height) = stored_classification(&mut run);
    assert!(
        mined_height.is_some(),
        "premise: the preparation is mined once it has been broadcast and scanned",
    );
    assert_eq!(
        zip318_kind, expected,
        "mining and rescanning the preparation leaves its recorded classification intact",
    );
}

/// The adapter reports the WALLET's anchor retention interval as its anchor bucket interval, and
/// every anchor a committed migration draws lands on that grid.
///
/// This is the property that makes the two grids incapable of disagreeing: the interval is never
/// configured on the migration side, so a wallet configured with a non-default retention interval
/// automatically schedules its migration against the boundaries it actually retains.
fn migration_anchors_to_the_wallets_configured_retention_grid<X>()
where
    X: SimulatedCrossing,
{
    // A short grid, so a migration reaches anchor viability without waiting out 144-block buckets.
    let retention = AnchorRetentionInterval::custom(NonZeroU32::new(12).expect("nonzero"));
    // Several transfers, so that several boundaries must be retained.
    let scenario = Scenario::new::<X>(SourceNotes::SmallHolder);
    let mut run = Run::<X>::setup_retaining(&scenario, retention);

    // The adapter reports the wallet's grid, not the ZIP 318 default, and scales the delays to it
    // rather than crossing a 12-block grid with three-hour ZIP 318 delays.
    let sched_params = run.adapter(None).scheduling_params();
    let interval = sched_params.anchor_bucket_interval();
    assert_eq!(interval, retention);
    assert_ne!(interval, AnchorBucketInterval::ZIP_318);
    assert_eq!(
        sched_params,
        SchedulingParams::new_with_default_distributions(interval),
        "the adapter derives its delays from the wallet's interval",
    );

    // Every transfer anchors to a boundary of the WALLET's grid; nothing lands off it, and the
    // migration records that grid so a later reconfiguration is detectable.
    let mut committed = run.plan_and_commit(&scenario);
    assert_eq!(committed.state.anchor_bucket_interval(), interval);
    let grid = AnchorGrid::new(interval, BlockSpacing::for_network(&run.network));
    let boundaries = |state: &MigrationState<X>| -> Vec<(MigrationTransferId, BlockHeight)> {
        state
            .transactions()
            .iter()
            .filter(|t| matches!(t.kind(), MigrationTxKind::Transfer { .. }))
            .map(|t| {
                let boundary = t
                    .anchor_boundary()
                    .expect("every committed transfer carries its boundary");
                (t.id(), boundary)
            })
            .collect()
    };
    let transfer_boundaries = boundaries(&committed.state);
    assert!(
        !transfer_boundaries.is_empty(),
        "the migration commits at least one transfer"
    );
    for (_, boundary) in &transfer_boundaries {
        assert!(
            grid.is_boundary(*boundary),
            "anchor {boundary:?} is not on the wallet's {}-block retention grid",
            interval.block_count(),
        );
    }

    // Now the part that ties the two grids together for real: mine the preparations so the funding
    // notes exist, then bury each transfer's boundary far enough behind the chain tip that its
    // checkpoint survives only because the wallet RETAINED it, and prove against it. Without
    // retention on the wallet's configured grid this fails with `AnchorNotFound`.
    run.drive_preparations(&mut committed);
    if X::Source::NULLIFIER_BINDING == BindingTime::InputsMined {
        let AdvanceStep::Build { ids } = run.advance(&mut committed.state) else {
            panic!("the transfers are built once the notes that they spend are mined");
        };
        run.perform_build(&mut committed.state, &ids);
    }

    // The wallet also retains the grid of every unfinished migration that it stores. The stored
    // migration is on the same grid, so it is removed while the boundaries are buried: what then
    // keeps their checkpoints is the wallet's own configuration.
    run.forget_stored_migration();

    // `zcash_client_sqlite` keeps only the most recent 100 checkpoints, so burying the boundary
    // deeper than that is what makes the proof depend on retention rather than on ordinary
    // checkpoint survival.
    const PRUNING_DEPTH: u32 = 100;
    let deepest = transfer_boundaries
        .iter()
        .map(|(_, boundary)| *boundary)
        .max()
        .expect("there is at least one transfer");
    while run.tip() <= deepest + PRUNING_DEPTH + 10 {
        run.mine_empty_block();
    }
    run.persist(&mut committed.state);

    for (transfer_id, _) in &transfer_boundaries {
        let kind = committed
            .state
            .transaction(*transfer_id)
            .expect("the transfer is present")
            .kind();
        assert_eq!(
            run.perform_prove(&mut committed.state, *transfer_id, kind),
            ProveStepOutcome::Proved,
        );
    }
    // The proving-time re-draw never fired, so each proof was made against the RETAINED boundary
    // recorded above.
    assert_eq!(boundaries(&committed.state), transfer_boundaries);
}

/// Proving a migration transaction RESERVES the notes it spends, and the reservation is advisory:
/// the account's own spending is steered away from those notes by default, but a caller that names
/// the migration's lock owner still reaches them.
///
/// This is the property that lets a wallet schedule a migration without taking the user's money
/// hostage. A migration transaction that is signed and proved is a broadcastable artifact
/// committing to specific notes, so by default nothing else should select them; but the user must
/// remain able to pay, swap, or send at any moment, which they do by passing the migration's own
/// owners in a [`LockedInputPolicy`] override. Locking is a DEFAULT, never a veto.
fn proving_locks_the_spent_notes_without_taking_them_from_the_user<X>()
where
    X: SimulatedCrossing,
{
    // One source note keeps the migration to a single preparation layer, so the first prove is the
    // one that reserves the account's only spendable note.
    let scenario = Scenario::new::<X>(SourceNotes::Smallest);
    let mut run = Run::<X>::setup(&scenario);
    let mut committed = run.plan_and_commit(&scenario);

    let prep_id = committed
        .state
        .transactions()
        .iter()
        .find(|t| matches!(t.kind(), MigrationTxKind::Preparation { .. }))
        .expect("the migration has a preparation transaction")
        .id();

    let account_id = run.account_id;

    // Before proving, nothing is reserved and the account's notes are selectable by default.
    assert!(
        run.st
            .wallet()
            .get_locked_outputs(account_id)
            .expect("reads the locked outputs")
            .is_empty(),
        "a committed but unproved migration reserves nothing"
    );
    let selectable_before = run
        .source_notes(LockFilter::Policy(&LockedInputPolicy::Exclude))
        .len();
    assert!(
        selectable_before > 0,
        "the funded account has selectable notes before proving"
    );

    let outcome = run
        .try_prove_preparation(&mut committed.state, prep_id)
        .expect("proves the preparation transaction");
    // The proof — and the lock-owner token it was reserved under — travel as a value; the state
    // records both through the store seam.
    let engine::ProveOutcome::Proved(proven) = outcome else {
        panic!("expected a proof, got {outcome:?}");
    };
    run.store()
        .store_proved_transaction(&mut committed.state, proven)
        .expect("records the proof");

    let proved = committed
        .state
        .transactions()
        .iter()
        .find(|t| t.id() == prep_id)
        .expect("the preparation transaction is present");
    assert!(matches!(proved.state(), MigrationTxState::Proved));

    // The transaction records the token its notes were reserved under, so the reservation can be
    // named (and released) later from the persisted migration alone.
    let owner = proved
        .lock_owner()
        .expect("a proved transaction records the lock owner its notes were reserved under");

    // The notes the transaction spends are now reserved.
    let locked = run
        .st
        .wallet()
        .get_locked_outputs(account_id)
        .expect("reads the locked outputs");
    assert!(
        !locked.is_empty(),
        "proving reserves the notes the transaction spends"
    );

    // Reserved notes drop out of DEFAULT selection: another flow will not pick them by accident.
    let selectable_after = run
        .source_notes(LockFilter::Policy(&LockedInputPolicy::Exclude))
        .len();
    assert_eq!(
        selectable_after,
        selectable_before - locked.len(),
        "exactly the reserved notes leave the default candidate set"
    );

    // ...but the user is NOT locked out. Naming the migration's owner brings them back, which is
    // how a wallet lets a payment spend through a migration in flight.
    let owners = NonEmptyBTreeSet::from_set(BTreeSet::from([LockOwner::new(*owner.as_bytes())]))
        .expect("the migration holds at least one lock owner");
    let policy = LockedInputPolicy::PreferUnlocked(owners);
    let selectable_with_override = run.source_notes(LockFilter::Policy(&policy)).len();
    assert_eq!(
        selectable_with_override, selectable_before,
        "naming the migration's lock owner restores every reserved note to the candidate set, so \
         a user payment is never blocked by a migration in flight"
    );
}

/// A note already reserved by ANOTHER flow is not stolen by the migration: proving reports the
/// conflict and the transaction stays `Signed` rather than becoming a `Proved` artifact whose
/// inputs the wallet has already promised elsewhere.
///
/// This is the losing side of the same rule as the test above. The user's in-flight payment holds
/// the note; the migration transaction's spends were fixed by its signature, so it cannot select
/// around the conflict and must wait (or die at its expiry) instead.
fn proving_refuses_to_take_a_note_another_flow_has_reserved<X>()
where
    X: SimulatedCrossing,
{
    let scenario = Scenario::new::<X>(SourceNotes::Smallest);
    let mut run = Run::<X>::setup(&scenario);
    let mut committed = run.plan_and_commit(&scenario);

    let prep_id = committed
        .state
        .transactions()
        .iter()
        .find(|t| matches!(t.kind(), MigrationTxKind::Preparation { .. }))
        .expect("the migration has a preparation transaction")
        .id();

    let tip = run.tip();

    // Another flow gets there first and reserves every note in the account, well past the
    // migration transaction's own expiry.
    let rival = LockOwner::new([0x5Au8; 32]);
    let rival_outputs: Vec<OutputRef> = run
        .source_notes(LockFilter::Unfiltered)
        .into_iter()
        .map(|(output, _)| output)
        .collect();
    assert!(!rival_outputs.is_empty(), "the funded account holds notes");
    run.st
        .wallet_mut()
        .lock_outputs(&rival_outputs, rival, tip + 10_000)
        .expect("the rival flow reserves the notes first");

    let result = run.try_prove_preparation(&mut committed.state, prep_id);
    assert!(
        matches!(
            result,
            Err(engine::ProveError::Prover(WalletProveError::Lock(_)))
        ),
        "proving must report the reservation conflict, got {result:?}"
    );

    let unchanged = committed
        .state
        .transactions()
        .iter()
        .find(|t| t.id() == prep_id)
        .expect("the preparation transaction is present");
    assert!(
        matches!(unchanged.state(), MigrationTxState::Signed),
        "a transaction that could not reserve its inputs stays Signed"
    );
    assert_eq!(
        unchanged.lock_owner(),
        None,
        "a transaction that could not reserve its inputs records no lock owner"
    );
}

/// The whole cancel affordance, end to end against a funded wallet: a committed-and-proved
/// migration is cancelled at the user's request, its reservation is released so the account's
/// notes return to DEFAULT selection immediately, the record is terminal-but-retained, and a
/// replacement migration plans over the FULL spendable balance — the assertion that fails for
/// the wrong reason if any cleanup is skipped (a plan over a shrunken balance still "succeeds").
fn cancel_returns_the_balance_and_retains_the_record<X>()
where
    X: SimulatedCrossing,
{
    let scenario = Scenario::new::<X>(SourceNotes::Smallest);
    let mut run = Run::<X>::setup(&scenario);
    let mut committed = run.plan_and_commit(&scenario);

    // Prove the (single) preparation, taking the reservation on the account's only note.
    let prep_id = committed
        .state
        .transactions()
        .iter()
        .find(|t| matches!(t.kind(), MigrationTxKind::Preparation { .. }))
        .expect("the migration has a preparation transaction")
        .id();
    let account_id = run.account_id;
    let outcome = run
        .try_prove_preparation(&mut committed.state, prep_id)
        .expect("proves the preparation transaction");
    let engine::ProveOutcome::Proved(proven) = outcome else {
        panic!("expected a proof, got {outcome:?}");
    };
    run.store()
        .store_proved_transaction(&mut committed.state, proven)
        .expect("records the proof");
    assert!(
        !run.st
            .wallet()
            .get_locked_outputs(account_id)
            .expect("reads the locked outputs")
            .is_empty(),
        "premise: the proved preparation holds a reservation"
    );

    // CANCEL. One call: reservations released, record terminal, outcome reported.
    let outcome = X::cancel_migration(&mut run.store());
    let never_broadcast: Vec<_> = committed
        .state
        .transactions()
        .iter()
        .map(|t| t.id())
        .collect();
    assert_eq!(
        outcome.released(),
        never_broadcast.as_slice(),
        "every never-broadcast transaction — the proved preparation and the still-signed \
         transfer alike — is released"
    );
    assert!(outcome.in_flight().is_empty());

    // The reservation is gone NOW — not at lock expiry — so default selection sees every note.
    assert!(
        run.st
            .wallet()
            .get_locked_outputs(account_id)
            .expect("reads the locked outputs")
            .is_empty(),
        "cancel released the reservation"
    );
    let default_selectable = run
        .source_notes(LockFilter::Policy(&LockedInputPolicy::Exclude))
        .len();
    assert!(
        default_selectable > 0,
        "the account's notes are back in default selection"
    );

    // The record is terminal-but-retained; the drive read has moved on.
    assert_eq!(run.stored_migration(), None);
    assert_eq!(
        run.latest_migration().map(|s| s.status()),
        Some(MigrationStatus::Cancelled),
    );

    // A replacement migration plans over the FULL balance — not a shrunken one. Planning reads
    // the wallet's spendable notes, so this is the assertion that fails for the wrong reason if
    // any cleanup were skipped: a plan over a shrunken balance still "succeeds".
    let migratable = {
        let stored = run.latest_migration();
        let adapter = run.adapter(stored);
        let mut rng = ChaCha8Rng::seed_from_u64(0xCA);
        let plan = engine::plan_migration(&run.network, &adapter, &mut rng)
            .expect("a replacement migration plans over the released balance");
        plan.denominations().total_migratable()
    };
    assert!(
        migratable > Zatoshis::ZERO,
        "the replacement plan migrates a nonzero balance"
    );
    assert_eq!(
        migratable, scenario.expected.migrated,
        "the replacement plan covers exactly what the original planned — the full balance, \
         not the fraction a stranded reservation would leave"
    );
}

/// The scenario the unsatisfiability machinery exists for: while a committed migration waits out
/// its privacy schedule, the user spends the whole balance — a "send max" to an external address —
/// consuming the very funding notes the pre-signed crossings were built to spend.
///
/// Nothing tells the migration. What it has instead is the wallet's own view, and this drives that
/// view through both seams that read it, over a real chain and a real store:
///
/// 1. the PROVE seam. Proving a crossing whose funding note the wallet no longer holds unspent is
///    not an error: the prover reports the note absent from the account's unspent set, the engine
///    sharpens that membership observation into positive spend evidence (every dependency of this
///    transfer is mined at a height the wallet has scanned past), and the transfer is marked at the
///    height the observation rests on.
/// 2. the DRIVE seam. `advance_migration` puts the same transfer to the SQLite satisfiability
///    oracle, which recognizes the spend in the wallet's own note-spend tables, records it, and —
///    the whole of the planned crossing value now unsatisfiable, far above the committed
///    threshold — reports `Replan` with every mark durably persisted.
///
/// The consumer's contracted response to `Replan` then completes the loop: supersede, and the
/// commit guard that refused a replacement a moment earlier accepts one for the remaining balance.
fn a_send_max_sweep_marks_the_migration_and_forces_a_replan<X>()
where
    X: SimulatedCrossing,
{
    // The cheapest scenario that still has both a preparation and a crossing: one funding note,
    // one transfer, so the swept share is the whole planned crossing value.
    let scenario = Scenario::new::<X>(SourceNotes::Smallest);

    let mut run = Run::<X>::setup(&scenario);
    let mut committed = run.plan_and_commit(&scenario);
    let transfer_id = run.drive_to_first_transfer_step(&mut committed);

    // The user sweeps the account. The transfer's funding note is now spent by a mined
    // transaction the wallet has scanned; the migration still believes it is spendable.
    run.sweep_to_external();
    let as_of_height = run.fully_scanned_height();

    // (1) The PROVE seam, on a copy of the state, so the drive seam below is exercised from the
    // same starting point rather than from this determination's marks.
    let mut probe = committed.state.clone();
    let outcome = run
        .try_prove_transfer(&mut probe, transfer_id, 13)
        .expect("an unavailable input is answered, never raised as an error");
    assert_eq!(
        outcome,
        engine::ProveOutcome::MarkedUnsatisfiable {
            replan_required: true
        },
        "a swept funding note with every dependency mined and scanned is positive spend evidence",
    );
    assert_eq!(
        probe
            .transactions()
            .iter()
            .find(|t| t.id() == transfer_id)
            .expect("the transfer is present")
            .unsatisfiable_at(),
        Some(as_of_height),
        "the mark carries the fully-scanned height the observation rests on",
    );

    // (2) The DRIVE seam. The oracle reads the same spend out of the wallet's tables, the whole
    // planned crossing value is unsatisfiable, and the committed threshold is exceeded.
    assert_eq!(
        run.advance(&mut committed.state),
        AdvanceStep::Replan,
        "a fully swept migration is re-planned rather than retried",
    );
    for tx in committed.state.transactions() {
        if matches!(tx.kind(), MigrationTxKind::Transfer { .. }) {
            assert_eq!(
                tx.unsatisfiable_at(),
                Some(as_of_height),
                "every affected transfer is marked at the observation's height",
            );
        }
    }

    // The marks are DURABLE: `advance_migration` wrote them back before returning the step, so a
    // wallet that stops here and resumes later re-reads them rather than re-deriving them.
    let stored = run
        .stored_migration()
        .expect("the store holds the migration");
    for tx in stored.transactions() {
        if matches!(tx.kind(), MigrationTxKind::Transfer { .. }) {
            assert_eq!(
                tx.unsatisfiable_at(),
                Some(as_of_height),
                "the mark survives the round trip through the store",
            );
        }
    }
    assert!(
        stored.replan_required(),
        "the persisted migration still reports the replan",
    );

    // Nothing is left to migrate right now: the sweep took the whole balance.
    {
        let stored = run.stored_migration();
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        let adapter = run.adapter(stored);
        assert!(
            matches!(
                engine::plan_migration(&run.network, &adapter, &mut rng),
                Err(engine::MigrationError::NothingToMigrate),
            ),
            "the sweep left no migratable balance",
        );
    }

    // Fund the account afresh, so a replacement migration has something to plan over. Enough
    // blocks follow for the new note to become spendable and its shard to complete.
    let (h, _, _) = run.st.generate_next_block(
        &run.fvk.clone(),
        AddressType::DefaultExternal,
        zats(2 * COIN),
    );
    run.st.scan_cached_blocks(h, 1);
    for _ in 0..(SHARD_COMPLETION_BLOCKS + 10) {
        run.mine_empty_block();
    }

    // The commit guard REFUSES while the superseded-but-not-yet-marked migration is in progress:
    // a committed migration is resumed from the store, never rebuilt over.
    let tip = run.target_height() - 1;
    {
        let stored = run.stored_migration();
        let mut rng = ChaCha8Rng::seed_from_u64(2);
        let mut adapter = run.adapter(stored);
        let plan = engine::plan_migration(&run.network, &adapter, &mut rng)
            .expect("plans the fresh balance");
        let sk = X::Pool::usk_to_sk(&run.usk);
        assert!(
            matches!(
                engine::commit_preparation_with_funding(
                    &run.network,
                    TargetHeight::from(tip + 1),
                    &mut adapter,
                    sk,
                    &plan,
                    &mut rng,
                    ReplanThreshold::DEFAULT,
                ),
                Err(engine::CommitError::MigrationInProgress),
            ),
            "an in-progress migration is never committed over",
        );
    }

    // The consumer's contracted response to `Replan`: supersede, and persist.
    committed.state.mark_superseded();
    run.persist(&mut committed.state);
    assert!(
        run.latest_migration()
            .expect("the store retains the migration")
            .is_terminal(),
        "the persisted migration is terminal (retained history, gone from the pending-only \
         read), so a replacement may take its place",
    );

    // Now the guard accepts, and the remaining balance is committed to a fresh migration.
    let stored = run.stored_migration();
    let mut rng = ChaCha8Rng::seed_from_u64(3);
    let mut adapter = run.adapter(stored);
    let plan =
        engine::plan_migration(&run.network, &adapter, &mut rng).expect("plans the fresh balance");
    let sk = X::Pool::usk_to_sk(&run.usk);
    let (replanned, _) = engine::commit_preparation_with_funding(
        &run.network,
        TargetHeight::from(tip + 1),
        &mut adapter,
        sk,
        &plan,
        &mut rng,
        ReplanThreshold::DEFAULT,
    )
    .expect("the commit guard accepts a replacement for a superseded migration");
    assert!(
        !replanned.is_terminal(),
        "the replacement migration is live",
    );
    assert!(
        replanned
            .transactions()
            .iter()
            .any(|t| matches!(t.kind(), MigrationTxKind::Transfer { .. })),
        "the replacement migration carries crossings for the remaining balance",
    );
    assert!(
        replanned
            .transactions()
            .iter()
            .all(|t| t.unsatisfiable_at().is_none()),
        "the replacement carries none of the superseded migration's marks",
    );
}

/// The scenario a broadcast-failure report exists for: the wallet wakes to BROADCAST without
/// syncing (ZIP 318 keeps sync traffic out of a broadcast session), the node refuses the
/// transaction, and the wallet's own tables still show its inputs unspent. The node's rejection is
/// testimony from another observer, so it can never mark; what it does is withhold the transaction
/// and hold the drive loop at `Reevaluate` until the wallet has scanned the chain state the
/// rejection could rest on.
///
/// Both adjudications are driven here, over a real chain and a real store, in the order a wallet
/// could meet them:
///
/// 1. TRANSIENT. A rejection with nothing behind it (the node was out of sync, a mempool
///    conflict). The wallet syncs past the reported tip, the oracle finds the crossing's inputs
///    exactly where they were, the report is discharged, and the broadcast is offered again — in
///    the same call that adjudicated it.
/// 2. REAL. Another wallet on the same seed has spent the funding notes in a block this wallet has
///    not scanned. The same sync turns the same rejection into an ordinary evidence-backed
///    `InputsSpent` mark, and — the whole planned crossing value now unsatisfiable — a `Replan`.
///
/// The distinction is never taken from the node: both rejections are reported identically, and the
/// wallet's own view is what separates them.
fn a_rejected_broadcast_is_withheld_until_the_wallet_can_adjudicate_it<X>()
where
    X: SimulatedCrossing,
{
    let scenario = Scenario::new::<X>(SourceNotes::Smallest);

    let mut run = Run::<X>::setup(&scenario);
    let mut committed = run.plan_and_commit(&scenario);
    let transfer_id = run.drive_to_first_transfer_broadcast(&mut committed);

    let transfer = |state: &MigrationState<X>| {
        state
            .transactions()
            .iter()
            .find(|t| t.id() == transfer_id)
            .expect("the crossing is present")
            .clone()
    };

    // (1) THE TRANSIENT REJECTION. A block is mined that this wallet has not scanned — nothing in
    // it touches the account — and the node the wallet submits to reports that tip when it
    // refuses the transaction.
    let (node_tip, _) = run.st.generate_empty_block();
    assert!(
        run.fully_scanned_height() < node_tip,
        "the broadcast session did not sync, so the node knows a chain the wallet does not",
    );
    committed
        .state
        .report_broadcast_failure(transfer_id, node_tip);
    run.persist(&mut committed.state);

    assert_eq!(
        run.advance(&mut committed.state),
        AdvanceStep::Reevaluate,
        "an unadjudicated rejection outranks every other step",
    );
    assert!(
        committed
            .state
            .transactions()
            .iter()
            .all(|t| t.unsatisfiable_at().is_none()),
        "testimony from another observer never marks",
    );
    assert_eq!(
        committed
            .state
            .transaction_statuses(run.targets())
            .iter()
            .find(|s| s.id() == transfer_id)
            .expect("the crossing is present")
            .blocked_on(),
        Some(Blocker::AwaitingReevaluation),
    );

    // The wallet syncs at its next wake-up, and the oracle can now answer about the chain the
    // node named. Nothing obstructs the crossing, so the rejection was transient.
    run.st.scan_cached_blocks(node_tip, 1);
    assert_eq!(
        run.advance(&mut committed.state),
        AdvanceStep::Broadcast { id: transfer_id },
        "a discharged report returns the crossing to the broadcast queue in the same call",
    );
    assert_eq!(transfer(&committed.state).broadcast_failure_at(), None);
    assert_eq!(
        transfer(
            &run.stored_migration()
                .expect("the store holds the migration")
        )
        .broadcast_failure_at(),
        None,
        "the discharge is durable before the step is surfaced",
    );

    // (2) THE REAL REJECTION. Another wallet on the same seed sweeps the account; the spend is
    // mined in a block this wallet has not scanned, so its own tables still show the funding note
    // unspent — and the node refuses the crossing that spends it. The sibling holds no record of
    // this wallet's proved-but-unbroadcast crossing, so its selection is free to take the funding
    // note this wallet's own selection would refuse; lifting the pending spend marks is what
    // lets this wallet's machinery enact the sibling's sweep.
    run.forget_pending_spend_marks(
        transfer(&committed.state)
            .txid()
            .expect("the transaction is built"),
    );
    let sweep_tip = run.sweep_to_external_unscanned();
    assert!(run.fully_scanned_height() < sweep_tip);
    committed
        .state
        .report_broadcast_failure(transfer_id, sweep_tip);
    run.persist(&mut committed.state);

    assert_eq!(
        run.advance(&mut committed.state),
        AdvanceStep::Reevaluate,
        "the second rejection is reported exactly like the first",
    );
    assert_eq!(
        transfer(&committed.state).unsatisfiable(),
        None,
        "and is no more evidence than the first was",
    );

    // The same sync, the opposite verdict: the wallet now sees its own note spent by a mined
    // transaction, which is evidence, and the ordinary marking machinery takes over.
    run.st.scan_cached_blocks(sweep_tip, 1);
    let as_of_height = run.fully_scanned_height();
    assert_eq!(
        run.advance(&mut committed.state),
        AdvanceStep::Replan,
        "the whole planned crossing value is unsatisfiable, past the committed threshold",
    );
    let adjudicated = transfer(&committed.state);
    assert_eq!(
        adjudicated.unsatisfiable(),
        Some((as_of_height, satisfiability::UnsatisfiableKind::InputsSpent)),
        "the rejection is adjudicated into a mark resting on the wallet's own scanned evidence",
    );
    assert_eq!(
        adjudicated.broadcast_failure_at(),
        None,
        "and the testimony that raised the question is discharged",
    );
    let stored = transfer(
        &run.stored_migration()
            .expect("the store holds the migration"),
    );
    assert_eq!(
        (stored.unsatisfiable(), stored.broadcast_failure_at()),
        (
            Some((as_of_height, satisfiability::UnsatisfiableKind::InputsSpent)),
            None
        ),
        "both survive the round trip through the SQLite store",
    );
    assert!(committed.state.replan_required());
}

/// The transaction the stored proven PCZT for `id` extracts to.
fn extract_proven<X>(state: &MigrationState<X>, id: MigrationTransferId) -> Transaction
where
    X: SimulatedCrossing,
{
    let proven = state
        .transaction(id)
        .and_then(|tx| tx.pczt())
        .expect("the transaction is built");
    let pczt = Pczt::parse(proven).expect("parses the proven PCZT");
    X::extract(pczt)
}

/// A settled reorg that reaches BELOW a broadcast crossing's anchor boundary: the chain state its
/// proof was made over is gone, so as proven it can never be mined, and no amount of waiting or
/// re-broadcasting will change that.
///
/// This is the anchor-validity arm of the satisfiability oracle, driven over a real chain. The
/// setup makes the displacement genuine rather than incidental: a wallet note arrives BELOW the
/// crossing's boundary, so the tree the crossing anchors to contains a commitment the reorg
/// discards, and the replacement chain never commits it. The installed anchor is therefore the
/// root of no block of the chain the wallet now holds — which is exactly the condition the oracle
/// must establish before marking, since consensus accepts an anchor that is the root of ANY
/// previous block and a reorg that merely re-arranges the same outputs leaves the old root live.
///
/// `advance_migration`'s in-flight sweep is what finds it. A broadcast-but-unmined transaction is
/// never named as a step, so no candidate check would ever reach it; the sweep asks after exactly
/// this one question, for exactly this set of transactions.
fn a_settled_reorg_below_a_broadcast_crossings_anchor_marks_it<X>()
where
    X: SimulatedCrossing,
{
    let scenario = Scenario::new::<X>(SourceNotes::Smallest);

    let mut run = Run::<X>::setup(&scenario);
    let mut committed = run.plan_and_commit(&scenario);
    run.drive_preparations(&mut committed);

    let (transfer_id, boundary) = {
        let transfer = committed
            .state
            .transactions()
            .iter()
            .find(|t| matches!(t.kind(), MigrationTxKind::Transfer { .. }))
            .expect("the migration has a crossing");
        (
            transfer.id(),
            transfer
                .anchor_boundary()
                .expect("a committed transfer carries its boundary"),
        )
    };

    // A wallet note arrives just BELOW the crossing's anchor boundary, so the tree state the
    // crossing anchors to contains a commitment that exists only on this chain. Without it, a
    // reorg below the boundary would leave the boundary's root unchanged — the empty blocks in
    // between add nothing to the tree — and the installed anchor would still be live, which is
    // the answer the oracle should give and not the one under test here.
    //
    // It sits just below the boundary on purpose: the fork must stay inside the wallet's rewind
    // window (this crate retains the most recent hundred checkpoints), and a deeper fork could
    // not be truncated to at all.
    assert!(
        run.tip() + 2 < boundary,
        "the preparations mined well below the crossing's boundary",
    );
    while run.tip() + 2 < boundary {
        run.mine_empty_block();
    }
    let fvk = run.fvk.clone();
    let (note_height, _, _) =
        run.st
            .generate_next_block(&fvk, AddressType::DefaultExternal, zats(COIN / 10));
    run.st.scan_cached_blocks(note_height, 1);
    assert_eq!(note_height + 1, boundary);

    // Prove the crossing against that boundary, then record its submission. The privacy schedule
    // would put the broadcast step many blocks further on, and driving there would carry the chain
    // past the point where the reorg below the boundary is still a rewind the wallet can perform;
    // what is under test is the judgment made on a transaction ALREADY in flight, so the
    // submission is recorded through the same mutator a consumer calls after submitting.
    let mut waited = 0u32;
    loop {
        match run.advance(&mut committed.state) {
            AdvanceStep::Build { ids } => run.perform_build(&mut committed.state, &ids),
            AdvanceStep::Prove { transactions } => {
                assert_eq!(
                    transactions.iter().map(|t| t.id()).collect::<Vec<_>>(),
                    vec![transfer_id]
                );
                assert_eq!(
                    run.perform_prove(&mut committed.state, transfer_id, transactions[0].kind()),
                    ProveStepOutcome::Proved,
                );
                break;
            }
            AdvanceStep::Waiting => {
                assert!(
                    waited < MAX_WAITING_BLOCKS,
                    "the crossing never became provable"
                );
                waited += 1;
                run.mine_empty_block();
            }
            other => panic!("a healthy migration never needs {other:?}"),
        }
    }
    assert_eq!(
        extract_proven(&committed.state, transfer_id).txid(),
        committed
            .state
            .transactions()
            .iter()
            .find(|t| t.id() == transfer_id)
            .expect("the transfer is stored")
            .txid()
            .expect("the transaction is built"),
        "the stored id must be the extracted transaction's own",
    );
    committed.state.mark_broadcast(transfer_id);
    run.persist(&mut committed.state);

    // The reorg. The wallet truncates to below the interposed note and re-scans a chain whose
    // replacement blocks carry no notes at all, and the consumer's reorg hook rolls the migration
    // back with it (nothing to roll back yet: the crossing is in flight and unmarked).
    let fork = note_height - 1;
    run.st.truncate_to_height(fork);
    let released = committed
        .state
        .truncate_to_height(fork, X::Source::NULLIFIER_BINDING);
    assert_eq!(released, vec![]);
    run.persist(&mut committed.state);

    // Rebuild the chain past the boundary, and then past it by the settle depth: only then is the
    // displacement definitive.
    while run.tip() < boundary + SETTLE_DEPTH.blocks() - 1 {
        run.mine_empty_block();
    }
    let unsettled = run.fully_scanned_height();
    assert_eq!(
        unsettled,
        boundary + (SETTLE_DEPTH.blocks() - 1),
        "the chain sits one block short of the settle depth",
    );
    assert_eq!(
        run.advance(&mut committed.state),
        AdvanceStep::Waiting,
        "one block short of the settle depth, the displacement concludes nothing",
    );
    assert!(
        committed
            .state
            .transactions()
            .iter()
            .all(|t| t.unsatisfiable_at().is_none()),
        "nothing is marked before the displacement settles",
    );

    // One more block, and the displacement is settled: the in-flight sweep marks the crossing at
    // the height the observation rests on, the whole planned crossing value is unsatisfiable, and
    // the migration is re-planned.
    run.mine_empty_block();
    let as_of_height = run.fully_scanned_height();
    assert_eq!(
        run.advance(&mut committed.state),
        AdvanceStep::Replan,
        "a crossing whose anchor a settled reorg destroyed is re-planned, not retried",
    );
    assert_eq!(
        committed
            .state
            .transactions()
            .iter()
            .find(|t| t.id() == transfer_id)
            .expect("the crossing is present")
            .unsatisfiable_at(),
        Some(as_of_height),
        "the mark carries the fully-scanned height the observation rests on",
    );
    assert_eq!(
        run.stored_migration()
            .expect("the store holds the migration")
            .transactions()
            .iter()
            .find(|t| t.id() == transfer_id)
            .expect("the crossing is present")
            .unsatisfiable_at(),
        Some(as_of_height),
        "the in-flight sweep's mark is persisted before the step is surfaced",
    );

    // And it is exactly as revocable as the chain it rests on: a rewind below the mark's stamp
    // clears it, because the state that displaced the anchor no longer exists either.
    let released = committed
        .state
        .truncate_to_height(as_of_height - 1, X::Source::NULLIFIER_BINDING);
    assert_eq!(released, vec![]);
    assert!(
        committed
            .state
            .transactions()
            .iter()
            .all(|t| t.unsatisfiable_at().is_none()),
        "reorg truncation below the mark's stamp clears it",
    );
}

/// More notes than one transaction can spend are merged in layers. A crossing that can name the
/// notes of the migration before they are mined has the user sign once; for any other, the user
/// signs each layer, and then the transfers, once the notes that they spend are mined.
fn a_preparation_in_layers_is_signed_as_early_as_the_crossing_allows<X>()
where
    X: SimulatedCrossing,
{
    /// The fewest layers of which one waits for another.
    const MIN_LAYERS: usize = 2;
    let scenario = Scenario::new::<X>(SourceNotes::ManySmall);
    let mut run = Run::<X>::setup(&scenario);
    let mut committed = run.plan_and_commit(&scenario);

    run.drive_to_completion(&mut committed, &scenario);

    let layers = committed.preparation_layers;
    assert!(layers >= MIN_LAYERS, "the preparation has layers");
    match X::Source::NULLIFIER_BINDING {
        BindingTime::Plan => assert_eq!(run.signing_sessions, 1),
        BindingTime::InputsMined => assert!(run.signing_sessions > layers),
    }
}

/// The simulation of what only a migration out of Sapling does: a reorg can void a signature, since
/// the nullifiers that it covers depend on where the notes are mined.
mod late_signing {
    use std::collections::BTreeSet;

    use sapling::Nullifier;

    use super::*;

    /// The nullifiers of the transfers that are signed.
    fn signed_transfer_nullifiers(
        state: &MigrationState<SaplingToIronwood>,
    ) -> BTreeSet<Nullifier> {
        state
            .transactions()
            .iter()
            .filter(|tx| matches!(tx.kind(), MigrationTxKind::Transfer { .. }))
            .filter(|tx| tx.state() == MigrationTxState::Signed)
            .flat_map(|tx| tx.spend_nullifiers().clone())
            .collect()
    }

    /// A reorg after the transfers are signed mines the preparation again, behind an output of
    /// somebody else. The funding notes move in the commitment tree, which changes their
    /// nullifiers, so the signed transfers are void. The engine asks to build them again, and the
    /// migration ends as planned.
    #[test]
    #[cfg_attr(
        feature = "ignore-expensive-tests",
        ignore = "covered by the expensive-test CI matrix"
    )]
    fn a_reorg_that_moves_the_funding_notes_rebuilds_the_transfers() {
        let scenario = Scenario::new::<SaplingToIronwood>(SourceNotes::Smallest);
        let mut run = Run::<SaplingToIronwood>::setup(&scenario);
        let mut committed = run.plan_and_commit(&scenario);
        run.drive_preparations(&mut committed);
        let mined_height = run.tip();
        let AdvanceStep::Build { ids: exp_ids } = run.advance(&mut committed.state) else {
            panic!("the transfers are built once the notes that they spend are mined");
        };
        run.perform_build(&mut committed.state, &exp_ids);
        let old_nullifiers = signed_transfer_nullifiers(&committed.state);
        assert_eq!(old_nullifiers.len(), exp_ids.len());
        let preparation = committed
            .state
            .transactions()
            .iter()
            .find(|tx| matches!(tx.kind(), MigrationTxKind::Preparation { .. }))
            .and_then(|tx| tx.txid())
            .expect("the preparation is built");
        let preparation = run
            .st
            .wallet()
            .get_transaction(preparation)
            .expect("queries the wallet")
            .expect("the wallet recorded the preparation at its broadcast");

        // The reorg.
        run.st.truncate_to_height(mined_height - 1);
        committed.state = run
            .stored_migration()
            .expect("the migration is in progress");
        for id in &exp_ids {
            let state = committed.state.transaction(*id).map(|tx| tx.state());
            assert_eq!(state, Some(MigrationTxState::Planned));
        }
        let other_fvk = SaplingPoolTester::sk_to_fvk(&SaplingPoolTester::sk(&[0xf5; 32]));
        let (height, _, _) =
            run.st
                .generate_next_block(&other_fvk, AddressType::DefaultExternal, zats(COIN));
        run.st.scan_cached_blocks(height, 1);
        let (height, _) = run.st.generate_next_block_from_tx(1, &preparation);
        run.st.scan_cached_blocks(height, 1);

        let AdvanceStep::Build { ids } = run.advance(&mut committed.state) else {
            panic!("the engine asks to build the transfers again");
        };
        assert_eq!(ids, exp_ids);
        run.perform_build(&mut committed.state, &ids);
        let new_nullifiers = signed_transfer_nullifiers(&committed.state);
        assert_eq!(new_nullifiers.len(), exp_ids.len());
        assert!(new_nullifiers.is_disjoint(&old_nullifiers));
        run.drive_to_completion(&mut committed, &scenario);
    }
}

/// Runs each of the simulations for the crossing `$crossing`, in the module `$module`.
macro_rules! simulate {
    ($module:ident, $crossing:ty) => {
        mod $module {
            use super::*;

            simulate! {
                @tests $crossing, [],
                proving_locks_the_spent_notes_without_taking_them_from_the_user,
                proving_refuses_to_take_a_note_another_flow_has_reserved,
            }
            simulate! {
                @tests $crossing,
                [cfg_attr(
                    feature = "ignore-expensive-tests",
                    ignore = "covered by the expensive-test CI matrix"
                )],
                migration_proves_end_to_end_against_a_funded_wallet,
                broadcast_persists_the_finalized_transaction_to_the_wallet,
                broadcast_persists_a_preparations_zip318_classification,
                migration_anchors_to_the_wallets_configured_retention_grid,
                cancel_returns_the_balance_and_retains_the_record,
                a_send_max_sweep_marks_the_migration_and_forces_a_replan,
                a_rejected_broadcast_is_withheld_until_the_wallet_can_adjudicate_it,
                a_settled_reorg_below_a_broadcast_crossings_anchor_marks_it,
                a_preparation_in_layers_is_signed_as_early_as_the_crossing_allows,
            }
        }
    };
    (@tests $crossing:ty, [$($attribute:meta)?], $test:ident, $($rest:ident,)*) => {
        #[test]
        $(#[$attribute])?
        fn $test() {
            super::$test::<$crossing>();
        }

        simulate!(@tests $crossing, [$($attribute)?], $($rest,)*);
    };
    (@tests $crossing:ty, [$($attribute:meta)?],) => {};
}

simulate!(orchard_to_ironwood, OrchardToIronwood);
simulate!(sapling_to_ironwood, SaplingToIronwood);
