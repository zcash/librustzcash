//! SQLite persistence for value-pool migrations (ZIP 318).
//!
//! This module implements [`zcash_pool_migration`]'s [`PoolMigrationRead`] /
//! [`PoolMigrationWrite`] store traits over a set of SQLite tables in the wallet database,
//! mirroring how this crate implements `zcash_client_backend`'s `WalletRead` / `WalletWrite`. A
//! committed migration is a set of pre-signed PCZTs plus their schedule and lifecycle state, so a
//! wallet resumes a migration entirely from these tables after being closed or restarted.
//!
//! The schema is fully NORMALIZED: every structured value (the denomination plan, the preparation
//! plan's transaction inputs/outputs and direct-funding notes, the transaction kind, and the
//! dependency graph) is stored in typed columns and child tables, so it can be queried directly.
//! The `BLOB` columns are the pre-signed transaction (`pczt`), which is genuinely unstructured,
//! already-versioned bytes, and the transaction's `lock_owner` (an opaque fixed-size token, not a
//! structured value); all amounts are zatoshi `INTEGER` columns and the broadcast `txid` is
//! hex `TEXT`. It is also MINIMAL: values derivable from other columns get no tables of their own
//! (the funding-note values are the crossing values plus the fee buffer, and the preparation
//! plan's layers/transactions grid is implied by the input and output rows' `(layer, tx_index)`
//! coordinates, since a real plan has no empty layer and no transaction without inputs and
//! outputs).
//!
//! # Structure: one generic store, one public submodule per pool
//!
//! The generic, pool-agnostic store machinery (the DDL builders and the SQL store logic) lives in
//! a private `store` submodule, parameterized over the per-pool table names, with the error type
//! in a private `error` submodule. Because the schema is normalized, the store maps the engine
//! types to and from typed columns and child-table rows directly (only the opaque `pczt` is stored
//! as bytes), rather than through a blob codec. [`PoolMigrations`] is the public type over that
//! machinery, for every [`StoredCrossing`]. Each pool migration is a public submodule that supplies
//! its own table names and names [`PoolMigrations`] for its crossing, which is the type to use. The
//! submodules are:
//!
//! - [`orchard_ironwood`], the Orchard -> Ironwood migration, whose tables are all prefixed
//!   `orchard_ironwood_migration[s]_`;
//! - [`sapling_ironwood`], the Sapling -> Ironwood migration, whose tables are all prefixed
//!   `sapling_ironwood_migration[s]_`.
//!
//! # Schema registration
//!
//! The pool-migration tables live in the same `wallet.db` as everything else and share its schema
//! versioning: a `schemerz` migration in `crate::wallet::init::migrations` (`orchard_ironwood_migration_tables` and
//! `sapling_ironwood_migration_tables`) creates them, and later migrations evolve them.
//!
//! Each pool submodule also exposes its tables' CURRENT shape as an idempotent
//! `init_migration_tables`. That is the shape a wallet has once every migration has run — not the
//! DDL any released migration executes, since a published migration's effect on an existing
//! database must not change when the schema does. A pool whose creating migration has not shipped
//! yet can be created from it directly.
//!
//! # Chain-derived state, in both directions
//!
//! A stored migration's chain-derived state — the unsatisfiability marks, and which of its
//! transactions are mined — follows this wallet's scan, and neither direction is the consumer's
//! to drive.
//!
//! FORWARD, a transaction is recorded mined because the scan has seen it: the store answers
//! [`PoolMigrationRead::mined_height`] from the wallet's own `transactions` table, bounded by the
//! fully-scanned height, and [`advance_migration`] promotes every in-flight transaction it sweeps.
//! A consumer records that it BROADCAST — testimony no scan can supply — and nothing more.
//!
//! BACKWARD, it is rolled back with the wallet: [`WalletWrite::truncate_to_height`] (and
//! everything routed through it) drives each stored migration's own
//! [`MigrationState::truncate_to_height`] at the height it ACTUALLY truncated to, in the same
//! database transaction.
//!
//! So a consumer has no hook to remember in either direction: a mark can never rest on an
//! observation the wallet has discarded, and a transaction can neither stay recorded mined above
//! the wallet's own view of the chain nor lag behind it.
//!
//! [`WalletWrite::truncate_to_height`]: zcash_client_backend::data_api::WalletWrite::truncate_to_height
//! [`MigrationState::truncate_to_height`]: zcash_pool_migration::engine::MigrationState::truncate_to_height
//! [`PoolMigrationRead::mined_height`]: zcash_pool_migration::engine::PoolMigrationRead::mined_height
//! [`advance_migration`]: zcash_pool_migration::satisfiability::advance_migration
//!
//! # Model
//!
//! There is at most one migration in progress per pool per account, stored as a row in the pool's
//! migrations table keyed by an `account_id` foreign key into `accounts` (with `ON DELETE CASCADE`,
//! so an account's migration is removed with the account), with its transactions, denomination plan, and
//! preparation plan in the pool's child tables (addressed through that row's synthetic primary
//! key). The pool's `PoolMigrations` type is the store: construct it over a `rusqlite::Connection`
//! (the same one [`WalletDb`](crate::WalletDb) uses) and the [`AccountUuid`]
//! whose migration it tracks, which it resolves to that account's row up front.
//!
//! [`PoolMigrationRead`]: zcash_pool_migration::engine::PoolMigrationRead
//! [`PoolMigrationWrite`]: zcash_pool_migration::engine::PoolMigrationWrite

mod error;
mod store;

pub mod orchard_ironwood;
pub mod sapling_ironwood;

use std::{
    borrow::{Borrow, BorrowMut},
    collections::BTreeSet,
};

use incrementalmerkletree::Hashable;
use rusqlite::{Connection, OptionalExtension};
use shardtree::{ShardTree, error::ShardTreeError, store::ShardStore};
use uuid::Uuid;
use zcash_client_backend::{
    data_api::anchor_retention::AnchorRetentionInterval, wallet::LockOwner,
};
use zcash_pool_migration::{
    engine::{
        MigrationState, MigrationStatus, MigrationTransaction, MigrationTransferId,
        MigrationTxState, PoolMigrationRead, PoolMigrationWrite, ProvedTransaction,
    },
    pools::crossing::{OrchardToIronwood, SaplingToIronwood},
    satisfiability::{ReorgSettleDepth, StepSatisfiability},
};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, Parameters},
    value::Zatoshis,
};

use crate::{
    AccountRef, AccountUuid, error::SqliteClientError, util::Clock, wallet::commitment_tree,
};
use error::Error;
use sealed::StoredCrossingOps;
use store::Store;

#[cfg(feature = "orchard")]
use {
    error::FinalizeError,
    pczt::{
        Pczt,
        roles::{spend_finalizer::SpendFinalizer, tx_extractor},
    },
    std::collections::HashMap,
    zcash_client_backend::{
        DecryptedOutput,
        data_api::{
            Account as _, SentTransaction, SentTransactionOutput,
            anchor_retention::PoolMigrationParams, zip318::classify_decrypted_tx,
        },
        decrypt_transaction,
        wallet::{Note, Recipient},
    },
    zcash_primitives::transaction::Transaction,
    zcash_protocol::zip315::TargetHeight,
};

/// The `v_migration_transactions` view DDL over the migrations of every crossing, from the store's
/// one generator: the current definition, which the schema migrations converge on.
pub(crate) fn migration_tx_view_sql() -> String {
    store::create_migration_tx_view_sql(&[OrchardToIronwood::tables(), SaplingToIronwood::tables()])
}

/// The anchor bucket grids, in blocks, of every migration in this database that is not yet
/// complete, whatever its crossing. The wallet retains the checkpoints of all of them.
pub(crate) fn active_anchor_bucket_intervals(
    conn: &Connection,
) -> Result<BTreeSet<AnchorRetentionInterval>, SqliteClientError> {
    let mut intervals = OrchardToIronwood::active_anchor_bucket_intervals(conn)?;
    let sapling = SaplingToIronwood::active_anchor_bucket_intervals(conn)?;
    intervals.extend(sapling);
    Ok(intervals)
}

/// Roll every stored migration, whatever its crossing, back to `height`, as part of the wallet's
/// own truncation in `tx`.
pub(crate) fn truncate_to_height(
    tx: &rusqlite::Transaction,
    height: BlockHeight,
) -> Result<(), SqliteClientError> {
    OrchardToIronwood::truncate_to_height(tx, height)?;
    SaplingToIronwood::truncate_to_height(tx, height)
}

/// The stable external identity of one pool-migration record, following the
/// [`AccountUuid`] precedent: random per record, preserved across every
/// rewrite of the record's state, and safe to hand across an FFI — unlike the store's row ids,
/// which are not stable across a restore or an export. Obtained from
/// [`MigrationSummary::id`], and resolved back through a pool facade's `get_migration_by_id`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MigrationUuid(Uuid);

impl MigrationUuid {
    /// Constructs a `MigrationUuid` from a bare [`Uuid`] value.
    ///
    /// The resulting identifier is not guaranteed to correspond to any migration stored in a
    /// [`WalletDb`](crate::WalletDb).
    pub fn from_uuid(value: Uuid) -> Self {
        MigrationUuid(value)
    }

    /// Exposes the underlying [`Uuid`] value.
    pub fn expose_uuid(&self) -> Uuid {
        self.0
    }
}

/// One row of a migration-history listing: the identity, status, and aggregate progress of a
/// single migration an account has run, PROJECTED IN SQL from the store's typed columns.
///
/// Deliberately not a [`MigrationState`]: a full
/// state carries every transaction's (proven) PCZT and runs to megabytes, so a list of states
/// would deserialize every proof the account ever produced in order to render a history screen.
/// A summary is what the screen needs; the full state of one migration is a follow-up
/// `get_migration_by_id` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationSummary {
    pub(crate) id: MigrationUuid,
    pub(crate) status: MigrationStatus,
    pub(crate) committed_height: Option<BlockHeight>,
    pub(crate) total_input: Zatoshis,
    pub(crate) total_migratable: Zatoshis,
    pub(crate) change: Option<Zatoshis>,
    pub(crate) transaction_count: usize,
    pub(crate) mined_count: usize,
    pub(crate) in_flight_count: usize,
    pub(crate) unsatisfiable_count: usize,
    pub(crate) value_migrated: Zatoshis,
}

impl MigrationSummary {
    /// The migration's stable identity, resolvable to its full state through the pool facade's
    /// `get_migration_by_id`.
    pub fn id(&self) -> MigrationUuid {
        self.id
    }

    /// The migration's lifecycle status.
    pub fn status(&self) -> MigrationStatus {
        self.status
    }

    /// The chain height the migration was committed at, if recorded (`None` for records that
    /// predate the column).
    pub fn committed_height(&self) -> Option<BlockHeight> {
        self.committed_height
    }

    /// The total value of the notes the migration's plan drew on.
    pub fn total_input(&self) -> Zatoshis {
        self.total_input
    }

    /// The total value the plan set out to migrate across the pool boundary.
    pub fn total_migratable(&self) -> Zatoshis {
        self.total_migratable
    }

    /// The value returned to the source pool as change by the plan, when any.
    pub fn change(&self) -> Option<Zatoshis> {
        self.change
    }

    /// How many transactions the migration comprises, whatever their state.
    pub fn transaction_count(&self) -> usize {
        self.transaction_count
    }

    /// How many of its transactions have been observed mined.
    pub fn mined_count(&self) -> usize {
        self.mined_count
    }

    /// How many of its transactions are broadcast but not yet observed mined.
    pub fn in_flight_count(&self) -> usize {
        self.in_flight_count
    }

    /// How many of its transactions carry a standing unsatisfiability determination.
    pub fn unsatisfiable_count(&self) -> usize {
        self.unsatisfiable_count
    }

    /// The value that has actually crossed the pool boundary: the sum of the crossing values
    /// whose transfer has been observed mined.
    pub fn value_migrated(&self) -> Zatoshis {
        self.value_migrated
    }
}

/// What a [`cancel_migration`](orchard_ironwood::PoolMigrations::cancel_migration) call found and
/// did, transaction by transaction: cancel is honest about what it cannot undo, so it SUCCEEDS
/// and reports rather than refusing once something is in flight (refusal would reintroduce the
/// stuck state cancel exists to remove).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CancelOutcome {
    pub(crate) in_flight: Vec<MigrationTransferId>,
    pub(crate) mined: Vec<MigrationTransferId>,
    pub(crate) released: Vec<MigrationTransferId>,
}

impl CancelOutcome {
    /// Transactions already BROADCAST when cancel ran: they cannot be recalled, and coins may
    /// still land. Their wallet-side records (spend marks included) are untouched — a mempool may
    /// mine them whatever the wallet does next — and their inclusion or expiry plays out on
    /// chain. A UI renders these as "N transactions are already on their way".
    pub fn in_flight(&self) -> &[MigrationTransferId] {
        &self.in_flight
    }

    /// Transactions already MINED: part of chain history, reported for completeness.
    pub fn mined(&self) -> &[MigrationTransferId] {
        &self.mined
    }

    /// Never-broadcast transactions whose note reservations were released: their advisory locks
    /// are cleared, so the notes they would have spent return to DEFAULT note selection
    /// immediately rather than at lock expiry.
    pub fn released(&self) -> &[MigrationTransferId] {
        &self.released
    }
}

mod sealed {
    use std::collections::BTreeSet;

    use rusqlite::Connection;
    use zcash_client_backend::data_api::anchor_retention::AnchorRetentionInterval;
    use zcash_pool_migration::pools::crossing::Crossing;
    use zcash_protocol::consensus::BlockHeight;

    use super::{
        error::Error,
        store::{self, SourceRootAt, Tables},
    };
    use crate::error::SqliteClientError;

    /// What the store needs to know about a crossing. Code outside this crate can neither
    /// implement nor call it.
    pub trait StoredCrossingOps: Crossing {
        /// The tables that hold the migrations of this crossing.
        fn tables() -> &'static Tables;

        /// Reads a root of the source pool's note commitment tree, or `None` in a build that cannot
        /// read that tree.
        fn source_root_at() -> Option<SourceRootAt>;

        /// The anchor bucket grids, in blocks, of every migration of this crossing in this database that
        /// is not yet complete.
        ///
        /// A wallet must keep retaining the boundaries of the grid each in-flight migration was committed
        /// under, whatever it is currently configured to retain, or that migration's transfers become
        /// unprovable. Reading the grids back from the migrations themselves is what makes that
        /// independent of the application remembering to reapply a setting. See
        /// [`store::active_anchor_bucket_intervals`].
        fn active_anchor_bucket_intervals(
            conn: &Connection,
        ) -> Result<BTreeSet<AnchorRetentionInterval>, SqliteClientError> {
            store::active_anchor_bucket_intervals(conn, Self::tables())
                .map(|blocks| {
                    blocks
                        .into_iter()
                        .map(AnchorRetentionInterval::custom)
                        .collect()
                })
                .map_err(Error::into_wallet_error)
        }

        /// Roll every stored migration of this crossing back to `height`, which the wallet's own
        /// truncation calls so that a migration's chain-derived state cannot outlive the chain state it
        /// was derived from. See [`store::truncate_to_height`].
        fn truncate_to_height(
            tx: &rusqlite::Transaction,
            height: BlockHeight,
        ) -> Result<(), SqliteClientError> {
            store::truncate_to_height::<Self>(tx, Self::tables(), height)
                .map_err(Error::into_wallet_error)
        }
    }
}

/// The encoded root of `tree`, a source pool's note commitment tree, at the checkpoint `height`, as
/// the anchor-validity judgment consumes it: `None` when the tree can produce no root there. `name`
/// names the tree in an error, and `encode` encodes its root.
///
/// `tree` must read through the transaction that the rest of the satisfiability answer is computed
/// in, so that every root compared, and the height it is compared under, come from one database
/// snapshot.
///
/// `None` covers both "no checkpoint at that height" (never created, or pruned without being
/// retained) and a tree too incomplete to compute one from the shard data actually held, both of
/// which leave the judgment unable to conclude, which is exactly what `None` tells it. Only a
/// genuine database or deserialization failure is an error; those are conditions the caller cannot
/// act on by waiting.
fn root_at<S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: Result<ShardTree<S, DEPTH, SHARD_HEIGHT>, ShardTreeError<commitment_tree::Error>>,
    height: BlockHeight,
    name: &'static str,
    encode: fn(&S::H) -> [u8; 32],
) -> Result<Option<[u8; 32]>, Error>
where
    S: ShardStore<CheckpointId = BlockHeight, Error = commitment_tree::Error>,
    S::H: Hashable + Clone + PartialEq,
{
    match tree.and_then(|tree| tree.root_at_checkpoint_id(&height)) {
        Ok(root) => Ok(root.as_ref().map(encode)),
        // The tree reports that it cannot answer for this height.
        Err(ShardTreeError::Query(_)) => Ok(None),
        Err(e) => Err(Error::from_tree_error(e, name)),
    }
}

/// A crossing whose migrations this crate can store. This trait is sealed.
pub trait StoredCrossing: sealed::StoredCrossingOps {}

/// The store of the migrations of the crossing `X`: a [`PoolMigrationRead`] / [`PoolMigrationWrite`]
/// over a `rusqlite::Connection`, scoped to one account's migration. Construct it with a connection
/// borrow (`&Connection` for read-only access, `&mut Connection` to also write) over the same
/// connection a [`WalletDb`](crate::WalletDb) uses, so the pool-migration tables share the wallet
/// database.
///
/// Sharing the wallet database is what lets [`store_proved_transaction`] persist a finalized
/// migration transaction into the wallet's own transaction tables ATOMICALLY with the migration
/// state that records it proved; the network parameters and clock are what that wallet-side
/// record needs (output recovery and the sent-transaction timestamp), carried here for the same
/// reason [`WalletDb`](crate::WalletDb) carries them.
///
/// An account's migration is owned by its row in the wallet's `accounts` table through the
/// `account_id` foreign key, so deleting the account removes its migration automatically (via
/// `ON DELETE CASCADE`); no explicit cleanup is required.
///
/// Each pool submodule names this type for its own crossing, for example
/// [`orchard_ironwood::PoolMigrations`].
///
/// [`store_proved_transaction`]: zcash_pool_migration::engine::PoolMigrationWrite::store_proved_transaction
/// [`orchard_ironwood::PoolMigrations`]: orchard_ironwood::PoolMigrations
pub struct PoolMigrations<C, P, CL, X> {
    store: Store<C, X>,
    // The wallet context `PoolMigrationWrite::store_proved_transaction` (an `orchard`-gated capability)
    // finalizes under; carried unconditionally so the store's type does not change with the
    // feature.
    #[cfg_attr(not(feature = "orchard"), allow(dead_code))]
    account: AccountUuid,
    #[cfg_attr(not(feature = "orchard"), allow(dead_code))]
    params: P,
    #[cfg_attr(not(feature = "orchard"), allow(dead_code))]
    clock: CL,
}

impl<C, P, CL, X> PoolMigrations<C, P, CL, X>
where
    C: Borrow<Connection>,
    X: StoredCrossing,
{
    /// Wrap a connection borrow as the store, scoped to `account`'s migration.
    ///
    /// The account is resolved to its `accounts` row up front, so the store keys its migration by
    /// that row (the foreign key the schema uses) rather than by the external UUID. Returns
    /// [`Error::AccountUnknown`] if no account with this UUID exists in the wallet.
    ///
    /// `params` and `clock` serve only [`store_proved_transaction`]
    /// (output recovery and the sent-transaction timestamp); a caller that only reads and writes
    /// migration state may pass `()` for both.
    ///
    /// [`store_proved_transaction`]: zcash_pool_migration::engine::PoolMigrationWrite::store_proved_transaction
    pub fn for_account(params: P, clock: CL, conn: C, account: AccountUuid) -> Result<Self, Error> {
        let account_id = conn
            .borrow()
            .query_row(
                "SELECT id FROM accounts WHERE uuid = ?",
                rusqlite::params![account.expose_uuid()],
                |row| row.get(0).map(AccountRef),
            )
            .optional()?
            .ok_or(Error::AccountUnknown)?;
        Ok(Self {
            store: Store::new(conn, X::tables(), account_id),
            account,
            params,
            clock,
        })
    }
}

impl<C, P, CL, X> PoolMigrations<C, P, CL, X> {
    /// Recover the wrapped connection borrow.
    pub fn into_inner(self) -> C {
        self.store.into_inner()
    }
}

impl<C, P, CL, X> PoolMigrations<C, P, CL, X>
where
    C: Borrow<Connection>,
    X: StoredCrossing,
{
    /// Returns the set of [`LockOwner`]s under which this account's in-progress pool migration
    /// has locked notes (empty if there is no migration, or it holds no locks).
    ///
    /// This is the set a caller passes to a `LockedInputPolicy::PreferUnlocked` /
    /// `PreferLocked` override so a proposal may draw on the migration's own locked notes
    /// without disturbing any other flow's locks. It is not part of [`PoolMigrationRead`]: that
    /// trait is shared with the pool-agnostic migration engine, which has no notion of
    /// [`LockOwner`] (a wallet-level concept).
    pub fn migration_lock_owners(&self) -> Result<BTreeSet<LockOwner>, Error> {
        self.store.migration_lock_owners()
    }

    /// The account's most recent migration WHATEVER its status: what a UI renders, where a
    /// finished migration must stay visible after the pending-only
    /// [`get_migration`](zcash_pool_migration::engine::PoolMigrationRead::get_migration) has
    /// moved on to `None`.
    ///
    /// Inherent rather than on [`PoolMigrationRead`]: the engine never reads history, so the
    /// trait would tax every store implementation with a method the engine never calls.
    pub fn latest_migration(&self) -> Result<Option<MigrationState<X>>, Error> {
        self.store.latest_migration()
    }

    /// Every migration this account has run, newest first, as cheap SQL-projected summaries: no
    /// stored PCZT is read or parsed. Resolve a row to its full state with
    /// [`get_migration_by_id`](Self::get_migration_by_id).
    pub fn list_migrations(&self) -> Result<Vec<crate::pool_migration::MigrationSummary>, Error> {
        self.store.list_migrations()
    }

    /// The full state of the migration identified by `id` — historical or pending — or `None`
    /// when this account has no such migration.
    pub fn get_migration_by_id(
        &self,
        id: crate::pool_migration::MigrationUuid,
    ) -> Result<Option<MigrationState<X>>, Error> {
        self.store.get_migration_by_id(id)
    }
}

/// Cancellation, the one inherent method that must WRITE, and so the one that cannot join the
/// read-only inherent block above: those methods need only a shared `Borrow<Connection>`, and
/// `BorrowMut` is a strict subtrait of it, so merging the two would force every reader to hold a
/// mutable borrow. It does not join the `BorrowMut` block below either, which is gated on the
/// `orchard` feature and additionally bounded by `P` and `CL`; cancel requires none of the three.
impl<C, P, CL, X> PoolMigrations<C, P, CL, X>
where
    C: BorrowMut<Connection>,
    X: StoredCrossing,
{
    /// Cancel this account's migration at the user's request: release every note reservation its
    /// never-broadcast transactions hold, then move the record to the terminal `Cancelled`
    /// status — in that order, in one database transaction, so a crash between the two leaves a
    /// still-pending migration that a retried cancel finishes. After this returns, the engine
    /// drives nothing, the released notes are back in DEFAULT note selection immediately (rather
    /// than at lock expiry), and a replacement migration may be planned and committed over the
    /// full balance; the cancelled record remains readable through
    /// [`latest_migration`](Self::latest_migration) and its siblings.
    ///
    /// Works WITHOUT deserializing the migration state — the primary use case is an
    /// unrecoverable wallet, and a record that will not parse is one of the ways to get there —
    /// and is honest about what it cannot undo: transactions already broadcast may still mine,
    /// and the returned [`CancelOutcome`] reports them
    /// rather than refusing (a refusal would reintroduce the stuck state cancel exists to
    /// remove). Calling with no pending migration performs only the REPAIR half on the latest
    /// retained record, releasing reservations a terminal record may still hold (for instance
    /// one recorded `Failed` by an older client) without rewriting its status.
    pub fn cancel_migration(&mut self) -> Result<crate::pool_migration::CancelOutcome, Error> {
        self.store.cancel_migration()
    }
}

impl<C, P, CL, X> PoolMigrationRead for PoolMigrations<C, P, CL, X>
where
    C: Borrow<Connection>,
    X: StoredCrossing,
{
    type Error = Error;

    type Crossing = X;

    fn get_migration(&self) -> Result<Option<MigrationState<Self::Crossing>>, Self::Error> {
        self.store.get_migration()
    }

    fn check_step_satisfiability(
        &self,
        tx: &MigrationTransaction<Self::Crossing>,
        settle: ReorgSettleDepth,
    ) -> Result<StepSatisfiability<Self::Crossing>, Self::Error> {
        let source_root_at = X::source_root_at();
        self.store
            .check_step_satisfiability(tx, settle, source_root_at)
    }

    /// Pool-independent: a transaction's inclusion is read off the wallet's own `transactions`
    /// table, so unlike the satisfiability oracle this needs no source-pool tree access.
    fn mined_height(&self, txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
        self.store.mined_height(txid)
    }
}

impl<C, P, CL, X> PoolMigrationWrite for PoolMigrations<C, P, CL, X>
where
    C: BorrowMut<Connection>,
    X: StoredCrossing,
    P: Parameters,
    CL: Clock,
{
    fn replace_migration(
        &mut self,
        state: &MigrationState<Self::Crossing>,
    ) -> Result<(), Self::Error> {
        self.store.replace_migration(state)
    }

    fn update_transaction(
        &mut self,
        id: MigrationTransferId,
        state: MigrationTxState,
    ) -> Result<(), Self::Error> {
        self.store.update_transaction(id, state)
    }

    /// The wallet-database form of the contract: apply the proof to `state` and persist the
    /// migration state, and nothing else.
    ///
    /// Deliberately NO wallet-side transaction record. The reservation that keeps another flow
    /// off this transaction's inputs through the prove-to-broadcast window is the ADVISORY note
    /// lock the proof arrived with ([`ProvedTransaction::lock_owner`]), which leaves the notes in
    /// the user's spendable balance; the wallet's own record — raw bytes, sent outputs, hard
    /// input-spend marks, and the status-retrieval queue entry — is written at the broadcast seam
    /// by `take_transaction_for_broadcast`, atomically with handing the broadcastable bytes out.
    ///
    /// [`ProvedTransaction::lock_owner`]:
    ///     zcash_pool_migration::engine::ProvedTransaction::lock_owner
    fn store_proved_transaction(
        &mut self,
        state: &mut MigrationState<Self::Crossing>,
        proven: ProvedTransaction,
    ) -> Result<(), Self::Error> {
        proven.apply(state);
        self.replace_migration(state)
    }
}

/// The output that a migration transaction pays to `note`, for the wallet's sent-transaction record.
#[cfg(feature = "orchard")]
fn sent_output<N>(
    output: &DecryptedOutput<N, AccountUuid>,
    note: Note,
    value: u64,
) -> Result<SentTransactionOutput<AccountUuid>, Error> {
    let value =
        Zatoshis::from_u64(value).map_err(|e| Error::Finalize(FinalizeError::Balance(e)))?;
    let recipient = Recipient::InternalShielded {
        receiving_account: *output.account(),
        external_address: None,
        note: Box::new(note),
    };
    let memo = output.memo().clone();
    Ok(SentTransactionOutput::from_parts(
        output.index(),
        recipient,
        value,
        Some(memo),
    ))
}

#[cfg(feature = "orchard")]
impl<C, P, CL, X> PoolMigrations<C, P, CL, X>
where
    C: BorrowMut<Connection>,
    P: Parameters,
    CL: Clock,
    X: StoredCrossing,
{
    /// Finalizes the proved transaction `proved` of `state`, extracts it with `extract`, records it
    /// with [`Self::record_for_broadcast`], and returns it.
    ///
    /// `extract` must verify the proofs and the signatures, so that a transaction that would not
    /// survive broadcast is not recorded.
    fn take_for_broadcast<F>(
        &mut self,
        state: &MigrationState<X>,
        proved: MigrationTransferId,
        extract: F,
    ) -> Result<Transaction, Error>
    where
        F: FnOnce(Pczt) -> Result<Transaction, tx_extractor::Error>,
    {
        let row = state
            .transaction(proved)
            .ok_or(Error::UnknownTransaction(proved))?;
        if !matches!(row.state(), MigrationTxState::Proved) {
            return Err(Error::NotProved(proved));
        }

        // A proved row is built (the store's read path admits no other), so it has a PCZT.
        let bytes = row.pczt().ok_or(Error::NotProved(proved))?;
        let pczt = Pczt::parse(bytes).map_err(|e| Error::Finalize(FinalizeError::Parse(e)))?;
        let finalized = SpendFinalizer::new(pczt)
            .finalize_spends()
            .map_err(|e| Error::Finalize(FinalizeError::Spends(e)))?;
        let tx = extract(finalized).map_err(|e| Error::Finalize(FinalizeError::Extract(e)))?;

        // The scheduled height is the target height the transaction was built to be mined at.
        let target_height = row.scheduled_height();
        self.record_for_broadcast(state, target_height, &tx)?;
        Ok(tx)
    }

    /// Records `tx`, a transaction of `state` built to be mined at `target_height`, in the wallet's
    /// own transaction tables, and persists `state`, in one database transaction.
    fn record_for_broadcast(
        &mut self,
        state: &MigrationState<X>,
        target_height: TargetHeight,
        tx: &Transaction,
    ) -> Result<(), Error> {
        // The fee is fully determined by the shielded value balances: a migration transaction has
        // no transparent bundle, so the prevout lookup is never consulted.
        let fee = tx
            .fee_paid(|_| Ok::<_, zcash_protocol::value::BalanceError>(None))
            .map_err(|e| Error::Finalize(FinalizeError::Balance(e)))?
            .ok_or(Error::Corrupt(
                "migration transaction has transparent inputs",
            ))?;

        // Recover the outputs by trial decryption under the account's own viewing key. A
        // migration transaction's real outputs are all internal to the migrating account (feeder
        // notes, or the value crossing into Ironwood), and its padded dummy outputs decrypt under
        // no key, so decryption recovers exactly the outputs the wallet must record.
        let account =
            crate::wallet::get_account(self.store.connection(), &self.params, self.account)
                .map_err(|e| Error::Wallet(Box::new(e)))?
                .ok_or(Error::AccountUnknown)?;
        let ufvk = account
            .ufvk()
            .cloned()
            .ok_or(Error::ViewingKeyUnavailable)?;
        let ufvks = HashMap::from([(self.account, ufvk)]);
        // The transaction is broadcast from the chain tip one below its scheduled target height.
        let decrypted = decrypt_transaction(
            &self.params,
            None,
            Some(target_height.saturating_sub(1)),
            tx,
            &ufvks,
        );
        let sapling_outputs = decrypted.sapling_outputs().iter().map(|output| {
            let note = output.note().clone();
            let value = note.value().inner();
            sent_output(output, Note::Sapling(note), value)
        });
        let orchard_family_outputs = decrypted
            .orchard_outputs()
            .iter()
            .chain(decrypted.ironwood_outputs())
            .map(|output| {
                let (note, pool) = *output.note();
                let value = note.value().inner();
                sent_output(output, Note::Orchard { note, pool }, value)
            });
        let outputs = sapling_outputs
            .chain(orchard_family_outputs)
            .collect::<Result<Vec<_>, _>>()?;

        let created = time::OffsetDateTime::from(self.clock.now());
        let sent = SentTransaction::new(
            tx,
            created,
            target_height,
            self.account,
            &outputs,
            fee,
            #[cfg(feature = "transparent-inputs")]
            &[],
        );

        let params = &self.params;
        self.store.replace_migration_with(state, |dbtx| {
            let tx_ref = crate::wallet::store_transaction_to_be_sent(
                dbtx,
                params,
                // A migration transaction has no transparent outputs, so the gap-limit machinery
                // this parameterizes is unreachable.
                #[cfg(feature = "transparent-inputs")]
                &zcash_keys::keys::transparent::gap_limits::GapLimits::default(),
                &sent,
            )
            .map_err(|e| Error::Wallet(Box::new(e)))?;

            // Record how the transaction classifies against ZIP 318, in the same database
            // transaction as the record itself. The enhance path stamps this for transactions the
            // wallet learns about by scanning, but a scheduled migration transaction sits stored
            // and UNMINED from proving until its scheduled height — up to days — and during that
            // window a wallet that wants to label (or hold back) its own migration traffic would
            // otherwise read "not classified". This is the same one-moment argument the enhance
            // path documents: the parsed transaction and its decrypted outputs are both in hand
            // right here, and nowhere later. The enhance path re-stamps the same answer after the
            // transaction mines, which is idempotent.
            //
            // Parameters are the SPECIFIED defaults, exactly as the enhance path reasons: the only
            // wallet-overridable value is the anchor bucket interval, and this evidence source
            // cannot evaluate the anchor clause at all, so the override cannot change the answer.
            let migration_params = PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::for_network(params),
                AnchorRetentionInterval::default(),
            );
            let classification = classify_decrypted_tx(
                tx,
                decrypted.orchard_outputs(),
                decrypted.ironwood_outputs(),
                &migration_params,
            );
            crate::wallet::put_zip318_classification(dbtx, tx_ref, classification)
                .map_err(|e| Error::Wallet(Box::new(e)))
        })
    }
}
