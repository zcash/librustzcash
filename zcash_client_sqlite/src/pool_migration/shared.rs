//! The store type that the migrations of every crossing share, and what each crossing supplies to
//! it.
//!
//! Implement [`StoredCrossing`] for a crossing to store its migrations, and invoke
//! [`define_pool_migrations`] in the public submodule of that crossing to define its public store
//! type over [`PoolMigrations`]. Nothing of this module is public.

use std::{
    borrow::{Borrow, BorrowMut},
    collections::BTreeSet,
};

use incrementalmerkletree::Hashable;
use rusqlite::{Connection, OptionalExtension};
use shardtree::{ShardTree, error::ShardTreeError, store::ShardStore};
use zcash_client_backend::{
    data_api::anchor_retention::AnchorRetentionInterval, wallet::LockOwner,
};
use zcash_pool_migration::{
    engine::{
        MigrationState, MigrationTransaction, MigrationTransferId, MigrationTxState,
        PoolMigrationRead, PoolMigrationWrite, ProvedTransaction,
    },
    pools::crossing::Crossing,
    satisfiability::{ReorgSettleDepth, StepSatisfiability},
};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, Parameters},
};

use super::{
    CancelOutcome, MigrationSummary, MigrationUuid,
    error::Error,
    store::{self, SourceRoot, SourceRootAt, Store, Tables},
};
use crate::{
    AccountRef, AccountUuid, error::SqliteClientError, util::Clock, wallet::commitment_tree,
};

#[cfg(feature = "orchard")]
use {
    super::error::FinalizeError,
    crate::wallet,
    pczt::{
        Pczt,
        roles::{spend_finalizer::SpendFinalizer, tx_extractor},
    },
    std::collections::HashMap,
    time::OffsetDateTime,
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
    zcash_protocol::{
        value::{BalanceError, Zatoshis},
        zip315::TargetHeight,
        zip318::BlockSpacing,
    },
};

#[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
use zcash_keys::keys::transparent::gap_limits::GapLimits;

/// A crossing whose migrations this crate can store, and what the store needs to know about it.
pub(crate) trait StoredCrossing: Crossing {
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

/// The root of `tree`, a source pool's note commitment tree, at the checkpoint `height`, as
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
#[cfg_attr(not(feature = "orchard"), allow(dead_code))]
pub(super) fn root_at<S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: Result<ShardTree<S, DEPTH, SHARD_HEIGHT>, ShardTreeError<commitment_tree::Error>>,
    height: BlockHeight,
    name: &'static str,
    encode: fn(&S::H) -> [u8; 32],
) -> Result<Option<SourceRoot>, Error>
where
    S: ShardStore<CheckpointId = BlockHeight, Error = commitment_tree::Error>,
    S::H: Hashable + Clone + PartialEq,
{
    match tree.and_then(|tree| tree.root_at_checkpoint_id(&height)) {
        Ok(root) => Ok(root.as_ref().map(encode).map(SourceRoot::from_bytes)),
        // The tree reports that it cannot answer for this height.
        Err(ShardTreeError::Query(_)) => Ok(None),
        Err(e) => Err(Error::from_tree_error(e, name)),
    }
}

/// The store of the migrations of the crossing `X`, over a connection of the wallet database. Each
/// pool submodule wraps it in its own public `PoolMigrations`, which [`define_pool_migrations`]
/// defines and documents.
pub(crate) struct PoolMigrations<C, P, CL, X> {
    pub(super) store: Store<C, X>,
    // Only `take_transaction_for_broadcast`, which needs the `orchard` feature, reads the fields
    // below. They exist in every build so that the type does not change with the feature.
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
    /// The store of the migrations of `account`, or [`Error::AccountUnknown`].
    ///
    /// The account is resolved to its `accounts` row up front, so the store keys its migration by
    /// that row (the foreign key the schema uses) rather than by the external UUID.
    pub(crate) fn for_account(
        params: P,
        clock: CL,
        conn: C,
        account: AccountUuid,
    ) -> Result<Self, Error> {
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
    /// The wrapped connection borrow.
    pub(crate) fn into_inner(self) -> C {
        self.store.into_inner()
    }
}

impl<C, P, CL, X> PoolMigrations<C, P, CL, X>
where
    C: Borrow<Connection>,
    X: StoredCrossing,
{
    /// The owners of the note locks of the migration in progress.
    pub(crate) fn migration_lock_owners(&self) -> Result<BTreeSet<LockOwner>, Error> {
        self.store.migration_lock_owners()
    }

    /// The most recent migration of the account, whatever its status.
    pub(crate) fn latest_migration(&self) -> Result<Option<MigrationState<X>>, Error> {
        self.store.latest_migration()
    }

    /// A summary of every migration of the account, newest first.
    pub(crate) fn list_migrations(&self) -> Result<Vec<MigrationSummary>, Error> {
        self.store.list_migrations()
    }

    /// The migration `id` of the account, if any.
    pub(crate) fn get_migration_by_id(
        &self,
        id: MigrationUuid,
    ) -> Result<Option<MigrationState<X>>, Error> {
        self.store.get_migration_by_id(id)
    }
}

impl<C, P, CL, X> PoolMigrations<C, P, CL, X>
where
    C: BorrowMut<Connection>,
    X: StoredCrossing,
{
    /// Cancels the migration in progress, and releases the notes that it holds.
    pub(crate) fn cancel_migration(&mut self) -> Result<CancelOutcome, Error> {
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
    /// the user's spendable balance; the wallet's own record (raw bytes, sent outputs, hard
    /// input-spend marks, and the status-retrieval queue entry) is written at the broadcast seam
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

/// Defines `PoolMigrations`, the public store of the migrations of the crossing `$crossing`, in the
/// pool submodule that invokes it. The attributes given before the crossing document the type.
///
/// The type wraps the generic [`PoolMigrations`] of this module, so that each crossing has its own
/// public type and the generic one stays private. `take_transaction_for_broadcast` is not defined
/// here: its arguments depend on the source pool.
macro_rules! define_pool_migrations {
    ($(#[$attribute:meta])* $crossing:ty) => {
        $(#[$attribute])*
        ///
        /// It is a [`PoolMigrationRead`] and a [`PoolMigrationWrite`] over a
        /// `rusqlite::Connection`, scoped to the migration of one account. Construct it with a
        /// connection borrow (`&Connection` for read-only access, `&mut Connection` to also write)
        /// over the same connection a [`WalletDb`](crate::WalletDb) uses, so the pool-migration
        /// tables share the wallet database.
        ///
        /// Sharing the wallet database is what lets `take_transaction_for_broadcast` record a
        /// transaction in the wallet's own transaction tables atomically with the migration state.
        /// That record needs the network parameters, to recover the outputs, and the clock, for
        /// the time of creation. [`store_proved_transaction`] writes only the migration state.
        ///
        /// An account's migration is owned by its row in the wallet's `accounts` table through the
        /// `account_id` foreign key, so deleting the account removes its migration automatically
        /// (via `ON DELETE CASCADE`); no explicit cleanup is required.
        ///
        /// [`PoolMigrationRead`]: zcash_pool_migration::engine::PoolMigrationRead
        /// [`PoolMigrationWrite`]: zcash_pool_migration::engine::PoolMigrationWrite
        /// [`store_proved_transaction`]:
        ///     zcash_pool_migration::engine::PoolMigrationWrite::store_proved_transaction
        pub struct PoolMigrations<C, P, CL>(
            $crate::pool_migration::shared::PoolMigrations<C, P, CL, $crossing>,
        );

        impl<C, P, CL> PoolMigrations<C, P, CL>
        where
            C: ::std::borrow::Borrow<::rusqlite::Connection>,
        {
            /// Wrap a connection borrow as the store, scoped to `account`'s migration.
            ///
            /// The account is resolved to its `accounts` row up front, so the store keys its
            /// migration by that row (the foreign key the schema uses) rather than by the external
            /// UUID. Returns [`Error::AccountUnknown`] if no account with this UUID exists in the
            /// wallet.
            ///
            /// Only `take_transaction_for_broadcast` uses `params` and `clock`, to recover the
            /// outputs of the transaction and to date its record. [`PoolMigrationWrite`] and that
            /// method need them to be [`Parameters`] and a [`Clock`]; a caller that uses neither
            /// may pass `()` for both.
            ///
            /// [`Error::AccountUnknown`]:
            ///     crate::pool_migration::orchard_ironwood::Error::AccountUnknown
            /// [`PoolMigrationWrite`]: zcash_pool_migration::engine::PoolMigrationWrite
            /// [`Parameters`]: zcash_protocol::consensus::Parameters
            /// [`Clock`]: crate::util::Clock
            pub fn for_account(
                params: P,
                clock: CL,
                conn: C,
                account: $crate::AccountUuid,
            ) -> Result<Self, $crate::pool_migration::error::Error> {
                $crate::pool_migration::shared::PoolMigrations::for_account(
                    params, clock, conn, account,
                )
                .map(Self)
            }

            /// Returns the set of [`LockOwner`]s under which this account's in-progress pool
            /// migration has locked notes (empty if there is no migration, or it holds no locks).
            ///
            /// This is the set a caller passes to a `LockedInputPolicy::PreferUnlocked` /
            /// `PreferLocked` override so a proposal may draw on the migration's own locked notes
            /// without disturbing any other flow's locks. It is not part of
            /// [`PoolMigrationRead`]: that trait is shared with the pool-agnostic migration
            /// engine, which has no notion of [`LockOwner`] (a wallet-level concept).
            ///
            /// [`LockOwner`]: zcash_client_backend::wallet::LockOwner
            /// [`PoolMigrationRead`]: zcash_pool_migration::engine::PoolMigrationRead
            pub fn migration_lock_owners(
                &self,
            ) -> Result<
                ::std::collections::BTreeSet<::zcash_client_backend::wallet::LockOwner>,
                $crate::pool_migration::error::Error,
            > {
                self.0.migration_lock_owners()
            }

            /// The account's most recent migration WHATEVER its status: what a UI renders, where a
            /// finished migration must stay visible after the pending-only [`get_migration`] has
            /// moved on to `None`.
            ///
            /// Inherent rather than on [`PoolMigrationRead`]: the engine never reads history, so
            /// the trait would tax every store implementation with a method the engine never
            /// calls.
            ///
            /// [`get_migration`]: zcash_pool_migration::engine::PoolMigrationRead::get_migration
            /// [`PoolMigrationRead`]: zcash_pool_migration::engine::PoolMigrationRead
            pub fn latest_migration(
                &self,
            ) -> Result<
                Option<::zcash_pool_migration::engine::MigrationState<$crossing>>,
                $crate::pool_migration::error::Error,
            > {
                self.0.latest_migration()
            }

            /// Every migration this account has run, newest first, as cheap SQL-projected
            /// summaries: no stored PCZT is read or parsed. Resolve a row to its full state with
            /// [`get_migration_by_id`](Self::get_migration_by_id).
            pub fn list_migrations(
                &self,
            ) -> Result<
                Vec<$crate::pool_migration::MigrationSummary>,
                $crate::pool_migration::error::Error,
            > {
                self.0.list_migrations()
            }

            /// The full state of the migration identified by `id`, historical or pending, or
            /// `None` when this account has no such migration.
            pub fn get_migration_by_id(
                &self,
                id: $crate::pool_migration::MigrationUuid,
            ) -> Result<
                Option<::zcash_pool_migration::engine::MigrationState<$crossing>>,
                $crate::pool_migration::error::Error,
            > {
                self.0.get_migration_by_id(id)
            }
        }

        impl<C, P, CL> PoolMigrations<C, P, CL> {
            /// Recover the wrapped connection borrow.
            pub fn into_inner(self) -> C {
                self.0.into_inner()
            }
        }

        // Cancellation is the one inherent method that must WRITE, so it cannot join the read-only
        // block above: those methods need only a shared `Borrow<Connection>`, and merging the two
        // would force every reader to hold a mutable borrow. It needs neither `P` nor `CL`.
        impl<C, P, CL> PoolMigrations<C, P, CL>
        where
            C: ::std::borrow::BorrowMut<::rusqlite::Connection>,
        {
            /// Cancel this account's migration at the user's request: release every note
            /// reservation its never-broadcast transactions hold, then move the record to the
            /// terminal `Cancelled` status, in that order and in one database transaction, so a
            /// crash between the two leaves a still-pending migration that a retried cancel
            /// finishes. After this returns, the engine drives nothing, the released notes are
            /// back in DEFAULT note selection immediately (rather than at lock expiry), and a
            /// replacement migration may be planned and committed over the full balance; the
            /// cancelled record remains readable through
            /// [`latest_migration`](Self::latest_migration) and its siblings.
            ///
            /// Works WITHOUT deserializing the migration state, because the primary use case is an
            /// unrecoverable wallet, and a record that will not parse is one of the ways to get
            /// there. It is honest about what it cannot undo: transactions already broadcast may
            /// still mine, and the returned [`CancelOutcome`] reports them rather than refusing (a
            /// refusal would reintroduce the stuck state cancel exists to remove). Calling with no
            /// pending migration performs only the REPAIR half on the latest retained record,
            /// releasing reservations a terminal record may still hold (for instance one recorded
            /// `Failed` by an older client) without rewriting its status.
            ///
            /// [`CancelOutcome`]: crate::pool_migration::CancelOutcome
            pub fn cancel_migration(
                &mut self,
            ) -> Result<$crate::pool_migration::CancelOutcome, $crate::pool_migration::error::Error>
            {
                self.0.cancel_migration()
            }
        }

        impl<C, P, CL> ::zcash_pool_migration::engine::PoolMigrationRead
            for PoolMigrations<C, P, CL>
        where
            C: ::std::borrow::Borrow<::rusqlite::Connection>,
        {
            type Error = $crate::pool_migration::error::Error;

            type Crossing = $crossing;

            fn get_migration(
                &self,
            ) -> Result<
                Option<::zcash_pool_migration::engine::MigrationState<Self::Crossing>>,
                Self::Error,
            > {
                self.0.get_migration()
            }

            fn check_step_satisfiability(
                &self,
                tx: &::zcash_pool_migration::engine::MigrationTransaction<Self::Crossing>,
                settle: ::zcash_pool_migration::satisfiability::ReorgSettleDepth,
            ) -> Result<
                ::zcash_pool_migration::satisfiability::StepSatisfiability<Self::Crossing>,
                Self::Error,
            > {
                self.0.check_step_satisfiability(tx, settle)
            }

            fn mined_height(
                &self,
                txid: ::zcash_protocol::TxId,
            ) -> Result<Option<::zcash_protocol::consensus::BlockHeight>, Self::Error> {
                self.0.mined_height(txid)
            }
        }

        impl<C, P, CL> ::zcash_pool_migration::engine::PoolMigrationWrite
            for PoolMigrations<C, P, CL>
        where
            C: ::std::borrow::BorrowMut<::rusqlite::Connection>,
            P: ::zcash_protocol::consensus::Parameters,
            CL: $crate::util::Clock,
        {
            fn replace_migration(
                &mut self,
                state: &::zcash_pool_migration::engine::MigrationState<Self::Crossing>,
            ) -> Result<(), Self::Error> {
                self.0.replace_migration(state)
            }

            fn update_transaction(
                &mut self,
                id: ::zcash_pool_migration::engine::MigrationTransferId,
                state: ::zcash_pool_migration::engine::MigrationTxState,
            ) -> Result<(), Self::Error> {
                self.0.update_transaction(id, state)
            }

            /// Applies the proof to `state` and persists the migration state, and nothing else:
            /// the wallet records the transaction itself when `take_transaction_for_broadcast`
            /// hands it out.
            fn store_proved_transaction(
                &mut self,
                state: &mut ::zcash_pool_migration::engine::MigrationState<Self::Crossing>,
                proven: ::zcash_pool_migration::engine::ProvedTransaction,
            ) -> Result<(), Self::Error> {
                self.0.store_proved_transaction(state, proven)
            }
        }
    };
}
pub(super) use define_pool_migrations;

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
    pub(super) fn take_for_broadcast<F>(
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
            .fee_paid(|_| Ok::<_, BalanceError>(None))
            .map_err(|e| Error::Finalize(FinalizeError::Balance(e)))?
            .ok_or(Error::Corrupt(
                "migration transaction has transparent inputs",
            ))?;

        // Recover the outputs by trial decryption under the account's own viewing key. A
        // migration transaction's real outputs are all internal to the migrating account (feeder
        // notes, or the value crossing into Ironwood), and its padded dummy outputs decrypt under
        // no key, so decryption recovers exactly the outputs the wallet must record.
        let account = wallet::get_account(self.store.connection(), &self.params, self.account)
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

        let created = OffsetDateTime::from(self.clock.now());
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
            let tx_ref = wallet::store_transaction_to_be_sent(
                dbtx,
                params,
                // A migration transaction has no transparent outputs, so the gap-limit machinery
                // this parameterizes is unreachable.
                #[cfg(feature = "transparent-inputs")]
                &GapLimits::default(),
                &sent,
            )
            .map_err(|e| Error::Wallet(Box::new(e)))?;

            // Record how the transaction classifies against ZIP 318, in the same database
            // transaction as the record itself. The enhance path stamps this for transactions the
            // wallet learns about by scanning, but a scheduled migration transaction sits stored
            // and UNMINED from proving until its scheduled height, up to days, and during that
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
                BlockSpacing::for_network(params),
                AnchorRetentionInterval::default(),
            );
            let classification = classify_decrypted_tx(
                tx,
                decrypted.orchard_outputs(),
                decrypted.ironwood_outputs(),
                &migration_params,
            );
            wallet::put_zip318_classification(dbtx, tx_ref, classification)
                .map_err(|e| Error::Wallet(Box::new(e)))
        })
    }
}
