//! The public store type that the migrations of every crossing share, and what each crossing
//! supplies to it.

use std::{
    borrow::{Borrow, BorrowMut},
    collections::BTreeSet,
};

use rusqlite::{Connection, OptionalExtension};
use shardtree::error::ShardTreeError;
use zcash_client_backend::{
    data_api::anchor_retention::AnchorRetentionInterval, wallet::LockOwner,
};
use zcash_pool_migration::{
    engine::{
        MigrationState, MigrationTransaction, MigrationTransferId, MigrationTxState,
        PoolMigrationRead, PoolMigrationWrite,
    },
    satisfiability::{ReorgSettleDepth, StepSatisfiability},
};
use zcash_protocol::{TxId, consensus::BlockHeight};

use super::{
    error::Error,
    store::{self, Store},
};
use crate::{AccountRef, AccountUuid, error::SqliteClientError, wallet::commitment_tree};

#[cfg(feature = "orchard")]
use {
    super::error::FinalizeError,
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
    zcash_protocol::value::Zatoshis,
};

/// The anchor bucket grids, in blocks, of every migration of the crossing `X` in this database that
/// is not yet complete.
///
/// A wallet must keep retaining the boundaries of the grid each in-flight migration was committed
/// under, whatever it is currently configured to retain, or that migration's transfers become
/// unprovable. Reading the grids back from the migrations themselves is what makes that
/// independent of the application remembering to reapply a setting. See
/// [`store::active_anchor_bucket_intervals`].
pub(super) fn active_anchor_bucket_intervals<X>(
    conn: &Connection,
) -> Result<BTreeSet<AnchorRetentionInterval>, SqliteClientError>
where
    X: StoredCrossing,
{
    store::active_anchor_bucket_intervals(conn, X::tables())
        .map(|blocks| {
            blocks
                .into_iter()
                .map(AnchorRetentionInterval::custom)
                .collect()
        })
        .map_err(lift_store_error)
}

/// Roll every stored migration of the crossing `X` back to `height`, which the wallet's own
/// truncation calls so that a migration's chain-derived state cannot outlive the chain state it
/// was derived from. See [`store::truncate_to_height`].
pub(super) fn truncate_to_height<X>(
    tx: &rusqlite::Transaction,
    height: BlockHeight,
) -> Result<(), SqliteClientError>
where
    X: StoredCrossing,
{
    store::truncate_to_height::<X>(tx, X::tables(), height).map_err(lift_store_error)
}

/// A store failure as the wallet's own error type reports it: a database error surfaces as itself,
/// and everything else is data the store could not reconstruct.
fn lift_store_error(e: Error) -> SqliteClientError {
    match e {
        Error::Db(e) => SqliteClientError::DbError(e),
        other => SqliteClientError::CorruptedData(other.to_string()),
    }
}

/// A failure to read a source pool's note commitment tree that is NOT "no root here": a database
/// error surfaces as itself, and anything else, reported as `what`, means the stored tree cannot be
/// read back as it was written.
fn lift_tree_error(e: ShardTreeError<commitment_tree::Error>, what: &'static str) -> Error {
    match e {
        ShardTreeError::Storage(commitment_tree::Error::Query(e)) => Error::Db(e),
        _ => Error::Corrupt(what),
    }
}

/// The root that a source pool's note commitment tree gives for a checkpoint, as the
/// anchor-validity judgment consumes it: `None` when the tree can produce no root there.
///
/// `None` covers both "no checkpoint at that height" (never created, or pruned without being
/// retained) and a tree too incomplete to compute one from the shard data actually held, both of
/// which leave the judgment unable to conclude, which is exactly what `None` tells it. Only a
/// genuine database or deserialization failure is an error; those are conditions the caller cannot
/// act on by waiting.
pub(super) fn root_or_none<H>(
    root: Result<Option<H>, ShardTreeError<commitment_tree::Error>>,
    what: &'static str,
) -> Result<Option<H>, Error> {
    match root {
        // The tree reports that it cannot answer for this height.
        Err(ShardTreeError::Query(_)) => Ok(None),
        root => root.map_err(|e| lift_tree_error(e, what)),
    }
}

pub(super) mod sealed {
    use zcash_pool_migration::pools::crossing::Crossing;

    use crate::pool_migration::store::{SourceRootAt, Tables};

    /// What the store needs to know about a crossing. Code outside this crate can neither
    /// implement nor call it.
    pub trait StoredCrossingOps: Crossing {
        /// The tables that hold the migrations of this crossing.
        fn tables() -> &'static Tables;

        /// Reads a root of the source pool's note commitment tree, or `None` in a build that cannot
        /// read that tree.
        fn source_root_at() -> Option<SourceRootAt>;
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
/// [`orchard_ironwood::PoolMigrations`]: super::orchard_ironwood::PoolMigrations
pub struct PoolMigrations<C, P, CL, X> {
    pub(super) store: Store<C, X>,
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
    /// and the returned [`CancelOutcome`](crate::pool_migration::CancelOutcome) reports them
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
    P: zcash_protocol::consensus::Parameters,
    CL: crate::util::Clock,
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
    #[cfg(feature = "orchard")]
    fn store_proved_transaction(
        &mut self,
        state: &mut MigrationState<Self::Crossing>,
        proven: zcash_pool_migration::engine::ProvedTransaction,
    ) -> Result<(), Self::Error> {
        proven.apply(state);
        self.replace_migration(state)
    }

    /// Without the `orchard` feature this wallet tracks no Orchard (or Ironwood) notes at all:
    /// there is nothing the wallet's transaction tables could record about a migration
    /// transaction, and no wallet-side spend the input marks would protect against. The
    /// contract's no-wallet-tables form is therefore COMPLETE here, not a degraded stand-in:
    /// apply the proof and persist the migration state alone.
    #[cfg(not(feature = "orchard"))]
    fn store_proved_transaction(
        &mut self,
        state: &mut MigrationState<Self::Crossing>,
        proven: zcash_pool_migration::engine::ProvedTransaction,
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

/// The transaction `id` of `state`.
#[cfg(feature = "orchard")]
fn transaction<X>(
    state: &MigrationState<X>,
    id: MigrationTransferId,
) -> Result<&MigrationTransaction<X>, Error>
where
    X: StoredCrossing,
{
    state
        .transactions()
        .iter()
        .find(|tx| tx.id() == id)
        .ok_or(Error::UnknownTransaction(id))
}

/// The proved transaction `proved` of `state`, as a PCZT whose spend authorizations are in their
/// final form, from which the transaction can be extracted.
#[cfg(feature = "orchard")]
pub(super) fn finalize_spends<X>(
    state: &MigrationState<X>,
    proved: MigrationTransferId,
) -> Result<::pczt::Pczt, Error>
where
    X: StoredCrossing,
{
    let row = transaction(state, proved)?;
    if !matches!(row.state(), MigrationTxState::Proved) {
        return Err(Error::NotProved(proved));
    }

    // A proved row is built (the store's read path admits no other), so it has a PCZT.
    let pczt = ::pczt::Pczt::parse(row.pczt().ok_or(Error::NotProved(proved))?)
        .map_err(|e| Error::Finalize(FinalizeError::Parse(e)))?;
    ::pczt::roles::spend_finalizer::SpendFinalizer::new(pczt)
        .finalize_spends()
        .map_err(|e| Error::Finalize(FinalizeError::Spends(e)))
}

#[cfg(feature = "orchard")]
impl<C, P, CL, X> PoolMigrations<C, P, CL, X>
where
    C: BorrowMut<Connection>,
    P: zcash_protocol::consensus::Parameters,
    CL: crate::util::Clock,
    X: StoredCrossing,
{
    /// Records `tx`, extracted from the proved transaction `proved` of `state`, in the wallet's own
    /// transaction tables, and persists `state`, in one database transaction.
    pub(super) fn record_for_broadcast(
        &mut self,
        state: &MigrationState<X>,
        proved: MigrationTransferId,
        tx: &Transaction,
    ) -> Result<(), Error> {
        // The scheduled height is the target height the transaction was built to be mined at.
        let target_height = transaction(state, proved)?.scheduled_height();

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
