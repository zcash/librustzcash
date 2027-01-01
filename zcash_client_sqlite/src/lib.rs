//! *An SQLite-based Zcash light client.*
//!
//! `zcash_client_sqlite` contains complete SQLite-based implementations of the [`WalletRead`],
//! [`WalletWrite`], and [`BlockSource`] traits from the [`zcash_client_backend`] crate. In
//! combination with [`zcash_client_backend`], it provides a full implementation of a SQLite-backed
//! client for the Zcash network.
//!
//! # Scope
//!
//! This crate provides SQLite storage for a Zcash wallet:
//!
//! - implementations of the [`zcash_client_backend`] storage traits ([`WalletDb`],
//!   [`BlockDb`]);
//! - the wallet database schema, with the migrations that produce the schema
//!   ([`wallet::init`]);
//! - storage for note commitment trees ([`wallet::commitment_tree`]);
//! - storage for pool migration state ([`pool_migration`]). This module implements the
//!   storage traits from the `zcash_pool_migration` crate;
//! - a way to run several wallet operations in one database transaction
//!   ([`WalletDb::transactionally`]);
//! - behind the `zewif` feature flag: wallet import from a ZeWIF (Zcash Wallet
//!   Interchange Format) document.
//!
//! The following belong in other crates:
//!
//! - a wallet operation whose result does not depend on the storage system:
//!   `zcash_client_backend`. Change computation is one example. This crate calls such an
//!   operation, and does not implement the operation a second time;
//! - the planning of a pool migration: `zcash_pool_migration`;
//! - the canonical binary encoding of a type that this crate stores as a blob. This crate
//!   calls the `read` and `write` functions that another crate provides for the type.
//!
//! # Design
//!
//! The light client is built around two SQLite databases:
//!
//! - A cache database, used to inform the light client about new [`CompactBlock`]s. It is
//!   read-only within all light client APIs *except* for [`init_cache_database`] which
//!   can be used to initialize the database.
//!
//! - A data database, where the light client's state is stored. It is read-write within
//!   the light client APIs, and **assumed to be read-only outside these APIs**. Callers
//!   **MUST NOT** write to the database without using these APIs. Callers **MAY** read
//!   the database directly in order to extract information for display to users.
//!
//! ## Feature flags
#![doc = document_features::document_features!()]
//!
//! [`WalletRead`]: zcash_client_backend::data_api::WalletRead
//! [`WalletWrite`]: zcash_client_backend::data_api::WalletWrite
//! [`BlockSource`]: zcash_client_backend::data_api::chain::BlockSource
//! [`CompactBlock`]: zcash_client_backend::proto::compact_formats::CompactBlock
//! [`init_cache_database`]: crate::chain::init::init_cache_database

#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]
#![deny(missing_docs)]

use incrementalmerkletree::Position;
use nonempty::NonEmpty;
use rand::Rng;
use secrecy::{ExposeSecret, SecretVec};
use shardtree::{ShardTree, error::ShardTreeError, store::ShardStore};
use std::{
    borrow::{Borrow, BorrowMut},
    cmp::{max, min},
    collections::{HashMap, HashSet},
    convert::AsRef,
    fmt,
    num::NonZeroU32,
    ops::Range,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use subtle::ConditionallySelectable;
use tracing::warn;
use util::Clock;
use uuid::Uuid;

use zcash_client_backend::{
    TransferType,
    data_api::{
        self, Account, AccountBirthday, AccountMeta, AccountPurpose, AccountSource, AddressInfo,
        BlockMetadata, ChangeReceivers, DecryptedTransaction, InputSource, NoteFilter,
        NullifierQuery, OutputLockStore, PutBlocksError, ReceivedNotes, ReceivedTransactionOutput,
        SAPLING_SHARD_HEIGHT, ScannedBlock, SeedRelevance, SentTransaction, TargetValue,
        TransactionDataRequest, WalletCommitmentTrees, WalletRead, WalletSummary, WalletWrite,
        Zip32Derivation,
        anchor_retention::{AnchorRetention, AnchorRetentionInterval},
        chain::{BlockSource, ChainState, CommitmentTreeRoot},
        error::{FindAccountForAddressError, LockError, RewindError},
        ll::{
            self, LowLevelWalletRead, LowLevelWalletWrite, PutBlockMetaError,
            ReceivedSaplingOutput, wallet::store_decrypted_tx,
        },
        scanning::{ScanPriority, ScanRange},
        wallet::{ConfirmationsPolicy, SpendPurpose, TargetHeight, input_selection::LockFilter},
    },
    proto::compact_formats::CompactBlock,
    wallet::{LockOwner, Note, NoteId, OutputRef, ReceivedNote, WalletTransparentOutput, WalletTx},
};
use zcash_keys::{
    address::{Address, UnifiedAddress},
    keys::{
        AddressGenerationError::*, ReceiverRequirement, UnifiedAddressRequest,
        UnifiedFullViewingKey, UnifiedSpendingKey,
    },
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{Transaction, TxId},
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight, TxIndex},
    memo::Memo,
    value::Zatoshis,
    zip315,
};
use zip32::{DiversifierIndex, fingerprint::SeedFingerprint};

use crate::{
    error::{PutBlocksTransactionError, SqliteClientError},
    wallet::{chain_tip_height, commitment_tree::SqliteShardStore},
};
use wallet::{
    SubtreeProgressEstimator,
    commitment_tree::{self, put_shard_roots},
    common::{TableConstants, unspent_notes_meta},
    scanning::replace_queue_entries,
};

#[cfg(feature = "orchard")]
use zcash_client_backend::{
    data_api::{
        IRONWOOD_SHARD_HEIGHT, ORCHARD_SHARD_HEIGHT, ll::ReceivedOrchardOutput,
        zip318::classify_decrypted_tx,
    },
    decrypt_transaction,
};

#[cfg(feature = "transparent-inputs")]
use {
    crate::wallet::transparent::ephemeral::schedule_ephemeral_address_checks,
    ::transparent::{
        address::TransparentAddress,
        bundle::{OutPoint, pq::bonsai},
    },
    ReceiverRequirement::*,
    std::time::SystemTime,
    zcash_address::unified::Zip273Receiver,
    zcash_client_backend::{
        data_api::{
            CoinbaseFilter, PqReceiverRequest, TransactionExpiry, TransactionsInvolvingAddress,
            TransparentBalances, ll::wallet::generate_transparent_gap_addresses,
        },
        fees::StandardFeeRule,
        wallet::{TransparentAddressMetadata, TransparentAddressObservation},
    },
    zcash_keys::{
        address::TransparentReceiver,
        keys::{
            transparent::{
                NonHardenedChildIndex, TransparentKeyScope,
                gap_limits::{AddressStore, GapLimits, ReconcileOutcome},
                window::Window,
            },
            zip273::{self, PqKeyIndex, zip48::WalletPolicy},
        },
    },
};

// `AddressCodec` is used only by `find_account_for_ephemeral_address`, which is
// part of the `WalletTest` surface.
#[cfg(all(
    any(test, feature = "test-dependencies"),
    feature = "transparent-inputs"
))]
use zcash_keys::encoding::AddressCodec;

#[cfg(any(test, feature = "test-dependencies"))]
use {
    crate::wallet::encoding::pool_code,
    rusqlite::named_params,
    zcash_client_backend::data_api::{OutputOfSentTx, WalletTest, testing::TransactionSummary},
};

#[cfg(any(test, feature = "test-dependencies", feature = "transparent-inputs"))]
use crate::wallet::encoding::KeyScope;

#[cfg(any(test, feature = "test-dependencies", not(feature = "orchard")))]
use zcash_protocol::PoolType;

use rusqlite::{
    TransactionBehavior,
    hooks::{AuthAction, AuthContext, Authorization},
};
#[cfg(feature = "unstable")]
use {
    crate::chain::{BlockMeta, fsblockdb_with_blocks},
    std::{fs, io, path::PathBuf},
};

#[cfg(feature = "zip-48")]
use {zcash_client_backend::data_api::Zip48Cosigner, zcash_keys::keys::transparent::zip48};

pub mod chain;
pub mod error;
pub mod pool_migration;
pub mod util;
pub mod wallet;
#[cfg(feature = "zewif")]
pub mod zewif;

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing;

/// The maximum number of blocks the wallet is allowed to rewind. This is
/// consistent with the bound in zcashd, and allows block data deeper than
/// this delta from the chain tip to be pruned.
pub(crate) const PRUNING_DEPTH: u32 = 100;

/// The number of blocks to verify ahead when the chain tip is updated.
pub(crate) const VERIFY_LOOKAHEAD: u32 = 10;

// The Orchard and Ironwood tables exist in the schema (and so may be named in queries)
// regardless of whether the `orchard` feature is enabled; they are only written to when it
// is.
pub(crate) const SAPLING_TABLES_PREFIX: &str = "sapling";
pub(crate) const ORCHARD_TABLES_PREFIX: &str = "orchard";
pub(crate) const IRONWOOD_TABLES_PREFIX: &str = "ironwood";

#[cfg(not(feature = "orchard"))]
pub(crate) const UA_ORCHARD: ReceiverRequirement = ReceiverRequirement::Omit;
#[cfg(feature = "orchard")]
pub(crate) const UA_ORCHARD: ReceiverRequirement = ReceiverRequirement::Require;

#[cfg(not(feature = "transparent-inputs"))]
pub(crate) const UA_TRANSPARENT: ReceiverRequirement = ReceiverRequirement::Omit;
#[cfg(feature = "transparent-inputs")]
pub(crate) const UA_TRANSPARENT: ReceiverRequirement = ReceiverRequirement::Require;

/// Unique identifier for a specific account tracked by a [`WalletDb`].
///
/// Account identifiers are "one-way stable": a given identifier always points to a
/// specific viewing key within a specific [`WalletDb`] instance, but the same viewing key
/// may have multiple account identifiers over time. In particular, this crate upholds the
/// following properties:
///
/// - When an account starts being tracked within a [`WalletDb`] instance (via APIs like
///   [`WalletWrite::create_account`], [`WalletWrite::import_account_hd`], or
///   [`WalletWrite::import_account_ufvk`]), a new `AccountUuid` is generated.
/// - If an `AccountUuid` is present within a [`WalletDb`], it always points to the same
///   account.
///
/// What this means is that account identifiers are not stable across "wallet recreation
/// events". Examples of these include:
/// - Restoring a wallet from a backed-up seed.
/// - Importing the same viewing key into two different wallet instances.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AccountUuid(#[cfg_attr(feature = "serde", serde(with = "uuid::serde::compact"))] Uuid);

impl ConditionallySelectable for AccountUuid {
    fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
        AccountUuid(Uuid::from_u128(
            ConditionallySelectable::conditional_select(&a.0.as_u128(), &b.0.as_u128(), choice),
        ))
    }
}

impl AccountUuid {
    /// Constructs an `AccountUuid` from a bare [`Uuid`] value.
    ///
    /// The resulting identifier is not guaranteed to correspond to any account stored in
    /// a [`WalletDb`].
    pub fn from_uuid(value: Uuid) -> Self {
        AccountUuid(value)
    }

    /// Exposes the opaque account identifier from its typesafe wrapper.
    pub fn expose_uuid(&self) -> Uuid {
        self.0
    }
}

/// A typesafe wrapper for the primary key identifier for a row in the `accounts` table.
///
/// This is an ephemeral value for efficiently and generically working with accounts in a
/// [`WalletDb`]. To reference accounts in external contexts, use [`AccountUuid`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, PartialOrd, Ord, Hash)]
pub struct AccountRef(i64);

/// This implementation is retained under `#[cfg(test)]` for pre-AccountUuid testing.
#[cfg(test)]
impl ConditionallySelectable for AccountRef {
    fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
        AccountRef(ConditionallySelectable::conditional_select(
            &a.0, &b.0, choice,
        ))
    }
}

/// An opaque type for received note identifiers.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceivedNoteId(pub(crate) ShieldedPool, pub(crate) i64);

impl fmt::Display for ReceivedNoteId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ReceivedNoteId(protocol, id) => write!(f, "Received {protocol:?} Note: {id}"),
        }
    }
}

/// A newtype wrapper for sqlite primary key values for the utxos table.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtxoId(pub(crate) i64);

/// A newtype wrapper for sqlite primary key values for the transactions table.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxRef(pub(crate) i64);

/// A newtype wrapper for sqlite primary key values for the addresses table.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct AddressRef(pub(crate) i64);

/// A wrapper for the SQLite connection to the wallet database, along with a capability to read the
/// system from the clock. A `WalletDb` encapsulates the full set of capabilities that are required
/// in order to implement the [`WalletRead`], [`WalletWrite`] and [`WalletCommitmentTrees`] traits.
///
#[cfg_attr(
    feature = "transparent-inputs",
    doc = "
Transparent coin storage supports legacy and PQ receivers; coin selection supports legacy coins.
The transparent address metadata methods return `None` for PQ receivers, including in their
original positions in batch queries. PQ history requests track completion per receiver;
[`WalletWrite::notify_address_checked`] returns [`SqliteClientError::PqHistoryFilterMismatch`]
for a PQ receiver's request that is not for mined transactions and all outputs.
Marking a PQ receiver as exposed returns [`SqliteClientError::AddressNotRecognized`]."
)]
pub struct WalletDb<C, P, CL, R> {
    conn: C,
    params: P,
    clock: CL,
    rng: R,
    anchor_retention_interval: AnchorRetentionInterval,
    #[cfg(feature = "transparent-inputs")]
    gap_limits: GapLimits,
}

/// Wallet balances, heights, and subtree indices without scan-progress accounting.
///
/// This is the portion of [`WalletSummary`] that applications need when they already
/// track sync progress through their own scan loop. Computing
/// [`WalletSummary::progress`] requires scanning every stored `blocks` row against
/// `scan_queue`, which can dominate `get_wallet_summary` for deep or fragmented
/// wallets. [`WalletDb::get_wallet_snapshot`] returns this type and skips that work.
///
/// All fields are read inside a single SQLite transaction so the snapshot is
/// internally consistent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletSnapshot<AccountId: Eq + std::hash::Hash> {
    account_balances: HashMap<AccountId, zcash_client_backend::data_api::AccountBalance>,
    chain_tip_height: BlockHeight,
    fully_scanned_height: BlockHeight,
    next_sapling_subtree_index: u64,
    #[cfg(feature = "orchard")]
    next_orchard_subtree_index: u64,
    #[cfg(feature = "orchard")]
    next_ironwood_subtree_index: u64,
}

impl<AccountId: Eq + std::hash::Hash> WalletSnapshot<AccountId> {
    /// Constructs a new [`WalletSnapshot`] from its constituent parts.
    pub fn new(
        account_balances: HashMap<AccountId, zcash_client_backend::data_api::AccountBalance>,
        chain_tip_height: BlockHeight,
        fully_scanned_height: BlockHeight,
        next_sapling_subtree_index: u64,
        #[cfg(feature = "orchard")] next_orchard_subtree_index: u64,
        #[cfg(feature = "orchard")] next_ironwood_subtree_index: u64,
    ) -> Self {
        Self {
            account_balances,
            chain_tip_height,
            fully_scanned_height,
            next_sapling_subtree_index,
            #[cfg(feature = "orchard")]
            next_orchard_subtree_index,
            #[cfg(feature = "orchard")]
            next_ironwood_subtree_index,
        }
    }

    /// Returns the balances of accounts in the wallet, keyed by account ID.
    pub fn account_balances(
        &self,
    ) -> &HashMap<AccountId, zcash_client_backend::data_api::AccountBalance> {
        &self.account_balances
    }

    /// Returns the height of the current chain tip.
    pub fn chain_tip_height(&self) -> BlockHeight {
        self.chain_tip_height
    }

    /// Returns the height below which all blocks have been scanned by the wallet, ignoring blocks
    /// below the wallet birthday.
    pub fn fully_scanned_height(&self) -> BlockHeight {
        self.fully_scanned_height
    }

    /// Returns the Sapling subtree index that should start the next range of subtree roots.
    pub fn next_sapling_subtree_index(&self) -> u64 {
        self.next_sapling_subtree_index
    }

    /// Returns the Orchard subtree index that should start the next range of subtree roots.
    #[cfg(feature = "orchard")]
    pub fn next_orchard_subtree_index(&self) -> u64 {
        self.next_orchard_subtree_index
    }

    /// Returns the Ironwood subtree index that should start the next range of subtree roots.
    #[cfg(feature = "orchard")]
    pub fn next_ironwood_subtree_index(&self) -> u64 {
        self.next_ironwood_subtree_index
    }

    /// Returns whether or not wallet scanning is complete.
    pub fn is_synced(&self) -> bool {
        self.chain_tip_height == self.fully_scanned_height
    }

    /// Combines this snapshot with a precomputed
    /// [`Progress`](zcash_client_backend::data_api::Progress) value.
    ///
    /// Used by [`WalletRead::get_wallet_summary`] so that balance work is not
    /// duplicated between the snapshot and full-summary paths.
    pub fn into_wallet_summary(
        self,
        progress: zcash_client_backend::data_api::Progress,
    ) -> WalletSummary<AccountId> {
        WalletSummary::new(
            self.account_balances,
            self.chain_tip_height,
            self.fully_scanned_height,
            progress,
            self.next_sapling_subtree_index,
            #[cfg(feature = "orchard")]
            self.next_orchard_subtree_index,
            #[cfg(feature = "orchard")]
            self.next_ironwood_subtree_index,
        )
    }
}

/// A wrapper for a SQLite transaction affecting the wallet database.
pub struct SqlTransaction<'conn>(&'conn rusqlite::Transaction<'conn>);

impl Borrow<rusqlite::Connection> for SqlTransaction<'_> {
    fn borrow(&self) -> &rusqlite::Connection {
        self.0
    }
}

impl<'a> Borrow<rusqlite::Transaction<'a>> for SqlTransaction<'a> {
    fn borrow(&self) -> &rusqlite::Transaction<'a> {
        self.0
    }
}

/// The prefix reserved for schema (tables, indices, views, ...) created by external
/// migrations.
///
/// The `zcash_client_sqlite` schema promises never to use this prefix for any of its own
/// names, so any object whose name begins with it is owned by an application rather than
/// by the wallet.
const EXTENSION_SCHEMA_PREFIX: &str = "ext_";

/// The views that make up the public surface of the `zcash_client_sqlite` schema.
///
/// Every other table and view in the schema is an implementation detail, and may change
/// without a semver-breaking release.
const PUBLIC_VIEWS: &[&str] = &[
    "v_transactions",
    "v_tx_outputs",
    "v_migration_transactions",
    "v_transactions_with_pending_migrations",
];

/// The table-valued functions that an [`ExtensionReader`] may read, so that a statement can
/// filter by a list of values. Each of them reads only its arguments.
const VALUE_LIST_FUNCTIONS: &[&str] = &["rarray", "json_each", "json_tree"];

/// The column name that SQLite reports for a read of a table that a statement references
/// without using any of its columns.
const NO_COLUMN: &str = "";

/// A read that a view or common table expression makes: the table read, the column read,
/// and the innermost view or common table expression that reads it.
type AccessedRead = (String, String, String);

/// Returns the reads that the wallet's public views make.
///
/// Each of [`PUBLIC_VIEWS`] is compiled under an authorizer that allows every action and
/// collects the reads that carry an accessor. The statements are compiled only; none of
/// them is run. The authorizer replaces any authorizer that `conn` has, and is removed
/// again before this returns.
fn public_view_reads(
    conn: &mut rusqlite::Connection,
) -> Result<HashSet<AccessedRead>, rusqlite::Error> {
    let recorded = Arc::new(Mutex::new(HashSet::new()));

    {
        let recorded = Arc::clone(&recorded);
        let guard = AuthorizerGuard::install(conn, move |ctx| {
            if let (
                AuthAction::Read {
                    table_name,
                    column_name,
                },
                Some(accessor),
            ) = (ctx.action, ctx.accessor)
            {
                // The lock is held across an insertion that cannot panic, so the mutex is
                // never poisoned; recover the set unconditionally.
                recorded
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert((
                        table_name.to_owned(),
                        column_name.to_owned(),
                        accessor.to_owned(),
                    ));
            }
            Authorization::Allow
        })?;
        let _restriction = Restriction::impose(&guard.restricted);
        for view in PUBLIC_VIEWS {
            guard.conn.prepare(&format!("SELECT * FROM {view}"))?;
        }
    }

    let reads = recorded
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    Ok(reads)
}

/// A restricted statement executor for writing to application-owned extension tables
/// within a wallet database transaction.
///
/// A handle of this type is provided by [`WalletDb::transactionally_with_extension`]
/// alongside the wallet handle, and shares the same database transaction: statements run
/// through it either commit atomically with the wallet operations performed in the same
/// closure, or are rolled back together with them.
///
/// # Authorization policy
///
/// Every statement executed through this type runs under a SQLite authorizer that restricts
/// only the statements executed through this type. The authorizer:
///
/// - **allows** reads (`SELECT`, and reads of individual rows and columns) against any
///   table, so that extension statements may reference wallet data (for example, to
///   satisfy a foreign key into an account row);
/// - **allows** `INSERT`, `UPDATE`, and `DELETE` only against tables whose names begin
///   with the `ext_` prefix reserved for external migrations (see
///   [`WalletMigrator::with_external_migrations`]); and
/// - **denies** everything else, including all schema changes (DDL), `PRAGMA`,
///   `ATTACH`/`DETACH`, and transaction-control actions (`BEGIN`, `COMMIT`, `ROLLBACK`,
///   `SAVEPOINT`, `RELEASE`), so that extension statements cannot alter the wallet schema
///   or interfere with the enclosing transaction.
///
/// Because writes are restricted to the `ext_` prefix, a statement that inserts into an
/// `AUTOINCREMENT` extension table is denied: SQLite services `AUTOINCREMENT` by writing
/// to the internal `sqlite_sequence` table, which does not carry the prefix. Extension
/// tables that must be written through this API should therefore avoid `AUTOINCREMENT`
/// (an ordinary `INTEGER PRIMARY KEY` rowid, or an explicitly supplied key, works
/// without it).
///
/// [`WalletMigrator::with_external_migrations`]: crate::wallet::init::WalletMigrator::with_external_migrations
pub struct ExtensionTransaction<'conn> {
    conn: &'conn rusqlite::Connection,
    restricted: &'conn AtomicBool,
}

/// A connection with an authorizer that applies a policy while `restricted` is set, and allows
/// every statement otherwise.
///
/// Dropping this value removes the authorizer from the connection.
struct AuthorizerGuard<'conn> {
    conn: &'conn mut rusqlite::Connection,
    restricted: Arc<AtomicBool>,
}

impl<'conn> AuthorizerGuard<'conn> {
    /// Installs an authorizer that applies `policy` on `conn`, with `restricted` not set.
    ///
    /// Replaces any authorizer that `conn` has. Returns an error if SQLite refuses the
    /// authorizer.
    fn install(
        conn: &'conn mut rusqlite::Connection,
        mut policy: impl FnMut(AuthContext<'_>) -> Authorization + Send + 'static,
    ) -> Result<Self, rusqlite::Error> {
        let restricted = Arc::new(AtomicBool::new(false));
        let authorizer_restricted = Arc::clone(&restricted);
        conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            if authorizer_restricted.load(Ordering::Relaxed) {
                policy(ctx)
            } else {
                Authorization::Allow
            }
        }))?;
        Ok(Self { conn, restricted })
    }
}

impl Drop for AuthorizerGuard<'_> {
    fn drop(&mut self) {
        // If the removal fails, the authorizer stays, and allows every statement.
        let _ = self
            .conn
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    }
}

/// Lifts the restriction of an [`AuthorizerGuard`] when dropped, so that the wallet's own
/// statements are never subject to it (including when an extension statement fails).
struct Restriction<'conn> {
    restricted: &'conn AtomicBool,
}

impl<'conn> Restriction<'conn> {
    /// Sets `restricted`, until the returned value is dropped.
    fn impose(restricted: &'conn AtomicBool) -> Self {
        restricted.store(true, Ordering::Relaxed);
        Self { restricted }
    }
}

impl Drop for Restriction<'_> {
    fn drop(&mut self) {
        self.restricted.store(false, Ordering::Relaxed);
    }
}

/// The authorizer callback enforcing the [`ExtensionTransaction`] policy.
fn extension_authorizer(ctx: AuthContext<'_>) -> Authorization {
    let allow_if_extension = |table: &str| {
        if table.starts_with(EXTENSION_SCHEMA_PREFIX) {
            Authorization::Allow
        } else {
            Authorization::Deny
        }
    };

    match ctx.action {
        // Reads are permitted everywhere so that extension statements may reference wallet
        // data (e.g. account foreign keys). `Function` and `Recursive` accompany read-only
        // expression and CTE evaluation.
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        // Writes are restricted to application-owned extension tables.
        AuthAction::Insert { table_name } | AuthAction::Delete { table_name } => {
            allow_if_extension(table_name)
        }
        AuthAction::Update { table_name, .. } => allow_if_extension(table_name),
        // Everything else (DDL, PRAGMA, ATTACH/DETACH, transaction control, ...) is denied.
        _ => Authorization::Deny,
    }
}

impl<'conn> ExtensionTransaction<'conn> {
    /// Runs `f` with the statements of the connection restricted to those that
    /// [`extension_authorizer`] allows, and lifts the restriction (even on error or panic)
    /// before returning.
    fn with_authorizer<T>(
        &self,
        f: impl FnOnce() -> Result<T, rusqlite::Error>,
    ) -> Result<T, rusqlite::Error> {
        let _restriction = Restriction::impose(self.restricted);
        f()
    }

    /// Executes a single non-query SQL statement against an extension table, returning the
    /// number of rows that were changed.
    ///
    /// The statement is subject to the authorization policy documented on
    /// [`ExtensionTransaction`]; a statement that touches wallet-owned schema, or that
    /// attempts a denied action, fails with an authorization error and makes no changes.
    pub fn execute(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<usize, rusqlite::Error> {
        self.with_authorizer(|| self.conn.execute(sql, params))
    }

    /// Executes a SQL query that is expected to return a single row, and applies `f` to
    /// that row to produce a result.
    ///
    /// The statement is subject to the authorization policy documented on
    /// [`ExtensionTransaction`]. As with [`rusqlite::Connection::query_row`], this returns
    /// [`rusqlite::Error::QueryReturnedNoRows`] if the query selects no rows.
    pub fn query_row<T, F>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        f: F,
    ) -> Result<T, rusqlite::Error>
    where
        F: FnOnce(&rusqlite::Row<'_>) -> Result<T, rusqlite::Error>,
    {
        self.with_authorizer(|| self.conn.query_row(sql, params, f))
    }
}

/// A restricted statement executor for reading a wallet database on behalf of an
/// application, without holding the connection.
///
/// A handle of this type is provided by [`WalletDb::with_extension_reader`]. It is the
/// read-side counterpart of [`ExtensionTransaction`]: an application writes its own
/// `ext_`-prefixed tables through that type, and reads those tables and the wallet's public
/// views through this one.
///
/// # Authorization policy
///
/// A SQLite authorizer restricts every statement that is compiled while the closure given to
/// [`WalletDb::with_extension_reader`] runs. The authorizer:
///
/// - **allows** reads of the wallet's public views (`v_transactions`, `v_tx_outputs`,
///   `v_migration_transactions` and `v_transactions_with_pending_migrations`), and of
///   objects whose names begin with the `ext_` prefix reserved for external migrations (see
///   [`WalletMigrator::with_external_migrations`]);
/// - **allows** a read of any other wallet object only when a public view makes that same
///   read: the same table, the same column, and the same name of the innermost view or common
///   table expression that reads it;
/// - **allows** a reference to any table that uses none of the table's columns, as in
///   `SELECT COUNT(*) FROM accounts`;
/// - **allows** the table-valued functions `rarray`, `json_each` and `json_tree`, with which a
///   statement can filter by a list of values (see [`rusqlite::vtab::array`] for `rarray`); and
/// - **denies** everything else: every other read; `INSERT`, `UPDATE` and `DELETE` against
///   any table; all schema changes (DDL); `PRAGMA`; `ATTACH`/`DETACH`; and transaction
///   control.
///
/// An `ext_` view that reads the wallet's internal schema is therefore refused, but an `ext_`
/// view that reads a public view is allowed.
///
/// The policy prevents accidental dependence on the wallet's internal schema, which may
/// change without a semver-breaking release. It is not a security boundary. SQLite identifies
/// the reader of a column only by name, so a statement can read some internal columns through
/// a common table expression that has the name of a public view, or of a view or common table
/// expression that a public view uses. A statement can also count the rows of an internal
/// table, because SQLite reports such a reference in the same way as one that a public view
/// makes. An application must not rely on either.
///
/// Authorization is decided as a statement is compiled, so a statement the policy denies
/// fails at [`ExtensionReader::prepare`]. SQLite compiles a prepared statement again if the
/// database schema changed before the statement runs, and the policy applies again then.
///
/// [`WalletMigrator::with_external_migrations`]: crate::wallet::init::WalletMigrator::with_external_migrations
pub struct ExtensionReader<'conn> {
    conn: &'conn rusqlite::Connection,
}

/// Builds the authorizer callback enforcing the [`ExtensionReader`] policy, given the
/// reads that the public views make.
fn extension_reader_authorizer(
    view_reads: HashSet<AccessedRead>,
) -> impl FnMut(AuthContext<'_>) -> Authorization + Send + 'static {
    move |ctx: AuthContext<'_>| match ctx.action {
        // Reads alone. `Function` and `Recursive` accompany read-only expression and CTE
        // evaluation.
        AuthAction::Select | AuthAction::Function { .. } | AuthAction::Recursive => {
            Authorization::Allow
        }
        // A statement may name the wallet's public views and application-owned extension
        // objects. It may read a column of any other wallet object only in the way a public
        // view reads it. A read that carries no accessor matches no recorded read.
        AuthAction::Read {
            table_name,
            column_name,
        } => {
            let names_public_object = PUBLIC_VIEWS.contains(&table_name)
                || VALUE_LIST_FUNCTIONS.contains(&table_name)
                || table_name.starts_with(EXTENSION_SCHEMA_PREFIX);
            // Whether SQLite reports such a read for a table that a public view uses, and the
            // accessor that it reports, depend on the columns that the statement selects from
            // the view. The recorded reads therefore cannot identify these reads.
            let uses_no_column = column_name == NO_COLUMN;
            let is_a_public_view_read = ctx.accessor.is_some_and(|accessor| {
                view_reads.contains(&(
                    table_name.to_owned(),
                    column_name.to_owned(),
                    accessor.to_owned(),
                ))
            });

            if names_public_object || uses_no_column || is_a_public_view_read {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        // Everything else is denied: every write, all DDL, `PRAGMA`, `ATTACH`/`DETACH` and
        // transaction control.
        _ => Authorization::Deny,
    }
}

impl<'conn> ExtensionReader<'conn> {
    /// Prepares a read-only SQL statement.
    ///
    /// The statement is subject to the authorization policy documented on
    /// [`ExtensionReader`]; one that would write, or that names a denied action, fails
    /// here. If another connection changes the database schema before the returned statement
    /// first runs, the statement can instead fail with an authorization error when it runs.
    pub fn prepare(&self, sql: &str) -> Result<rusqlite::Statement<'conn>, rusqlite::Error> {
        self.conn.prepare(sql)
    }

    /// Executes a read-only SQL query that is expected to return a single row, and applies
    /// `f` to that row to produce a result.
    ///
    /// The statement is subject to the authorization policy documented on
    /// [`ExtensionReader`]. As with [`rusqlite::Connection::query_row`], this returns
    /// [`rusqlite::Error::QueryReturnedNoRows`] if the query selects no rows.
    pub fn query_row<T, F>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        f: F,
    ) -> Result<T, rusqlite::Error>
    where
        F: FnOnce(&rusqlite::Row<'_>) -> Result<T, rusqlite::Error>,
    {
        self.conn.query_row(sql, params, f)
    }
}

impl<C, P, CL, R> WalletDb<C, P, CL, R> {
    /// Returns the network parameters that this walletdb instance is bound to.
    pub fn params(&self) -> &P {
        &self.params
    }
}

impl<P, CL, R> WalletDb<rusqlite::Connection, P, CL, R> {
    /// Construct a [`WalletDb`] instance that connects to the wallet database stored at the
    /// specified path.
    ///
    /// ## Parameters
    /// - `path`: The path to the SQLite database used to store wallet data.
    /// - `params`: Parameters associated with the Zcash network that the wallet will connect to.
    /// - `clock`: The clock to use in the case that the backend needs access to the system time.
    /// - `rng`: The random number generation capability to be exposed by the created `WalletDb`
    ///   instance.
    pub fn for_path<F: AsRef<Path>>(
        path: F,
        params: P,
        clock: CL,
        rng: R,
    ) -> Result<Self, rusqlite::Error> {
        rusqlite::Connection::open(path).and_then(move |conn| {
            rusqlite::vtab::array::load_module(&conn)?;
            Ok(WalletDb {
                conn,
                params,
                clock,
                rng,
                anchor_retention_interval: AnchorRetentionInterval::default(),
                #[cfg(feature = "transparent-inputs")]
                gap_limits: GapLimits::default(),
            })
        })
    }
}

impl<C, P, CL, R> WalletDb<C, P, CL, R> {
    /// Sets the interval on which this wallet retains note commitment tree checkpoints as durable
    /// anchors, exempt from ordinary checkpoint pruning.
    ///
    /// A ZIP 318 pool migration planned over this wallet reads the interval back through
    /// [`WalletRead::anchor_retention_interval`] and draws its transfers' anchors from the same
    /// grid, so the two cannot disagree.
    ///
    /// This setting is not persisted, but it does not need to be: once a migration is committed,
    /// the grid it was committed under is recorded with it, and this wallet keeps retaining that
    /// grid's boundaries for as long as the migration is in flight, whatever it is currently
    /// configured with. Reopening the wallet without reapplying a non-default interval therefore
    /// cannot strand an in-flight migration; it only affects what grid the NEXT migration is
    /// planned against.
    ///
    /// The default is [`AnchorRetentionInterval::ZIP_318`], which every wallet on the production
    /// network must use.
    pub fn with_anchor_retention_interval(mut self, interval: AnchorRetentionInterval) -> Self {
        self.set_anchor_retention_interval(interval);
        self
    }

    /// Sets the anchor retention interval on an existing handle; see
    /// [`Self::with_anchor_retention_interval`], of which this is the by-reference form.
    pub fn set_anchor_retention_interval(&mut self, interval: AnchorRetentionInterval) {
        self.anchor_retention_interval = interval;
    }
}

#[cfg(feature = "transparent-inputs")]
impl<C, P, CL, R> WalletDb<C, P, CL, R> {
    /// Sets the gap limits to be used by the wallet in transparent address generation.
    pub fn with_gap_limits(mut self, gap_limits: GapLimits) -> Self {
        self.gap_limits = gap_limits;
        self
    }
}

impl<C: Borrow<rusqlite::Connection>, P, CL, R> WalletDb<C, P, CL, R> {
    /// Constructs a new wrapper around the given connection.
    ///
    /// This is provided for use cases such as connection pooling, where `conn` may be an
    /// `&mut rusqlite::Connection`.
    ///
    /// The caller must ensure that [`rusqlite::vtab::array::load_module`] has been called
    /// on the connection.
    ///
    /// ## Parameters
    /// - `conn`: A connection to the wallet database.
    /// - `params`: Parameters associated with the Zcash network that the wallet will connect to.
    /// - `clock`: The clock to use in the case that the backend needs access to the system time.
    /// - `rng`: The random number generation capability to be exposed by the created `WalletDb`
    ///   instance.
    pub fn from_connection(conn: C, params: P, clock: CL, rng: R) -> Self {
        WalletDb {
            conn,
            params,
            clock,
            rng,
            anchor_retention_interval: AnchorRetentionInterval::default(),
            #[cfg(feature = "transparent-inputs")]
            gap_limits: GapLimits::default(),
        }
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// The anchor-retention policy this wallet applies when it scans: the policy that its
    /// [`WalletWrite::put_blocks`] passes to `put_blocks`, which a store that maintains this
    /// wallet's note commitment trees by other means must apply as well, so that both retain
    /// exactly the same anchors.
    ///
    /// Once the NU6.3 (Ironwood) activation height is reached, checkpoints on the anchor
    /// retention grids are retained as durable anchors. The activation height is `None` (and so
    /// anchor retention is inactive) on networks that do not yet have an assigned NU6.3
    /// activation height.
    ///
    /// The grids are this wallet's configured interval TOGETHER WITH the interval every
    /// in-flight migration was committed under. The latter comes from the database, not from
    /// configuration: a migration's transfers are anchored to boundaries of its committed grid
    /// and are provable only while those checkpoints survive, so an application that reopens the
    /// wallet without reapplying a non-default interval must not thereby cause a scan to pass a
    /// boundary that migration still needs. Retaining the union costs at most a few extra
    /// checkpoints and makes that failure unreachable.
    pub fn anchor_retention(&self) -> Result<Option<AnchorRetention>, SqliteClientError> {
        self.params
            .activation_height(consensus::NetworkUpgrade::Nu6_3)
            .map(|from_height| {
                let committed = pool_migration::active_anchor_bucket_intervals(self.conn.borrow())?;
                Ok(AnchorRetention::union(
                    from_height,
                    zcash_protocol::zip318::BlockSpacing::for_network(&self.params),
                    core::iter::once(self.anchor_retention_interval).chain(committed),
                ))
            })
            .transpose()
            .map(Option::flatten)
    }

    /// Returns wallet balances, heights, and subtree indices without computing scan progress.
    ///
    /// Callers that track sync progress outside of [`WalletSummary::progress`] can
    /// use this method to obtain the same balance and metadata information as
    /// [`WalletRead::get_wallet_summary`] without computing the
    /// `subtree_scan_progress` aggregates.
    ///
    /// Returns `Ok(None)` when the wallet has no chain tip or birthday, matching
    /// the early-exit conditions of [`WalletRead::get_wallet_summary`]. Unlike
    /// that method, a missing progress estimate does not force `None` — progress
    /// is simply not computed.
    pub fn get_wallet_snapshot(
        &self,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<Option<WalletSnapshot<AccountUuid>>, SqliteClientError> {
        wallet::get_wallet_snapshot(
            &self.conn.borrow().unchecked_transaction()?,
            &self.params,
            confirmations_policy,
        )
    }
}

impl<C: BorrowMut<rusqlite::Connection>, P, CL, R> WalletDb<C, P, CL, R> {
    /// Performs several wallet database operations atomically.
    ///
    /// This has two main uses:
    /// - Ensuring that several [`WalletRead`] and/or [`WalletWrite`] operations either
    ///   all succeed, or nothing happens. If the given function returns an error, its
    ///   writes are rolled back.
    /// - Amortizing the cost of database transactionality. If several identical
    ///   operations are planned in sequence (e.g. [`WalletWrite::store_decrypted_tx`]),
    ///   this function can be used to avoid the overhead of a separate database
    ///   transaction per insert.
    pub fn transactionally<F, A, E: From<rusqlite::Error>>(&mut self, f: F) -> Result<A, E>
    where
        F: FnOnce(&mut WalletDb<SqlTransaction<'_>, &P, &CL, &mut R>) -> Result<A, E>,
    {
        let tx = self.conn.borrow_mut().transaction()?;
        let mut wdb = WalletDb {
            conn: SqlTransaction(&tx),
            params: &self.params,
            clock: &self.clock,
            rng: &mut self.rng,
            anchor_retention_interval: self.anchor_retention_interval,
            #[cfg(feature = "transparent-inputs")]
            gap_limits: self.gap_limits,
        };
        let result = f(&mut wdb)?;
        tx.commit()?;
        Ok(result)
    }

    /// Performs wallet database operations and writes to application-owned extension tables
    /// atomically within a single database transaction.
    ///
    /// This behaves like [`WalletDb::transactionally`], but additionally provides an
    /// [`ExtensionTransaction`] handle sharing the same transaction. This allows an
    /// application to pair a wallet operation (such as importing an account) with writes to
    /// its own tables created via [`WalletMigrator::with_external_migrations`], so that
    /// either both take effect or neither does.
    ///
    /// The extension handle restricts the statements it will execute; see
    /// [`ExtensionTransaction`] for the exact authorization policy. In particular, writes
    /// are permitted only against tables whose names begin with the `ext_` prefix.
    ///
    /// This method replaces any SQLite authorizer that the application installed on the
    /// connection, and does not restore that authorizer when it returns.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// wallet_db.transactionally_with_extension(|wdb, ext| {
    ///     let account = wdb.import_account_ufvk(
    ///         "external account",
    ///         &ufvk,
    ///         &birthday,
    ///         AccountPurpose::ViewOnly,
    ///         None,
    ///     )?;
    ///     ext.execute(
    ///         "INSERT INTO ext_myapp_accounts (account_uuid, label) VALUES (?1, ?2)",
    ///         (account.id().expose_uuid(), "external account"),
    ///     )?;
    ///     Ok::<_, SqliteClientError>(account)
    /// })?;
    /// ```
    ///
    /// [`WalletMigrator::with_external_migrations`]: crate::wallet::init::WalletMigrator::with_external_migrations
    pub fn transactionally_with_extension<F, A, E: From<rusqlite::Error>>(
        &mut self,
        f: F,
    ) -> Result<A, E>
    where
        F: FnOnce(
            &mut WalletDb<SqlTransaction<'_>, &P, &CL, &mut R>,
            &ExtensionTransaction<'_>,
        ) -> Result<A, E>,
    {
        let guard = AuthorizerGuard::install(self.conn.borrow_mut(), extension_authorizer)?;
        let tx = guard.conn.transaction()?;
        let mut wdb = WalletDb {
            conn: SqlTransaction(&tx),
            params: &self.params,
            clock: &self.clock,
            rng: &mut self.rng,
            anchor_retention_interval: self.anchor_retention_interval,
            #[cfg(feature = "transparent-inputs")]
            gap_limits: self.gap_limits,
        };
        // Both handles hold shared references to the same transaction, so aliasing is fine.
        let ext = ExtensionTransaction {
            conn: &tx,
            restricted: &guard.restricted,
        };
        let result = f(&mut wdb, &ext)?;
        tx.commit()?;
        Ok(result)
    }

    /// Runs `f` with read-only access to the database, for an application that keeps its
    /// own state beside the wallet's.
    ///
    /// The read-side counterpart of [`WalletDb::transactionally_with_extension`]: where
    /// that method lets an application write its `ext_`-prefixed tables atomically with a
    /// wallet operation, this method lets an application read those tables and the wallet's
    /// public views without holding the connection. See [`ExtensionReader`] for the
    /// statements that it allows.
    ///
    /// `f` runs inside a deferred transaction that is rolled back when it returns, so
    /// every statement it prepares sees one consistent state of the database.
    ///
    /// This method replaces any SQLite authorizer that the application installed on the
    /// connection, and does not restore that authorizer when it returns.
    ///
    /// # Errors
    ///
    /// Returns the error that `f` returns, if any. Returns an error converted from
    /// [`rusqlite::Error`] if the wallet's public views cannot be compiled (for example,
    /// because the database has not been migrated), or if SQLite refuses the authorizer or
    /// the transaction.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let labels = db_data.with_extension_reader(|reader| {
    ///     let mut stmt = reader.prepare("SELECT label FROM ext_myapp_accounts")?;
    ///     let labels = stmt
    ///         .query_map([], |row| row.get::<_, String>(0))?
    ///         .collect::<Result<Vec<_>, _>>()?;
    ///     Ok::<_, rusqlite::Error>(labels)
    /// })?;
    /// ```
    pub fn with_extension_reader<F, A, E: From<rusqlite::Error>>(&mut self, f: F) -> Result<A, E>
    where
        F: FnOnce(&ExtensionReader<'_>) -> Result<A, E>,
    {
        let conn = self.conn.borrow_mut();
        let view_reads = public_view_reads(conn)?;
        let guard = AuthorizerGuard::install(conn, extension_reader_authorizer(view_reads))?;
        let tx = guard
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let reader = ExtensionReader { conn: &tx };
        // SQLite can compile a statement again when the statement runs, so the restriction
        // stays in force until `f` returns. The policy denies `ROLLBACK`, so the restriction
        // ends before the transaction does.
        let restriction = Restriction::impose(&guard.restricted);
        let result = f(&reader)?;
        drop(restriction);
        // Nothing to commit: the transaction exists only to give the reads one snapshot.
        tx.rollback()?;
        Ok(result)
    }

    /// Attempts to construct a witness for each note belonging to the wallet that is believed by
    /// the wallet to currently be spendable, and returns a vector of the ranges that must be
    /// rescanned in order to correct missing witness data.
    ///
    /// This method is intended for repairing wallets that broke due to bugs in `shardtree`.
    pub fn check_witnesses(&mut self) -> Result<Vec<Range<BlockHeight>>, SqliteClientError>
    where
        P: consensus::Parameters,
    {
        self.transactionally(|wdb| {
            if let Some(anchor_height) = chain_tip_height(wdb.conn.0)? {
                wallet::commitment_tree::check_witnesses(wdb.conn.0, &wdb.params, anchor_height)
            } else {
                Ok(vec![])
            }
        })
    }

    /// Updates the scan queue by inserting scan ranges for the given range of block heights, with
    /// the specified scanning priority.
    pub fn queue_rescans(
        &mut self,
        rescan_ranges: NonEmpty<Range<BlockHeight>>,
        priority: ScanPriority,
    ) -> Result<(), SqliteClientError> {
        let query_range = rescan_ranges
            .iter()
            .fold(None, |acc: Option<Range<BlockHeight>>, scan_range| {
                if let Some(range) = acc {
                    Some(min(range.start, scan_range.start)..max(range.end, scan_range.end))
                } else {
                    Some(scan_range.clone())
                }
            })
            .expect("rescan_ranges is nonempty");

        self.transactionally::<_, _, SqliteClientError>(|wdb| {
            replace_queue_entries(
                wdb.conn.0,
                &query_range,
                rescan_ranges
                    .into_iter()
                    .map(|r| ScanRange::from_parts(r, priority)),
                true,
            )
        })?;

        Ok(())
    }
}

#[cfg(feature = "transparent-inputs")]
impl<C: BorrowMut<rusqlite::Connection>, P, CL: Clock, R: rand::Rng> WalletDb<C, P, CL, R> {
    /// For each ephemeral address in the wallet, ensure that the transaction data request queue
    /// contains a request for the wallet to check for UTXOs belonging to that address at some time
    /// during the next 24-hour period.
    ///
    /// We use randomized scheduling of ephemeral address checks to ensure that a
    /// lightwalletd-compromising adversary cannot use temporal clustering to determine what
    /// ephemeral addresses belong to a given wallet.
    pub fn schedule_ephemeral_address_checks(&mut self) -> Result<(), SqliteClientError> {
        self.borrow_mut().transactionally(|wdb| {
            schedule_ephemeral_address_checks(wdb.conn.0, wdb.clock, &mut wdb.rng)
        })
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> InputSource
    for WalletDb<C, P, CL, R>
{
    type Error = SqliteClientError;
    type NoteRef = ReceivedNoteId;
    type AccountId = AccountUuid;

    fn get_spendable_note(
        &self,
        txid: &TxId,
        protocol: ShieldedPool,
        index: u32,
        target_height: TargetHeight,
        lock_filter: LockFilter<'_>,
    ) -> Result<Option<ReceivedNote<Self::NoteRef, Note>>, Self::Error> {
        match protocol {
            ShieldedPool::Sapling => wallet::sapling::get_spendable_sapling_note(
                self.conn.borrow(),
                &self.params,
                txid,
                index,
                target_height,
                lock_filter,
            )
            .map(|opt| opt.map(|n| n.map_note(Note::Sapling))),
            ShieldedPool::Orchard => {
                #[cfg(feature = "orchard")]
                return wallet::orchard::get_spendable_orchard_note(
                    self.conn.borrow(),
                    &self.params,
                    txid,
                    index,
                    target_height,
                    lock_filter,
                )
                .map(|opt| {
                    opt.map(|n| {
                        n.map_note(|note| Note::Orchard {
                            note,
                            pool: ::orchard::ValuePool::Orchard,
                        })
                    })
                });

                #[cfg(not(feature = "orchard"))]
                return Err(SqliteClientError::UnsupportedPoolType(PoolType::ORCHARD));
            }
            ShieldedPool::Ironwood => {
                #[cfg(feature = "orchard")]
                return wallet::orchard::get_spendable_ironwood_note(
                    self.conn.borrow(),
                    &self.params,
                    txid,
                    index,
                    target_height,
                    lock_filter,
                )
                .map(|opt| {
                    opt.map(|n| {
                        n.map_note(|note| Note::Orchard {
                            note,
                            pool: ::orchard::ValuePool::Ironwood,
                        })
                    })
                });

                #[cfg(not(feature = "orchard"))]
                return Err(SqliteClientError::UnsupportedPoolType(PoolType::IRONWOOD));
            }
        }
    }

    fn anchor_computable(
        &self,
        protocol: ShieldedPool,
        height: BlockHeight,
    ) -> Result<bool, Self::Error> {
        wallet::anchor_computable(self.conn.borrow(), protocol, height)
    }

    fn select_spendable_notes(
        &self,
        account: Self::AccountId,
        target_value: TargetValue,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<ReceivedNotes<Self::NoteRef>, Self::Error> {
        Ok(ReceivedNotes::new(
            if sources.contains(&ShieldedPool::Sapling) {
                wallet::sapling::select_spendable_sapling_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_value,
                    target_height,
                    confirmations_policy,
                    exclude,
                    lock_filter,
                )?
            } else {
                vec![]
            },
            #[cfg(feature = "orchard")]
            if sources.contains(&ShieldedPool::Orchard) {
                wallet::orchard::select_spendable_orchard_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_value,
                    target_height,
                    confirmations_policy,
                    exclude,
                    lock_filter,
                )?
            } else {
                vec![]
            },
            #[cfg(feature = "orchard")]
            if sources.contains(&ShieldedPool::Ironwood) {
                wallet::orchard::select_spendable_ironwood_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_value,
                    target_height,
                    confirmations_policy,
                    exclude,
                    lock_filter,
                )?
            } else {
                vec![]
            },
        ))
    }

    fn select_single_spendable_note(
        &self,
        account: Self::AccountId,
        value: Zatoshis,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<ReceivedNotes<Self::NoteRef>, Self::Error> {
        // Pools are tried in the caller's preference order; the first pool holding a covering
        // note supplies it.
        for pool in sources {
            match pool {
                ShieldedPool::Sapling => {
                    if let Some(note) = wallet::sapling::select_single_spendable_sapling_note(
                        self.conn.borrow(),
                        &self.params,
                        account,
                        value,
                        target_height,
                        confirmations_policy,
                        exclude,
                        lock_filter,
                    )? {
                        return Ok(ReceivedNotes::new(
                            vec![note],
                            #[cfg(feature = "orchard")]
                            vec![],
                            #[cfg(feature = "orchard")]
                            vec![],
                        ));
                    }
                }
                #[cfg(feature = "orchard")]
                ShieldedPool::Orchard => {
                    if let Some(note) = wallet::orchard::select_single_spendable_orchard_note(
                        self.conn.borrow(),
                        &self.params,
                        account,
                        value,
                        target_height,
                        confirmations_policy,
                        exclude,
                        lock_filter,
                    )? {
                        return Ok(ReceivedNotes::new(vec![], vec![note], vec![]));
                    }
                }
                #[cfg(feature = "orchard")]
                ShieldedPool::Ironwood => {
                    if let Some(note) = wallet::orchard::select_single_spendable_ironwood_note(
                        self.conn.borrow(),
                        &self.params,
                        account,
                        value,
                        target_height,
                        confirmations_policy,
                        exclude,
                        lock_filter,
                    )? {
                        return Ok(ReceivedNotes::new(vec![], vec![], vec![note]));
                    }
                }
                #[cfg(not(feature = "orchard"))]
                ShieldedPool::Orchard | ShieldedPool::Ironwood => {}
            }
        }
        Ok(ReceivedNotes::empty())
    }

    fn select_unspent_notes(
        &self,
        account: Self::AccountId,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<ReceivedNotes<Self::NoteRef>, Self::Error> {
        Ok(ReceivedNotes::new(
            if sources.contains(&ShieldedPool::Sapling) {
                wallet::common::select_unspent_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_height,
                    ConfirmationsPolicy::MIN,
                    exclude,
                    ShieldedPool::Sapling,
                    wallet::sapling::to_received_note,
                    wallet::common::NoteRequest::Unspent,
                    lock_filter,
                )?
            } else {
                vec![]
            },
            #[cfg(feature = "orchard")]
            if sources.contains(&ShieldedPool::Orchard) {
                wallet::common::select_unspent_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_height,
                    ConfirmationsPolicy::MIN,
                    exclude,
                    ShieldedPool::Orchard,
                    wallet::orchard::to_received_note,
                    wallet::common::NoteRequest::Unspent,
                    lock_filter,
                )?
            } else {
                vec![]
            },
            #[cfg(feature = "orchard")]
            if sources.contains(&ShieldedPool::Ironwood) {
                wallet::common::select_unspent_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_height,
                    ConfirmationsPolicy::MIN,
                    exclude,
                    ShieldedPool::Ironwood,
                    wallet::orchard::to_received_note,
                    wallet::common::NoteRequest::Unspent,
                    lock_filter,
                )?
            } else {
                vec![]
            },
        ))
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_unspent_transparent_output(
        &self,
        outpoint: &OutPoint,
        target_height: TargetHeight,
    ) -> Result<Option<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent::get_wallet_transparent_output(
            self.conn.borrow(),
            &self.params,
            outpoint,
            Some(target_height),
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_spendable_transparent_outputs(
        &self,
        address: &TransparentReceiver,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        spend_purpose: SpendPurpose,
        output_filter: CoinbaseFilter,
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent::get_spendable_transparent_outputs_for_addresses(
            self.conn.borrow(),
            &self.params,
            std::slice::from_ref(address),
            target_height,
            confirmations_policy,
            spend_purpose,
            output_filter,
            lock_filter,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_spendable_transparent_outputs_for_addresses(
        &self,
        addresses: &[TransparentReceiver],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        spend_purpose: SpendPurpose,
        output_filter: CoinbaseFilter,
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent::get_spendable_transparent_outputs_for_addresses(
            self.conn.borrow(),
            &self.params,
            addresses,
            target_height,
            confirmations_policy,
            spend_purpose,
            output_filter,
            lock_filter,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_immature_coinbase_outputs_for_addresses(
        &self,
        addresses: &[TransparentReceiver],
        target_height: TargetHeight,
        output_filter: CoinbaseFilter,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent::get_immature_coinbase_outputs_for_addresses(
            self.conn.borrow(),
            &self.params,
            addresses,
            target_height,
            output_filter,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn select_spendable_transparent_outputs(
        &self,
        account: Self::AccountId,
        target_height: TargetHeight,
        tx_version: zcash_primitives::transaction::TxVersion,
        confirmations_policy: ConfirmationsPolicy,
        output_filter: CoinbaseFilter,
        address_allow_list: Option<&[TransparentReceiver]>,
        target_value: TargetValue,
        max_inputs: usize,
        fee_rule: &StandardFeeRule,
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent::select_spendable_transparent_outputs(
            self.conn.borrow(),
            &self.params,
            account,
            target_height,
            tx_version,
            confirmations_policy,
            output_filter,
            address_allow_list,
            target_value,
            wallet::transparent::GatherLimit::Count(max_inputs),
            &std::collections::BTreeSet::new(),
            fee_rule,
            lock_filter,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn select_spendable_pq_outputs(
        &self,
        account: Self::AccountId,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        output_filter: CoinbaseFilter,
        receivers: Option<&[TransparentReceiver]>,
        exclude: &std::collections::BTreeSet<OutPoint>,
        target_value: TargetValue,
        max_input_bytes: usize,
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent::select_spendable_transparent_outputs(
            self.conn.borrow(),
            &self.params,
            account,
            target_height,
            zcash_primitives::transaction::TxVersion::V7,
            confirmations_policy,
            output_filter,
            receivers,
            target_value,
            wallet::transparent::GatherLimit::PqBytes(max_input_bytes),
            exclude,
            &StandardFeeRule::Zip317,
            lock_filter,
        )
    }

    fn get_change_receivers(
        &self,
        account: Self::AccountId,
    ) -> Result<ChangeReceivers, Self::Error> {
        wallet::get_change_receivers(self.conn.borrow(), &self.params, account)
    }

    /// Returns metadata for the spendable notes in the wallet.
    fn get_account_metadata(
        &self,
        account_id: Self::AccountId,
        selector: &NoteFilter,
        target_height: TargetHeight,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<AccountMeta, Self::Error> {
        let sapling_pool_meta = unspent_notes_meta(
            self.conn.borrow(),
            &self.params,
            ShieldedPool::Sapling,
            target_height,
            account_id,
            selector,
            exclude,
            lock_filter,
        )?;

        #[cfg(feature = "orchard")]
        let orchard_pool_meta = unspent_notes_meta(
            self.conn.borrow(),
            &self.params,
            ShieldedPool::Orchard,
            target_height,
            account_id,
            selector,
            exclude,
            lock_filter,
        )?;
        #[cfg(not(feature = "orchard"))]
        let orchard_pool_meta = None;

        #[cfg(feature = "orchard")]
        let ironwood_pool_meta = unspent_notes_meta(
            self.conn.borrow(),
            &self.params,
            ShieldedPool::Ironwood,
            target_height,
            account_id,
            selector,
            exclude,
            lock_filter,
        )?;
        #[cfg(not(feature = "orchard"))]
        let ironwood_pool_meta = None;

        Ok(AccountMeta::new(
            sapling_pool_meta,
            orchard_pool_meta,
            ironwood_pool_meta,
            self.get_change_receivers(account_id)?,
        ))
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters + zip315::Parameters, CL, R>
    WalletRead for WalletDb<C, P, CL, R>
{
    type Error = SqliteClientError;
    type AccountId = AccountUuid;
    type Account = wallet::Account;

    /// Returns a vector with the IDs of all accounts known to this wallet, in the order in which
    /// the accounts were created.
    fn get_account_ids(&self) -> Result<Vec<Self::AccountId>, Self::Error> {
        Ok(wallet::get_account_ids(self.conn.borrow())?)
    }

    fn get_account(
        &self,
        account_id: Self::AccountId,
    ) -> Result<Option<Self::Account>, Self::Error> {
        wallet::get_account(self.conn.borrow(), &self.params, account_id)
    }

    fn get_derived_account(
        &self,
        derivation: &Zip32Derivation,
    ) -> Result<Option<Self::Account>, Self::Error> {
        wallet::get_derived_account(
            self.conn.borrow(),
            &self.params,
            derivation.seed_fingerprint(),
            derivation.account_index(),
            #[cfg(feature = "zcashd-compat")]
            derivation.legacy_address_index(),
        )
    }

    fn validate_seed(
        &self,
        account_id: Self::AccountId,
        seed: &SecretVec<u8>,
    ) -> Result<bool, Self::Error> {
        if let Some(account) = self.get_account(account_id)? {
            if let AccountSource::Derived { derivation, .. } = account.source() {
                wallet::seed_matches_derived_account(
                    &self.params,
                    seed,
                    derivation.seed_fingerprint(),
                    derivation.account_index(),
                    &account.uivk(),
                )
            } else {
                Err(SqliteClientError::UnknownZip32Derivation)
            }
        } else {
            // Missing account is documented to return false.
            Ok(false)
        }
    }

    fn seed_relevance_to_derived_accounts(
        &self,
        seed: &SecretVec<u8>,
    ) -> Result<SeedRelevance<Self::AccountId>, Self::Error> {
        let mut has_accounts = false;
        let mut has_derived = false;
        let mut relevant_account_ids = vec![];

        for account_id in self.get_account_ids()? {
            has_accounts = true;
            let account = self.get_account(account_id)?.expect("account ID exists");

            // If the account is imported, the seed _might_ be relevant, but the only
            // way we could determine that is by brute-forcing the ZIP 32 account
            // index space, which we're not going to do. The method name indicates to
            // the caller that we only check derived accounts.
            if let AccountSource::Derived { derivation, .. } = account.source() {
                has_derived = true;

                if wallet::seed_matches_derived_account(
                    &self.params,
                    seed,
                    derivation.seed_fingerprint(),
                    derivation.account_index(),
                    &account.uivk(),
                )? {
                    // The seed is relevant to this account.
                    relevant_account_ids.push(account_id);
                }
            }
        }

        Ok(
            if let Some(account_ids) = NonEmpty::from_vec(relevant_account_ids) {
                SeedRelevance::Relevant { account_ids }
            } else if has_derived {
                SeedRelevance::NotRelevant
            } else if has_accounts {
                SeedRelevance::NoDerivedAccounts
            } else {
                SeedRelevance::NoAccounts
            },
        )
    }

    fn get_account_for_ufvk(
        &self,
        ufvk: &UnifiedFullViewingKey,
    ) -> Result<Option<Self::Account>, Self::Error> {
        wallet::get_account_for_ufvk(self.conn.borrow(), &self.params, ufvk)
    }

    #[cfg(feature = "zip-48")]
    fn get_zip48_full_viewing_key(
        &self,
        account: Self::AccountId,
    ) -> Result<Option<zip48::FullViewingKey>, Self::Error> {
        wallet::zip48::get_full_viewing_key(self.conn.borrow(), &self.params, account)
    }

    #[cfg(feature = "zip-48")]
    fn get_zip48_cosigner(
        &self,
        account: Self::AccountId,
    ) -> Result<Option<Zip48Cosigner>, Self::Error> {
        wallet::zip48::get_cosigner(self.conn.borrow(), &self.params, account)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_account_threshold_policy(
        &self,
        account: Self::AccountId,
    ) -> Result<Option<WalletPolicy>, Self::Error> {
        wallet::transparent::threshold_policy::get_policy(self.conn.borrow(), &self.params, account)
    }

    fn list_addresses(&self, account: Self::AccountId) -> Result<Vec<AddressInfo>, Self::Error> {
        wallet::list_addresses(self.conn.borrow(), &self.params, account)
    }

    /// Implements this method with a single SQL query, avoiding the O(accounts × addresses)
    /// scan that delegating to
    /// [`zcash_client_backend::data_api::defaults::find_account_for_address`] would require.
    /// See [`zcash_client_backend::data_api::WalletRead::find_account_for_address`] for the
    /// semantics.
    fn find_account_for_address<Q: consensus::Parameters>(
        &self,
        params: &Q,
        address: &zcash_keys::address::Address,
    ) -> Result<Option<Self::AccountId>, FindAccountForAddressError<Self::Error>> {
        wallet::find_account_for_address(self.conn.borrow(), params, address)
    }

    fn get_last_generated_address_matching(
        &self,
        account: Self::AccountId,
        request: UnifiedAddressRequest,
    ) -> Result<Option<UnifiedAddress>, Self::Error> {
        wallet::get_last_generated_address_matching(
            self.conn.borrow(),
            &self.params,
            account,
            request,
        )
        .map(|res| res.map(|(addr, _)| addr))
    }

    fn get_default_address(
        &self,
        account: Self::AccountId,
        height: BlockHeight,
    ) -> Result<Option<Address>, Self::Error> {
        wallet::get_default_address(self.conn.borrow(), &self.params, account, height)
    }

    fn get_last_generated_address(
        &self,
        account: Self::AccountId,
        height: BlockHeight,
    ) -> Result<Option<Address>, Self::Error> {
        wallet::get_last_generated_address(self.conn.borrow(), &self.params, account, height)
    }

    fn get_account_birthday(&self, account: Self::AccountId) -> Result<BlockHeight, Self::Error> {
        wallet::account_birthday(self.conn.borrow(), account)
    }

    fn get_wallet_birthday(&self) -> Result<Option<BlockHeight>, Self::Error> {
        wallet::wallet_birthday(self.conn.borrow()).map_err(SqliteClientError::from)
    }

    fn get_wallet_recover_until(&self) -> Result<Option<BlockHeight>, Self::Error> {
        wallet::wallet_recover_until(self.conn.borrow()).map_err(SqliteClientError::from)
    }

    fn get_wallet_summary(
        &self,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<Option<WalletSummary<Self::AccountId>>, Self::Error> {
        // This will return a runtime error if we call `get_wallet_summary` from two
        // threads at the same time, as transactions cannot nest.
        wallet::get_wallet_summary(
            &self.conn.borrow().unchecked_transaction()?,
            &self.params,
            confirmations_policy,
            &SubtreeProgressEstimator,
        )
    }

    fn chain_height(&self) -> Result<Option<BlockHeight>, Self::Error> {
        wallet::chain_tip_height(self.conn.borrow()).map_err(SqliteClientError::from)
    }

    fn anchor_retention_interval(&self) -> AnchorRetentionInterval {
        self.anchor_retention_interval
    }

    fn get_block_hash(&self, block_height: BlockHeight) -> Result<Option<BlockHash>, Self::Error> {
        wallet::get_block_hash(self.conn.borrow(), block_height).map_err(SqliteClientError::from)
    }

    fn block_metadata(&self, height: BlockHeight) -> Result<Option<BlockMetadata>, Self::Error> {
        wallet::block_metadata(self.conn.borrow(), &self.params, height)
    }

    fn block_fully_scanned(&self) -> Result<Option<BlockMetadata>, Self::Error> {
        wallet::block_fully_scanned(self.conn.borrow(), &self.params)
    }

    fn get_max_height_hash(&self) -> Result<Option<(BlockHeight, BlockHash)>, Self::Error> {
        wallet::get_max_height_hash(self.conn.borrow()).map_err(SqliteClientError::from)
    }

    fn block_max_scanned(&self) -> Result<Option<BlockMetadata>, Self::Error> {
        wallet::block_max_scanned(self.conn.borrow(), &self.params)
    }

    fn suggest_scan_ranges(&self) -> Result<Vec<ScanRange>, Self::Error> {
        wallet::scanning::suggest_scan_ranges(self.conn.borrow(), ScanPriority::Historic)
    }

    fn get_target_and_anchor_heights(
        &self,
        min_confirmations: NonZeroU32,
    ) -> Result<Option<(TargetHeight, BlockHeight)>, Self::Error> {
        wallet::get_target_and_anchor_heights(self.conn.borrow(), min_confirmations)
    }

    fn get_tx_height(&self, txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
        wallet::get_tx_height(self.conn.borrow(), txid)
    }

    fn get_unified_full_viewing_keys(
        &self,
    ) -> Result<HashMap<Self::AccountId, UnifiedFullViewingKey>, Self::Error> {
        wallet::get_unified_full_viewing_keys(self.conn.borrow(), &self.params)
    }

    fn get_memo(&self, note_id: NoteId) -> Result<Option<Memo>, Self::Error> {
        let sent_memo = wallet::get_sent_memo(self.conn.borrow(), note_id)?;
        if sent_memo.is_some() {
            Ok(sent_memo)
        } else {
            wallet::get_received_memo(self.conn.borrow(), note_id)
        }
    }

    fn get_transaction(&self, txid: TxId) -> Result<Option<Transaction>, Self::Error> {
        wallet::get_transaction(self.conn.borrow(), &self.params, txid)
            .map(|res| res.map(|(_, tx)| tx))
    }

    fn get_sapling_nullifiers(
        &self,
        query: NullifierQuery,
    ) -> Result<Vec<(Self::AccountId, sapling::Nullifier)>, Self::Error> {
        wallet::sapling::get_sapling_nullifiers(self.conn.borrow(), query)
    }

    #[cfg(feature = "orchard")]
    fn get_orchard_nullifiers(
        &self,
        query: NullifierQuery,
    ) -> Result<Vec<(Self::AccountId, orchard::note::Nullifier)>, Self::Error> {
        wallet::orchard::get_orchard_nullifiers(self.conn.borrow(), query)
    }

    #[cfg(feature = "orchard")]
    fn get_ironwood_nullifiers(
        &self,
        query: NullifierQuery,
    ) -> Result<Vec<(Self::AccountId, orchard::note::Nullifier)>, Self::Error> {
        wallet::orchard::get_ironwood_nullifiers(self.conn.borrow(), query)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_unspent_transparent_outpoints(
        &self,
    ) -> Result<HashMap<OutPoint, Self::AccountId>, Self::Error> {
        wallet::transparent::get_unspent_outpoints(self.conn.borrow())
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_receiver_accounts(
        &self,
    ) -> Result<
        HashMap<TransparentReceiver, (Self::AccountId, Option<TransparentKeyScope>)>,
        Self::Error,
    > {
        Ok(
            wallet::transparent::get_receiver_accounts(self.conn.borrow(), &self.params)?
                .into_iter()
                .map(|(address, owner)| (address.into(), owner))
                .collect(),
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_receivers(
        &self,
        account: Self::AccountId,
        include_change: bool,
        include_standalone: bool,
    ) -> Result<HashMap<TransparentReceiver, TransparentAddressMetadata>, Self::Error> {
        let key_scopes = Some(KeyScope::EXTERNAL)
            .into_iter()
            .chain(include_change.then_some(KeyScope::INTERNAL))
            .chain(
                (include_standalone && cfg!(feature = "transparent-key-import"))
                    .then_some(KeyScope::Foreign),
            )
            .collect::<Vec<_>>();

        let legacy_receivers = wallet::transparent::get_transparent_receivers(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            account,
            &key_scopes[..],
            None,
            false,
        )?;
        // The wallet stores post-quantum P2SH receivers only in the external key scope, so the
        // result holds them whatever the values of `include_change` and `include_standalone`.
        let pq_receivers = wallet::transparent::pq::watched_receivers(
            self.conn.borrow(),
            wallet::get_account_ref(self.conn.borrow(), account)?,
            self.gap_limits.pq_external(),
        )?;

        Ok(legacy_receivers
            .into_iter()
            .map(|(address, metadata)| (address.into(), metadata))
            .chain(
                pq_receivers
                    .into_iter()
                    .map(|(receiver, metadata)| (receiver.into(), metadata)),
            )
            .collect())
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_pq_receiver_for_index(
        &self,
        account: Self::AccountId,
        index: PqKeyIndex,
    ) -> Result<Option<Zip273Receiver>, Self::Error> {
        wallet::transparent::pq::receiver_for_index(self.conn.borrow(), account, index)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_pq_spending_key_origins(
        &self,
        account: Self::AccountId,
    ) -> Result<Vec<(bonsai::PublicKey, zip273::KeyOrigin)>, Self::Error> {
        wallet::transparent::pq::spending_key_origins(
            self.conn.borrow(),
            self.params.network_type(),
            account,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_ephemeral_transparent_receivers(
        &self,
        account: Self::AccountId,
        exposure_depth: u32,
        exclude_used: bool,
    ) -> Result<HashMap<TransparentAddress, TransparentAddressMetadata>, Self::Error> {
        wallet::transparent::get_transparent_receivers(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            account,
            &[KeyScope::Ephemeral],
            Some(exposure_depth),
            exclude_used,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_balances(
        &self,
        account: Self::AccountId,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<TransparentBalances, Self::Error> {
        wallet::transparent::get_transparent_balances(
            self.conn.borrow(),
            &self.params,
            account,
            target_height,
            confirmations_policy,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_address_metadata(
        &self,
        account: Self::AccountId,
        address: &TransparentReceiver,
    ) -> Result<Option<TransparentAddressMetadata>, Self::Error> {
        match address {
            TransparentReceiver::Legacy(address) => {
                wallet::transparent::get_transparent_address_metadata(
                    self.conn.borrow(),
                    &self.params,
                    &self.gap_limits,
                    account,
                    address,
                )
            }
            TransparentReceiver::Zip273(receiver) => wallet::transparent::pq::address_metadata(
                self.conn.borrow(),
                account,
                receiver,
                self.gap_limits.pq_external(),
            ),
        }
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_addresses_metadata(
        &self,
        account: Self::AccountId,
        addresses: &[TransparentReceiver],
    ) -> Result<Vec<Option<TransparentAddressMetadata>>, Self::Error> {
        let legacy = addresses
            .iter()
            .filter_map(|addr| addr.legacy().copied())
            .collect::<Vec<_>>();
        let legacy_metadata = wallet::transparent::get_transparent_addresses_metadata(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            account,
            &legacy,
        )?;
        let mut legacy_metadata = legacy_metadata.into_iter();
        addresses
            .iter()
            .map(|addr| match addr {
                TransparentReceiver::Legacy(_) => Ok(legacy_metadata.next().flatten()),
                TransparentReceiver::Zip273(_) => {
                    self.get_transparent_address_metadata(account, addr)
                }
            })
            .collect()
    }

    #[cfg(feature = "zip-48")]
    fn recognize_internal_addresses(
        &self,
        account: Self::AccountId,
        addresses: &[TransparentAddress],
    ) -> Result<Vec<Option<NonHardenedChildIndex>>, Self::Error> {
        let account_ref = wallet::get_account_ref(self.conn.borrow(), account)?;
        Ok(wallet::transparent::recognize_internal_addresses(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            account_ref,
            addresses,
        )?
        .into_indices())
    }

    #[cfg(feature = "transparent-inputs")]
    fn utxo_query_height(&self, account: Self::AccountId) -> Result<BlockHeight, Self::Error> {
        let account_ref = wallet::get_account_ref(self.conn.borrow(), account)?;
        wallet::transparent::utxo_query_height(self.conn.borrow(), account_ref, &self.gap_limits)
    }

    #[cfg(feature = "transparent-inputs")]
    fn pq_p2sh_receiver_request(
        &self,
        account_id: Self::AccountId,
    ) -> Result<Option<PqReceiverRequest<Self::AccountId>>, Self::Error> {
        let account_ref = wallet::get_account_ref(self.conn.borrow(), account_id)?;
        Ok(wallet::transparent::pq::receiver_request(
            self.conn.borrow(),
            account_ref,
            self.gap_limits.pq_external(),
        )?
        .map(|indices| PqReceiverRequest::from_parts(account_id, indices)))
    }

    fn transaction_data_requests(&self) -> Result<Vec<TransactionDataRequest>, Self::Error> {
        if let Some(_chain_tip_height) = wallet::chain_tip_height(self.conn.borrow())? {
            let iter =
                wallet::transaction_data_requests(self.conn.borrow(), &self.params)?.into_iter();

            #[cfg(feature = "transparent-inputs")]
            let iter = iter
                .chain(wallet::transparent::transaction_data_requests(
                    self.conn.borrow(),
                    &self.params,
                    _chain_tip_height,
                )?)
                .chain(wallet::transparent::pq::history_requests(
                    self.conn.borrow(),
                    &self.params,
                    _chain_tip_height,
                    self.gap_limits.pq_external(),
                )?);

            Ok(iter.collect())
        } else {
            // If the chain tip height is unknown, we're not in a state where it makes sense to process
            // transaction data requests anyway so we just return the empty vector of requests.
            Ok(vec![])
        }
    }

    fn get_received_outputs(
        &self,
        txid: TxId,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        spend_purpose: SpendPurpose,
    ) -> Result<Vec<ReceivedTransactionOutput>, Self::Error> {
        wallet::get_received_outputs(
            self.conn.borrow(),
            txid,
            target_height,
            confirmations_policy,
            spend_purpose,
        )
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters + zip315::Parameters, CL, R>
    WalletTest for WalletDb<C, P, CL, R>
{
    fn get_tx_history(
        &self,
    ) -> Result<Vec<TransactionSummary<<Self as WalletRead>::AccountId>>, <Self as WalletRead>::Error>
    {
        wallet::testing::get_tx_history(self.conn.borrow())
    }

    fn get_sent_note_ids(
        &self,
        txid: &TxId,
        protocol: ShieldedPool,
    ) -> Result<Vec<NoteId>, <Self as WalletRead>::Error> {
        let mut stmt_sent_notes = self.conn.borrow().prepare(
            "SELECT output_index
             FROM sent_notes
             JOIN transactions ON transactions.id_tx = sent_notes.transaction_id
             WHERE transactions.txid = :txid
             AND sent_notes.output_pool = :pool_code",
        )?;

        let note_ids = stmt_sent_notes
            .query_map(
                named_params! {
                    ":txid": txid.as_ref(),
                    ":pool_code": pool_code(PoolType::Shielded(protocol)),
                },
                |row| Ok(NoteId::new(*txid, protocol, row.get(0)?)),
            )?
            .collect::<Result<_, _>>()?;

        Ok(note_ids)
    }

    fn get_sent_outputs(
        &self,
        txid: &TxId,
    ) -> Result<Vec<OutputOfSentTx>, <Self as WalletRead>::Error> {
        let mut stmt_sent = self.conn.borrow().prepare(
            "SELECT value, to_address,
                    a.cached_transparent_receiver_address, a.transparent_child_index
             FROM sent_notes
             JOIN transactions t ON t.id_tx = sent_notes.transaction_id
             LEFT JOIN transparent_received_outputs tro ON tro.transaction_id = t.id_tx
             LEFT JOIN addresses a ON a.id = tro.address_id AND a.key_scope = :key_scope
             WHERE t.txid = :txid
             ORDER BY value",
        )?;

        let sends = stmt_sent
            .query_map(
                named_params![
                    ":txid": txid.as_ref(),
                    ":key_scope": KeyScope::Ephemeral.encode()
                ],
                |row| {
                    let v = row.get(0)?;
                    let to_address = row.get::<_, Option<String>>(1)?;
                    let ephemeral_address = row.get::<_, Option<String>>(2)?;
                    let address_index = row.get::<_, Option<u32>>(3)?;
                    Ok((v, to_address, ephemeral_address.zip(address_index)))
                },
            )?
            .map(|res| {
                let (amount, external_recipient, _ephemeral_address) = res?;
                Ok::<_, SqliteClientError>(OutputOfSentTx::from_parts(
                    Zatoshis::from_u64(amount)?,
                    external_recipient
                        .map(|s| {
                            Address::decode(&self.params, &s).ok_or_else(|| {
                                SqliteClientError::CorruptedData(format!(
                                    "invalid transparent address: {s}"
                                ))
                            })
                        })
                        .transpose()?,
                    #[cfg(feature = "transparent-inputs")]
                    _ephemeral_address
                        .map(|(addr_str, idx)| {
                            let addr =
                                Address::decode(&self.params, &addr_str).ok_or_else(|| {
                                    SqliteClientError::CorruptedData(format!(
                                        "invalid transparent address: {addr_str}"
                                    ))
                                })?;
                            let i = NonHardenedChildIndex::from_index(idx).ok_or_else(|| {
                                SqliteClientError::CorruptedData(format!(
                                    "invalid non-hardened child index: {idx}"
                                ))
                            })?;

                            Ok::<_, SqliteClientError>((addr, i))
                        })
                        .transpose()?,
                ))
            })
            .collect::<Result<_, _>>()?;

        Ok(sends)
    }

    fn get_checkpoint_history(
        &self,
        protocol: &ShieldedPool,
    ) -> Result<
        Vec<(BlockHeight, Option<incrementalmerkletree::Position>)>,
        <Self as WalletRead>::Error,
    > {
        wallet::testing::get_checkpoint_history(self.conn.borrow(), *protocol)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_output(
        &self,
        outpoint: &OutPoint,
        target_height: Option<TargetHeight>,
    ) -> Result<
        Option<WalletTransparentOutput<<Self as InputSource>::AccountId>>,
        <Self as InputSource>::Error,
    > {
        wallet::transparent::get_wallet_transparent_output(
            self.conn.borrow(),
            &self.params,
            outpoint,
            target_height,
        )
    }

    fn get_notes(
        &self,
        protocol: ShieldedPool,
    ) -> Result<Vec<ReceivedNote<Self::NoteRef, Note>>, <Self as InputSource>::Error> {
        let target_height = wallet::mempool_height(self.conn.borrow())?
            .ok_or(SqliteClientError::ChainHeightUnknown)?;

        let TableConstants {
            table_prefix,
            output_index_col,
            ..
        } = wallet::common::table_constants::<<Self as InputSource>::Error>(protocol)?;
        let mut stmt_received_notes = self.conn.borrow().prepare(&format!(
            "SELECT txid, {output_index_col}
             FROM {table_prefix}_received_notes rn
             INNER JOIN transactions ON transactions.id_tx = rn.transaction_id
             WHERE transactions.block IS NOT NULL
             AND recipient_key_scope IS NOT NULL
             AND nf IS NOT NULL
             AND commitment_tree_position IS NOT NULL"
        ))?;

        let result = stmt_received_notes
            .query_map([], |row| {
                let txid: [u8; 32] = row.get("txid")?;
                let output_index: u32 = row.get(output_index_col)?;
                // The test accessor inspects wallet contents irrespective of lock state.
                let lock_filter = LockFilter::Unfiltered;
                let note = self
                    .get_spendable_note(
                        &TxId::from_bytes(txid),
                        protocol,
                        output_index,
                        target_height,
                        lock_filter,
                    )
                    .unwrap()
                    .unwrap();
                Ok(note)
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(result)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_known_ephemeral_addresses(
        &self,
        account: <Self as WalletRead>::AccountId,
        index_range: Option<Range<NonHardenedChildIndex>>,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        let account_id = wallet::get_account_ref(self.conn.borrow(), account)?;
        wallet::transparent::ephemeral::get_known_ephemeral_addresses(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            account_id,
            index_range,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn find_account_for_ephemeral_address(
        &self,
        address: &TransparentAddress,
    ) -> Result<Option<<Self as WalletRead>::AccountId>, <Self as WalletRead>::Error> {
        wallet::transparent::ephemeral::find_account_for_ephemeral_address_str(
            self.conn.borrow(),
            &address.encode(&self.params),
        )
    }
}

impl<C, P, CL, R> OutputLockStore for WalletDb<C, P, CL, R>
where
    C: BorrowMut<rusqlite::Connection>,
    P: consensus::Parameters,
    CL: Clock,
    R: Rng,
{
    type Error = SqliteClientError;
    type AccountId = AccountUuid;

    fn lock_outputs(
        &mut self,
        outputs: &[OutputRef],
        owner: LockOwner,
        lock_expiry_height: BlockHeight,
    ) -> Result<usize, LockError<Self::Error>> {
        Ok(self.transactionally(|wdb| {
            wallet::locking::lock_outputs(wdb.conn.0, outputs, owner, lock_expiry_height)
        })?)
    }

    fn unlock_output(&mut self, output: &OutputRef, owner: LockOwner) -> Result<bool, Self::Error> {
        self.transactionally(|wdb| wallet::locking::unlock_output(wdb.conn.0, output, owner))
    }

    fn clear_locked_outputs(&mut self, account: Self::AccountId) -> Result<usize, Self::Error> {
        self.transactionally(|wdb| wallet::locking::clear_locked_outputs(wdb.conn.0, account))
    }

    fn get_locked_outputs(&self, account: Self::AccountId) -> Result<Vec<OutputRef>, Self::Error> {
        wallet::locking::get_locked_outputs(self.conn.borrow(), account)
    }
}

impl<
    C: BorrowMut<rusqlite::Connection>,
    P: consensus::Parameters + zip315::Parameters,
    CL: Clock,
    R: Rng,
> WalletWrite for WalletDb<C, P, CL, R>
{
    type UtxoRef = UtxoId;

    fn create_account(
        &mut self,
        account_name: &str,
        seed: &SecretVec<u8>,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(<Self as WalletRead>::AccountId, UnifiedSpendingKey), <Self as WalletRead>::Error>
    {
        self.borrow_mut()
            .transactionally(|wdb| wdb.create_account(account_name, seed, birthday, key_source))
    }

    fn import_account_hd(
        &mut self,
        account_name: &str,
        seed: &SecretVec<u8>,
        account_index: zip32::AccountId,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(Self::Account, UnifiedSpendingKey), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| {
            wdb.import_account_hd(account_name, seed, account_index, birthday, key_source)
        })
    }

    fn import_account_ufvk(
        &mut self,
        account_name: &str,
        ufvk: &UnifiedFullViewingKey,
        birthday: &AccountBirthday,
        purpose: AccountPurpose,
        key_source: Option<&str>,
    ) -> Result<Self::Account, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| {
            wdb.import_account_ufvk(account_name, ufvk, birthday, purpose, key_source)
        })
    }

    #[cfg(feature = "zip-48")]
    fn import_account_zip48(
        &mut self,
        account_name: &str,
        fvk: &zip48::FullViewingKey,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
        cosigner: Option<&Zip48Cosigner>,
    ) -> Result<Self::Account, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| {
            wdb.import_account_zip48(account_name, fvk, birthday, key_source, cosigner)
        })
    }

    #[cfg(feature = "transparent-inputs")]
    fn import_account_threshold_policy(
        &mut self,
        account_name: &str,
        policy: &WalletPolicy,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<Self::Account, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| {
            wdb.import_account_threshold_policy(account_name, policy, birthday, key_source)
        })
    }

    #[cfg(feature = "transparent-inputs")]
    fn extend_account_threshold_policy(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        policy: &WalletPolicy,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.extend_account_threshold_policy(account, policy))
    }

    fn delete_account(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.delete_account(account_uuid))
    }

    fn set_account_name(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
        name: &str,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.set_account_name(account_uuid, name))
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_address(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        address: TransparentAddress,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.import_standalone_transparent_address(account, address))
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkey(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        pubkey: secp256k1::PublicKey,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.import_standalone_transparent_pubkey(account, pubkey))
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkeys(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        pubkeys: &[secp256k1::PublicKey],
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.import_standalone_transparent_pubkeys(account, pubkeys))
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_script(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        script: zcash_script::script::Redeem,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.import_standalone_transparent_script(account, script))
    }

    fn get_next_available_address(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
        request: UnifiedAddressRequest,
    ) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.get_next_available_address(account_uuid, request))
    }

    fn get_address_for_index(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        diversifier_index: DiversifierIndex,
        request: UnifiedAddressRequest,
    ) -> Result<Option<UnifiedAddress>, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.get_address_for_index(account, diversifier_index, request))
    }

    fn update_chain_tip(
        &mut self,
        tip_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.update_chain_tip(tip_height))
    }

    fn prune_scan_queue_below(
        &mut self,
        height: BlockHeight,
        retain_with_priority: Option<ScanPriority>,
    ) -> Result<u64, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.prune_scan_queue_below(height, retain_with_priority))
    }

    fn queue_rescan(
        &mut self,
        range: Range<BlockHeight>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.queue_rescan(range))
    }

    fn queue_recovery(
        &mut self,
        pool: ShieldedPool,
        from: BlockHeight,
        to: Option<BlockHeight>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.queue_recovery(pool, from, to))
    }

    #[tracing::instrument(skip_all, fields(height = blocks.first().map(|b| u32::from(b.height())), count = blocks.len()))]
    #[allow(clippy::type_complexity)]
    fn put_blocks(
        &mut self,
        from_state: &ChainState,
        blocks: Vec<ScannedBlock<<Self as WalletRead>::AccountId>>,
    ) -> Result<(), PutBlocksError<<Self as WalletRead>::Error>> {
        self.transactionally(|wdb| {
            wdb.put_blocks(from_state, blocks)
                .map_err(PutBlocksTransactionError::Batch)
        })
        .map_err(PutBlocksTransactionError::into_put_blocks_error)
    }

    fn put_received_transparent_utxo(
        &mut self,
        _output: &WalletTransparentOutput<<Self as WalletRead>::AccountId>,
    ) -> Result<Self::UtxoRef, <Self as WalletRead>::Error> {
        #[cfg(feature = "transparent-inputs")]
        return self.transactionally(|wdb| wdb.put_received_transparent_utxo(_output));

        #[cfg(not(feature = "transparent-inputs"))]
        panic!(
            "The wallet must be compiled with the transparent-inputs feature to use this method."
        );
    }

    fn store_decrypted_tx(
        &mut self,
        d_tx: DecryptedTransaction<Transaction, <Self as WalletRead>::AccountId>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.store_decrypted_tx(d_tx))
    }

    fn set_tx_trust(
        &mut self,
        txid: TxId,
        trusted: bool,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.set_tx_trust(txid, trusted))
    }

    fn store_transactions_to_be_sent(
        &mut self,
        transactions: &[SentTransaction<<Self as WalletRead>::AccountId>],
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.store_transactions_to_be_sent(transactions))
    }

    fn truncate_to_height(
        &mut self,
        max_height: BlockHeight,
    ) -> Result<BlockHeight, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.truncate_to_height(max_height))
    }

    fn truncate_to_chain_state(
        &mut self,
        chain_state: ChainState,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.truncate_to_chain_state(chain_state))
    }

    fn rewind_to_chain_state(
        &mut self,
        chain_state: ChainState,
        reset_account_birthdays: HashSet<<Self as WalletRead>::AccountId>,
    ) -> Result<(), RewindError<<Self as WalletRead>::AccountId, <Self as WalletRead>::Error>> {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| RewindError::DataSource(SqliteClientError::from(e)))?;
        let result = wallet::rewind_to_chain_state(
            &tx,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            &chain_state,
            reset_account_birthdays,
        );
        if result.is_ok() {
            tx.commit()
                .map_err(|e| RewindError::DataSource(SqliteClientError::from(e)))?;
        }
        result
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_ephemeral_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        n: usize,
        expiry: TransactionExpiry,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        self.transactionally(|wdb| wdb.reserve_next_n_ephemeral_addresses(account_id, n, expiry))
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_internal_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        n: usize,
        expiry: TransactionExpiry,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        self.transactionally(|wdb| wdb.reserve_next_n_internal_addresses(account_id, n, expiry))
    }

    #[cfg(feature = "transparent-inputs")]
    fn store_pq_p2sh_receivers(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        start: PqKeyIndex,
        receivers: &[Zip273Receiver],
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.store_pq_p2sh_receivers(account_id, start, receivers))
    }

    #[cfg(feature = "transparent-inputs")]
    fn register_pq_spending_key(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        index: PqKeyIndex,
        public_key: bonsai::PublicKey,
        mode: bonsai::KeyMode,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.register_pq_spending_key(account, index, public_key, mode))
    }

    #[cfg(feature = "zip-48")]
    fn expose_internal_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        addresses: &[TransparentAddress],
        expiry: TransactionExpiry,
    ) -> Result<Vec<Option<NonHardenedChildIndex>>, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.expose_internal_addresses(account_id, addresses, expiry))
    }

    fn set_transaction_status(
        &mut self,
        txid: TxId,
        status: data_api::TransactionStatus,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| WalletWrite::set_transaction_status(wdb, txid, status))
    }

    #[cfg(feature = "transparent-inputs")]
    fn schedule_next_check(
        &mut self,
        address: &TransparentReceiver,
        offset_seconds: u32,
    ) -> Result<Option<SystemTime>, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.schedule_next_check(address, offset_seconds))
    }

    #[cfg(feature = "transparent-inputs")]
    fn mark_transparent_addresses_exposed(
        &mut self,
        exposures: &[(TransparentReceiver, BlockHeight)],
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.mark_transparent_addresses_exposed(exposures))
    }

    #[cfg(feature = "transparent-inputs")]
    fn notify_address_checked(
        &mut self,
        request: TransactionsInvolvingAddress,
        as_of_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.notify_address_checked(request, as_of_height))
    }

    #[cfg(feature = "spend-index")]
    fn notify_output_verified_unspent(
        &mut self,
        outpoint: OutPoint,
        as_of_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.notify_output_verified_unspent(outpoint, as_of_height))
    }
}

/// This impl block is only usable when you already have an [`SqlTransaction`], meaning
/// you are inside a [`WalletDb::transactionally`] block with a lock on the database.
impl<P, CL, R> OutputLockStore for WalletDb<SqlTransaction<'_>, P, CL, R>
where
    P: consensus::Parameters,
    CL: Clock,
    R: Rng,
{
    type Error = SqliteClientError;
    type AccountId = AccountUuid;

    fn lock_outputs(
        &mut self,
        outputs: &[OutputRef],
        owner: LockOwner,
        lock_expiry_height: BlockHeight,
    ) -> Result<usize, LockError<Self::Error>> {
        // This impl operates within an enclosing database transaction, so the
        // all-or-nothing contract of `OutputLockStore::lock_outputs` holds only if a
        // returned error causes the enclosing transaction to be rolled back: on a
        // mid-batch `LockFailure`, locks taken for earlier outputs in the batch
        // remain pending in the transaction. `WalletDb::transactionally` (used by
        // the non-transactional impl above) provides that rollback.
        Ok(wallet::locking::lock_outputs(
            self.conn.0,
            outputs,
            owner,
            lock_expiry_height,
        )?)
    }

    fn unlock_output(&mut self, output: &OutputRef, owner: LockOwner) -> Result<bool, Self::Error> {
        wallet::locking::unlock_output(self.conn.0, output, owner)
    }

    fn clear_locked_outputs(&mut self, account: Self::AccountId) -> Result<usize, Self::Error> {
        wallet::locking::clear_locked_outputs(self.conn.0, account)
    }

    fn get_locked_outputs(&self, account: Self::AccountId) -> Result<Vec<OutputRef>, Self::Error> {
        wallet::locking::get_locked_outputs(self.conn.0, account)
    }
}

impl<P: consensus::Parameters + zip315::Parameters, CL: Clock, R: Rng> WalletWrite
    for WalletDb<SqlTransaction<'_>, P, CL, R>
{
    type UtxoRef = UtxoId;

    fn create_account(
        &mut self,
        account_name: &str,
        seed: &SecretVec<u8>,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(<Self as WalletRead>::AccountId, UnifiedSpendingKey), <Self as WalletRead>::Error>
    {
        let seed_fingerprint =
            SeedFingerprint::from_seed(seed.expose_secret()).ok_or_else(|| {
                SqliteClientError::BadAccountData(
                    "Seed must be between 32 and 252 bytes in length.".to_owned(),
                )
            })?;
        let zip32_account_index = wallet::next_zip32_account_index(self.conn.0, &seed_fingerprint)?;

        let usk =
            UnifiedSpendingKey::from_seed(&self.params, seed.expose_secret(), zip32_account_index)
                .map_err(|_| SqliteClientError::KeyDerivationError(zip32_account_index))?;
        let ufvk = usk.to_unified_full_viewing_key();

        let account = wallet::add_account(
            self.conn.0,
            &self.params,
            account_name,
            &AccountSource::Derived {
                derivation: Zip32Derivation::new(
                    seed_fingerprint,
                    zip32_account_index,
                    #[cfg(feature = "zcashd-compat")]
                    None,
                ),
                key_source: key_source.map(|s| s.to_owned()),
            },
            wallet::ViewingKey::full(ufvk)?,
            birthday,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
        )?;
        #[cfg(feature = "pq-transparent")]
        wallet::transparent::pq::provision_new_account(
            self.conn.0,
            &self.params,
            &self.gap_limits,
            account.internal_id(),
            seed,
            zip32_account_index,
        )?;

        Ok((account.id(), usk))
    }

    fn import_account_hd(
        &mut self,
        account_name: &str,
        seed: &SecretVec<u8>,
        account_index: zip32::AccountId,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(Self::Account, UnifiedSpendingKey), <Self as WalletRead>::Error> {
        let seed_fingerprint =
            SeedFingerprint::from_seed(seed.expose_secret()).ok_or_else(|| {
                SqliteClientError::BadAccountData(
                    "Seed must be between 32 and 252 bytes in length.".to_owned(),
                )
            })?;

        let usk = UnifiedSpendingKey::from_seed(&self.params, seed.expose_secret(), account_index)
            .map_err(|_| SqliteClientError::KeyDerivationError(account_index))?;
        let ufvk = usk.to_unified_full_viewing_key();

        let account = wallet::add_account(
            self.conn.0,
            &self.params,
            account_name,
            &AccountSource::Derived {
                derivation: Zip32Derivation::new(
                    seed_fingerprint,
                    account_index,
                    #[cfg(feature = "zcashd-compat")]
                    None,
                ),
                key_source: key_source.map(|s| s.to_owned()),
            },
            wallet::ViewingKey::full(ufvk)?,
            birthday,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
        )?;
        #[cfg(feature = "pq-transparent")]
        wallet::transparent::pq::provision_new_account(
            self.conn.0,
            &self.params,
            &self.gap_limits,
            account.internal_id(),
            seed,
            account_index,
        )?;

        Ok((account, usk))
    }

    fn import_account_ufvk(
        &mut self,
        account_name: &str,
        ufvk: &UnifiedFullViewingKey,
        birthday: &AccountBirthday,
        purpose: AccountPurpose,
        key_source: Option<&str>,
    ) -> Result<Self::Account, <Self as WalletRead>::Error> {
        wallet::add_account(
            self.conn.0,
            &self.params,
            account_name,
            &AccountSource::Imported {
                purpose,
                key_source: key_source.map(|s| s.to_owned()),
            },
            wallet::ViewingKey::full(ufvk.to_owned())?,
            birthday,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
        )
    }

    #[cfg(feature = "zip-48")]
    fn import_account_zip48(
        &mut self,
        account_name: &str,
        fvk: &zip48::FullViewingKey,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
        cosigner: Option<&Zip48Cosigner>,
    ) -> Result<Self::Account, <Self as WalletRead>::Error> {
        wallet::zip48::import_account(
            self.conn.0,
            &self.params,
            account_name,
            fvk,
            birthday,
            key_source,
            cosigner,
            &self.gap_limits,
        )
    }

    /// When importing inside [`WalletDb::transactionally`], propagate an import error to roll
    /// back the enclosing transaction. If the import fails partway through and the closure
    /// handles the error and returns `Ok`, the rows written before the failure can be
    /// committed.
    #[cfg(feature = "transparent-inputs")]
    fn import_account_threshold_policy(
        &mut self,
        account_name: &str,
        policy: &WalletPolicy,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<Self::Account, <Self as WalletRead>::Error> {
        wallet::transparent::threshold_policy::import_account(
            self.conn.0,
            &self.params,
            account_name,
            policy,
            birthday,
            key_source,
            &self.gap_limits,
        )
    }

    /// When extending inside [`WalletDb::transactionally`], propagate an error to roll back
    /// the enclosing transaction. If the update fails partway through and the closure handles
    /// the error and returns `Ok`, the rows written before the failure can be committed.
    #[cfg(feature = "transparent-inputs")]
    fn extend_account_threshold_policy(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        policy: &WalletPolicy,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::transparent::threshold_policy::extend_account(
            self.conn.0,
            &self.params,
            account,
            policy,
        )
    }

    fn delete_account(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::delete_account(self.conn.0, account_uuid)
    }

    fn set_account_name(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
        name: &str,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::set_account_name(self.conn.0, account_uuid, name)
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_address(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        address: TransparentAddress,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::import_standalone_transparent_address(
            self.conn.0,
            &self.params,
            &self.gap_limits,
            account,
            address,
        )
        .map(|_inserted| ())
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkey(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        pubkey: secp256k1::PublicKey,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::import_standalone_transparent_pubkey(
            self.conn.0,
            &self.params,
            &self.gap_limits,
            account,
            pubkey,
        )
        .map(|_inserted| ())
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkeys(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        pubkeys: &[secp256k1::PublicKey],
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::import_standalone_transparent_pubkeys(
            self.conn.0,
            &self.params,
            &self.gap_limits,
            account,
            pubkeys,
        )
        .map(|_inserted| ())
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_script(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        script: zcash_script::script::Redeem,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::import_standalone_transparent_script(
            self.conn.0,
            &self.params,
            &self.gap_limits,
            account,
            script,
        )
    }

    fn get_next_available_address(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
        request: UnifiedAddressRequest,
    ) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, <Self as WalletRead>::Error> {
        wallet::get_next_available_address(
            self.conn.0,
            &self.params,
            &self.clock,
            account_uuid,
            request,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
        )
    }

    fn get_address_for_index(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        diversifier_index: DiversifierIndex,
        request: UnifiedAddressRequest,
    ) -> Result<Option<UnifiedAddress>, <Self as WalletRead>::Error> {
        if let Some(account) = self.get_account(account)? {
            #[cfg(feature = "transparent-inputs")]
            wallet::transparent::threshold_policy::check_issuance(self.conn.0, &account)?;

            match account.uivk().address(diversifier_index, request) {
                Ok(address) => {
                    let chain_tip_height = wallet::chain_tip_height(self.conn.borrow())?;
                    let recorded = wallet::upsert_address_and_reconcile(
                        self.conn.borrow(),
                        &self.params,
                        account.internal_id(),
                        diversifier_index,
                        &address,
                        Some(chain_tip_height.unwrap_or(account.birthday())),
                        true,
                        #[cfg(feature = "transparent-inputs")]
                        &self.gap_limits,
                    );

                    match recorded {
                        Ok(_) => Ok(Some(address)),
                        // The wallet exposed this address with the default receivers of another
                        // epoch. The table keeps the address that the wallet first exposed.
                        Err(SqliteClientError::DiversifierIndexReuse(_, exposed))
                            if matches!(request, UnifiedAddressRequest::AllAvailableKeys(_))
                                && wallet::is_default_type_address(
                                    &account.uivk(),
                                    diversifier_index,
                                    &exposed,
                                ) =>
                        {
                            Ok(Some(address))
                        }
                        Err(e) => Err(e),
                    }
                }
                #[cfg(feature = "transparent-inputs")]
                Err(InvalidTransparentChildIndex(_)) => Ok(None),
                Err(InvalidSaplingDiversifierIndex(_)) => Ok(None),
                // The UIVK lacks the post-quantum P2SH receiver that the request requires. The
                // wallet then gives out the receiver that it stores at the key index equal to
                // `diversifier_index`, which a signer may have provisioned.
                #[cfg(feature = "transparent-inputs")]
                Err(e) => match wallet::pq_requirements(&account, request) {
                    Some(requirements) => wallet::expose_stored_pq_address(
                        self.conn.0,
                        &self.params,
                        &account,
                        diversifier_index,
                        requirements,
                    ),
                    None => Err(SqliteClientError::AddressGeneration(e)),
                },
                #[cfg(not(feature = "transparent-inputs"))]
                Err(e) => Err(SqliteClientError::AddressGeneration(e)),
            }
        } else {
            Err(SqliteClientError::AccountUnknown)
        }
    }

    fn update_chain_tip(
        &mut self,
        tip_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::scanning::update_chain_tip(self.conn.0, &self.params, tip_height)?;
        Ok(())
    }

    fn prune_scan_queue_below(
        &mut self,
        height: BlockHeight,
        retain_with_priority: Option<ScanPriority>,
    ) -> Result<u64, <Self as WalletRead>::Error> {
        wallet::scanning::prune_scan_queue_below(self.conn.0, height, retain_with_priority)
    }

    fn queue_rescan(
        &mut self,
        range: Range<BlockHeight>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::scanning::queue_rescan(self.conn.0, range)
    }

    fn queue_recovery(
        &mut self,
        pool: ShieldedPool,
        from: BlockHeight,
        to: Option<BlockHeight>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::scanning::queue_recovery(self.conn.0, &self.params, pool, from, to)
    }

    #[allow(clippy::type_complexity)]
    fn put_blocks(
        &mut self,
        from_state: &ChainState,
        blocks: Vec<ScannedBlock<<Self as WalletRead>::AccountId>>,
    ) -> Result<(), PutBlocksError<<Self as WalletRead>::Error>> {
        let anchor_retention = self.anchor_retention().map_err(PutBlocksError::Wallet)?;
        let chain_tip = wallet::chain_tip_height(self.conn.borrow())
            .map_err(|e| PutBlocksError::Wallet(SqliteClientError::from(e)))?;

        ll::wallet::put_blocks::<_, _, SqliteClientError, commitment_tree::Error>(
            self,
            &self.params.clone(),
            #[cfg(feature = "transparent-inputs")]
            self.gap_limits,
            from_state,
            blocks,
            chain_tip,
            anchor_retention.as_ref(),
        )
        .map_err(|error| match error {
            ll::wallet::PutBlocksError::Continuity(error) => PutBlocksError::Continuity(error),
            other => PutBlocksError::Wallet(SqliteClientError::from(other)),
        })
    }

    fn put_received_transparent_utxo(
        &mut self,
        _output: &WalletTransparentOutput<<Self as WalletRead>::AccountId>,
    ) -> Result<Self::UtxoRef, <Self as WalletRead>::Error> {
        #[cfg(feature = "transparent-inputs")]
        return {
            if let Some(mined_height) = _output.mined_height() {
                wallet::scanning::extend_chain_tip_to(self.conn.0, &self.params, mined_height)?;
            }
            let (account_id, _, key_scope, utxo_id) =
                wallet::transparent::put_received_transparent_utxo(
                    self.conn.0,
                    &self.params,
                    &self.gap_limits,
                    _output,
                )?;

            if let Some(t_key_scope) = <Option<TransparentKeyScope>>::from(key_scope) {
                wallet::transparent::generate_gap_addresses(
                    self.conn.0,
                    &self.params,
                    &self.gap_limits,
                    account_id,
                    t_key_scope,
                    UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
                    true,
                )?;
            }

            Ok(utxo_id)
        };

        #[cfg(not(feature = "transparent-inputs"))]
        panic!(
            "The wallet must be compiled with the transparent-inputs feature to use this method."
        );
    }

    fn store_decrypted_tx(
        &mut self,
        d_tx: DecryptedTransaction<Transaction, <Self as WalletRead>::AccountId>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        if let Some(mined_height) = d_tx.mined_height() {
            wallet::scanning::extend_chain_tip_to(self.conn.0, &self.params, mined_height)?;
        }
        let chain_tip = wallet::chain_tip_height(self.conn.borrow())?
            .ok_or(SqliteClientError::ChainHeightUnknown)?;
        store_decrypted_tx(
            self,
            &self.params.clone(),
            #[cfg(feature = "transparent-inputs")]
            self.gap_limits,
            chain_tip,
            d_tx,
        )
    }

    fn set_tx_trust(
        &mut self,
        txid: TxId,
        trusted: bool,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::set_tx_trust(self.conn.0, txid, trusted)
    }

    fn store_transactions_to_be_sent(
        &mut self,
        transactions: &[SentTransaction<<Self as WalletRead>::AccountId>],
    ) -> Result<(), <Self as WalletRead>::Error> {
        // Every account's key, not just the sending one, and for the same reason the enhance path
        // uses every account's: `is_send_to_self` is refuted by an output on an address that is
        // the wallet's but EXTERNAL to the account. Decrypting under the sender's key alone would
        // leave a cross-account output undecryptable and therefore uncounted, so a transaction
        // paying another account of this same wallet could be judged send-to-self here and not
        // send-to-self once it mined, which is precisely the relabelling the classification's
        // monotonicity contract forbids.
        #[cfg(feature = "orchard")]
        let ufvks = self.get_unified_full_viewing_keys()?;
        // The wallet's OWN grid, not the specified default. Unlike the enhance path — which cannot
        // reach it through `LowLevelWalletRead` and documents that it settles for the defaults
        // because no clause it can answer consults the grid — this site has the store in hand, so
        // it can simply ask. That keeps it correct by construction rather than by an argument that
        // would have to be revisited if `PoolMigrationParams` ever gained a second overridable
        // value.
        #[cfg(feature = "orchard")]
        let zip318 = self.pool_migration_params(&self.params);
        #[cfg(feature = "orchard")]
        let chain_tip = chain_tip_height(self.conn.0)?;

        for sent_tx in transactions {
            #[cfg_attr(not(feature = "orchard"), allow(unused_variables))]
            let tx_ref = wallet::store_transaction_to_be_sent(
                self.conn.0,
                &self.params,
                #[cfg(feature = "transparent-inputs")]
                &self.gap_limits,
                sent_tx,
            )?;

            // Record how the transaction classifies against ZIP 318 in the same database
            // transaction as the record itself, so a transaction the wallet BUILT is labelled from
            // the moment it is stored rather than only once it has mined and been enhanced. The
            // ordinary send flow can produce a canonical crossing — `propose_transfer` consults
            // `is_canonical_crossing` when shaping a step — and until now such a transaction sat
            // in the wallet's own history reading "not classified" despite the wallet having had
            // complete evidence for it all along.
            //
            // This is the same one-moment argument `finalize_and_store_proved` makes for migration
            // transactions, and it uses the same evidence source, so the predicate has one
            // implementation rather than one per store. The outputs are recovered by trial
            // decryption rather than from the `SentTransaction`'s own outputs because
            // `classify_decrypted_tx` is that single implementation; re-deriving its evidence from
            // a different output representation would be a second copy to keep in step.
            //
            // The transaction is not mined, so no mined height is available; the enhance path
            // passes the chain tip in the same situation.
            #[cfg(feature = "orchard")]
            {
                let decrypted =
                    decrypt_transaction(&self.params, None, chain_tip, sent_tx.tx(), &ufvks);
                let classification = classify_decrypted_tx(
                    sent_tx.tx(),
                    decrypted.orchard_outputs(),
                    decrypted.ironwood_outputs(),
                    &zip318,
                );
                wallet::put_zip318_classification(self.conn.0, tx_ref, classification)?;
            }
        }
        Ok(())
    }

    fn truncate_to_height(
        &mut self,
        max_height: BlockHeight,
    ) -> Result<BlockHeight, <Self as WalletRead>::Error> {
        let truncated_height = wallet::truncate_to_height(
            self.conn.0,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            max_height,
        )?;
        wallet::truncate_pq_history_to(self.conn.0, truncated_height)?;
        Ok(truncated_height)
    }

    fn truncate_to_chain_state(
        &mut self,
        chain_state: ChainState,
    ) -> Result<(), <Self as WalletRead>::Error> {
        let target_height = chain_state.block_height();
        wallet::truncate_to_chain_state(self, chain_state)?;
        wallet::truncate_pq_history_to(self.conn.0, target_height)
    }

    fn rewind_to_chain_state(
        &mut self,
        chain_state: ChainState,
        reset_account_birthdays: HashSet<<Self as WalletRead>::AccountId>,
    ) -> Result<(), RewindError<<Self as WalletRead>::AccountId, <Self as WalletRead>::Error>> {
        wallet::rewind_to_chain_state(
            self.conn.0,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            &chain_state,
            reset_account_birthdays,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_ephemeral_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        n: usize,
        expiry: TransactionExpiry,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        let account_id = wallet::get_account_ref(self.conn.0, account_id)?;
        let reserved = wallet::transparent::reserve_next_n_addresses(
            self.conn.0,
            &self.params,
            &self.gap_limits,
            account_id,
            TransparentKeyScope::EPHEMERAL,
            n,
            expiry,
        )?;

        Ok(reserved.into_iter().map(|(_, a, m)| (a, m)).collect())
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_internal_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        n: usize,
        expiry: TransactionExpiry,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        let account_id = wallet::get_account_ref(self.conn.0, account_id)?;
        let reserved = wallet::transparent::reserve_next_n_addresses(
            self.conn.0,
            &self.params,
            &self.gap_limits,
            account_id,
            TransparentKeyScope::INTERNAL,
            n,
            expiry,
        )?;

        Ok(reserved.into_iter().map(|(_, a, m)| (a, m)).collect())
    }

    /// When provisioning receivers inside [`WalletDb::transactionally`], propagate a
    /// provisioning error to roll back the enclosing transaction. If the batch fails partway
    /// through and the closure handles the error and returns `Ok`, receivers inserted earlier
    /// in the batch can be committed.
    #[cfg(feature = "transparent-inputs")]
    fn store_pq_p2sh_receivers(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        start: PqKeyIndex,
        receivers: &[Zip273Receiver],
    ) -> Result<(), <Self as WalletRead>::Error> {
        let account_ref = wallet::get_account_ref(self.conn.0, account_id)?;
        if wallet::transparent::threshold_policy::is_policy_account(self.conn.0, account_ref)? {
            return Err(SqliteClientError::ReceiversOfThresholdPolicyAccount(
                account_id,
            ));
        }
        wallet::transparent::pq::store_receivers(
            self.conn.0,
            &self.params,
            account_ref,
            start,
            receivers,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn register_pq_spending_key(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        index: PqKeyIndex,
        public_key: bonsai::PublicKey,
        mode: bonsai::KeyMode,
    ) -> Result<(), <Self as WalletRead>::Error> {
        let account = wallet::get_account_ref(self.conn.0, account)?;
        wallet::transparent::pq::register_spending_key(
            self.conn.0,
            account,
            index,
            public_key,
            mode,
        )
    }

    #[cfg(feature = "zip-48")]
    fn expose_internal_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        addresses: &[TransparentAddress],
        expiry: TransactionExpiry,
    ) -> Result<Vec<Option<NonHardenedChildIndex>>, <Self as WalletRead>::Error> {
        let account_id = wallet::get_account_ref(self.conn.0, account_id)?;
        wallet::transparent::expose_internal_addresses(
            self.conn.0,
            &self.params,
            &self.gap_limits,
            account_id,
            addresses,
            expiry,
        )
    }

    fn set_transaction_status(
        &mut self,
        txid: TxId,
        status: data_api::TransactionStatus,
    ) -> Result<(), <Self as WalletRead>::Error> {
        if let data_api::TransactionStatus::Mined(mined_height) = status {
            wallet::scanning::extend_chain_tip_to(self.conn.0, &self.params, mined_height)?;
        }
        wallet::set_transaction_status(
            self.conn.0,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            txid,
            status,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn schedule_next_check(
        &mut self,
        address: &TransparentReceiver,
        offset_seconds: u32,
    ) -> Result<Option<SystemTime>, <Self as WalletRead>::Error> {
        wallet::transparent::schedule_next_check(
            self.conn.0,
            &self.params,
            &self.clock,
            &mut self.rng,
            *address,
            offset_seconds,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn mark_transparent_addresses_exposed(
        &mut self,
        exposures: &[(TransparentReceiver, BlockHeight)],
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::transparent::mark_transparent_addresses_exposed(
            self.conn.0,
            &self.params,
            exposures,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn notify_address_checked(
        &mut self,
        request: TransactionsInvolvingAddress,
        as_of_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::transparent::notify_address_checked(
            self.conn.0,
            &self.params,
            request,
            as_of_height,
        )
    }

    #[cfg(feature = "spend-index")]
    fn notify_output_verified_unspent(
        &mut self,
        outpoint: OutPoint,
        as_of_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::transparent::update_observed_unspent_height_for_outpoint(
            self.conn.0,
            &outpoint,
            as_of_height,
        )
    }
}

impl<'a, C: Borrow<rusqlite::Transaction<'a>>, P: consensus::Parameters, CL: Clock, R: Rng>
    LowLevelWalletRead for WalletDb<C, P, CL, R>
{
    type AccountId = AccountUuid;
    type AccountRef = AccountRef;
    type Account = wallet::Account;
    type Error = SqliteClientError;
    type TxRef = TxRef;

    fn block_fully_scanned_height(
        &self,
    ) -> Result<Option<zcash_protocol::consensus::BlockHeight>, Self::Error> {
        Ok(
            wallet::block_fully_scanned(self.conn.borrow(), &self.params)?
                .map(|meta| meta.block_height()),
        )
    }

    fn select_receiving_address(
        &self,
        account: Self::AccountId,
        receiver: &zcash_keys::address::Receiver,
    ) -> Result<Option<zcash_address::ZcashAddress>, Self::Error> {
        wallet::select_receiving_address(self.conn.borrow(), &self.params, account, receiver)
    }

    #[cfg(feature = "transparent-inputs")]
    fn find_involved_accounts(
        &self,
        tx_refs: impl IntoIterator<Item = Self::TxRef>,
    ) -> Result<HashSet<(Self::AccountId, Option<TransparentKeyScope>)>, Self::Error> {
        Ok(wallet::involved_accounts(self.conn.borrow(), tx_refs)?
            .into_iter()
            .map(|(_, uuid, scope)| (uuid, scope))
            .collect())
    }

    #[cfg(feature = "transparent-inputs")]
    fn find_account_for_transparent_address(
        &self,
        address: &TransparentAddress,
    ) -> Result<Option<(Self::AccountId, Option<TransparentKeyScope>)>, Self::Error> {
        wallet::transparent::find_account_uuid_for_transparent_address(
            self.conn.borrow(),
            &self.params,
            address,
        )
        .map(|opt| opt.map(|(a, s)| (a, s.as_transparent())))
    }

    #[cfg(feature = "transparent-inputs")]
    fn find_account_for_pq_p2sh_receiver(
        &self,
        receiver: &Zip273Receiver,
    ) -> Result<Option<Self::AccountId>, Self::Error> {
        wallet::transparent::pq::account_for_receiver(self.conn.borrow(), receiver)
    }

    #[cfg(feature = "transparent-inputs")]
    fn detect_accounts_transparent<'t>(
        &self,
        spends: impl Iterator<Item = &'t transparent::bundle::OutPoint>,
    ) -> Result<std::collections::HashSet<Self::AccountId>, Self::Error> {
        wallet::transparent::detect_spending_accounts(self.conn.borrow(), spends)
            .map_err(SqliteClientError::from)
    }

    fn detect_accounts_sapling<'t>(
        &self,
        spends: impl Iterator<Item = &'t sapling::Nullifier>,
    ) -> Result<std::collections::HashSet<Self::AccountId>, Self::Error> {
        wallet::sapling::detect_spending_accounts(self.conn.borrow(), spends)
            .map_err(SqliteClientError::from)
    }

    #[cfg(feature = "orchard")]
    fn detect_accounts_orchard<'t>(
        &self,
        spends: impl Iterator<Item = &'t orchard::note::Nullifier>,
    ) -> Result<std::collections::HashSet<Self::AccountId>, Self::Error> {
        wallet::orchard::detect_spending_accounts(self.conn.borrow(), ORCHARD_TABLES_PREFIX, spends)
            .map_err(SqliteClientError::from)
    }

    #[cfg(feature = "orchard")]
    fn detect_accounts_ironwood<'t>(
        &self,
        spends: impl Iterator<Item = &'t orchard::note::Nullifier>,
    ) -> Result<std::collections::HashSet<Self::AccountId>, Self::Error> {
        wallet::orchard::detect_spending_accounts(
            self.conn.borrow(),
            IRONWOOD_TABLES_PREFIX,
            spends,
        )
        .map_err(SqliteClientError::from)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_wallet_transparent_output(
        &self,
        outpoint: &OutPoint,
        target_height: Option<TargetHeight>,
    ) -> Result<Option<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent::get_wallet_transparent_output(
            self.conn.borrow(),
            &self.params,
            outpoint,
            target_height,
        )
    }

    fn get_unknown_fee_spenders_of(
        &self,
        tx_ref: Self::TxRef,
    ) -> Result<Vec<(Self::TxRef, Transaction)>, Self::Error> {
        wallet::get_unknown_fee_spenders_of(self.conn.borrow(), &self.params, tx_ref)
    }

    fn detect_sapling_spend(
        &self,
        nf: &::sapling::Nullifier,
    ) -> Result<Option<Self::TxRef>, Self::Error> {
        wallet::find_or_create_spending_tx_for_nullifier(
            self.conn.borrow(),
            ShieldedPool::Sapling,
            nf,
        )
    }

    #[cfg(feature = "orchard")]
    fn detect_orchard_spend(
        &self,
        nf: &::orchard::note::Nullifier,
    ) -> Result<Option<Self::TxRef>, Self::Error> {
        wallet::find_or_create_spending_tx_for_nullifier(
            self.conn.borrow(),
            ShieldedPool::Orchard,
            &nf.to_bytes(),
        )
    }

    #[cfg(feature = "orchard")]
    fn detect_ironwood_spend(
        &self,
        nf: &::orchard::note::Nullifier,
    ) -> Result<Option<Self::TxRef>, Self::Error> {
        wallet::find_or_create_spending_tx_for_nullifier(
            self.conn.borrow(),
            ShieldedPool::Ironwood,
            &nf.to_bytes(),
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_account_ref(
        &self,
        account_uuid: Self::AccountId,
    ) -> Result<Self::AccountRef, Self::Error> {
        wallet::get_account_ref(self.conn.borrow(), account_uuid)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_account_internal(
        &self,
        account_id: Self::AccountRef,
    ) -> Result<Option<wallet::Account>, SqliteClientError> {
        wallet::get_account_internal(self.conn.borrow(), &self.params, account_id)
    }
}

/// Re-derivation of a transaction's funding attribution, for the write paths that link a spend of
/// a wallet output without recording the spending transaction's own recipients.
impl<'a, C: Borrow<rusqlite::Transaction<'a>>, P: consensus::Parameters, CL, R>
    WalletDb<C, P, CL, R>
{
    /// Links a spend by the transaction `spending_tx` through `link`, and records that
    /// transaction's funded outputs if the link is the first evidence that a wallet account funded
    /// it. See [`wallet::attribution::link_spend`].
    fn link_spend<T>(
        &self,
        spending_tx: TxRef,
        link: impl FnOnce(&rusqlite::Transaction<'a>) -> Result<T, SqliteClientError>,
    ) -> Result<T, SqliteClientError> {
        let conn = self.conn.borrow();
        wallet::attribution::link_spend(conn, &self.params, spending_tx, || link(conn))
    }
}

impl<'a, C: Borrow<rusqlite::Transaction<'a>>, P: consensus::Parameters, CL: Clock, R: Rng>
    LowLevelWalletWrite for WalletDb<C, P, CL, R>
{
    fn put_block_meta(
        &mut self,
        block_height: BlockHeight,
        block_hash: BlockHash,
        block_time: u32,
        sapling_commitment_tree_size: u32,
        sapling_output_count: u32,
        #[cfg(feature = "orchard")] orchard_commitment_tree_size: u32,
        #[cfg(feature = "orchard")] orchard_action_count: u32,
        #[cfg(feature = "orchard")] ironwood_commitment_tree_size: u32,
        #[cfg(feature = "orchard")] ironwood_action_count: u32,
    ) -> Result<(), PutBlockMetaError<Self::Error>> {
        // A block stored at this height with a different hash means that the chain has
        // reorganized below the scanned range. Report that before anything is overwritten.
        if let Some(stored) = wallet::stored_block_hash(self.conn.borrow(), block_height)
            .map_err(PutBlockMetaError::Storage)?
            && stored != block_hash
        {
            return Err(PutBlockMetaError::HashMismatch { stored });
        }
        wallet::put_block(
            self.conn.borrow(),
            block_height,
            block_hash,
            block_time,
            sapling_commitment_tree_size,
            sapling_output_count,
            #[cfg(feature = "orchard")]
            orchard_commitment_tree_size,
            #[cfg(feature = "orchard")]
            orchard_action_count,
            #[cfg(feature = "orchard")]
            ironwood_commitment_tree_size,
            #[cfg(feature = "orchard")]
            ironwood_action_count,
        )
        .map_err(PutBlockMetaError::Storage)
    }

    fn put_tx_meta(
        &mut self,
        tx: &WalletTx<Self::AccountId>,
        height: BlockHeight,
    ) -> Result<Self::TxRef, Self::Error> {
        wallet::put_tx_meta(self.conn.borrow(), tx, height)
    }

    fn put_tx_data(
        &mut self,
        tx: &Transaction,
        fee: Option<zcash_protocol::value::Zatoshis>,
        created_at: Option<time::OffsetDateTime>,
        target_height: Option<TargetHeight>,
        observed_height: BlockHeight,
    ) -> Result<Self::TxRef, Self::Error> {
        wallet::put_tx_data(
            self.conn.borrow(),
            tx,
            fee,
            created_at,
            target_height,
            observed_height,
        )
    }

    fn set_transaction_status(
        &mut self,
        txid: TxId,
        status: data_api::TransactionStatus,
    ) -> Result<(), Self::Error> {
        if let data_api::TransactionStatus::Mined(mined_height) = status {
            wallet::scanning::extend_chain_tip_to(self.conn.borrow(), &self.params, mined_height)?;
        }
        wallet::set_transaction_status(
            self.conn.borrow(),
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            txid,
            status,
        )
    }

    fn put_zip318_classification(
        &mut self,
        tx_ref: Self::TxRef,
        classification: zcash_protocol::zip318::Zip318Classification,
    ) -> Result<(), Self::Error> {
        wallet::put_zip318_classification(self.conn.borrow(), tx_ref, classification)
    }

    fn put_received_sapling_note<T: ReceivedSaplingOutput<AccountId = Self::AccountId>>(
        &mut self,
        output: &T,
        tx_ref: Self::TxRef,
        target_or_mined_height: Option<BlockHeight>,
        spent_in: Option<Self::TxRef>,
    ) -> Result<(), Self::Error> {
        let put = |conn: &rusqlite::Transaction<'a>| {
            wallet::sapling::put_received_note(
                conn,
                &self.params,
                output,
                tx_ref,
                target_or_mined_height,
                spent_in,
                #[cfg(feature = "transparent-inputs")]
                &self.gap_limits,
            )
        };

        match spent_in {
            Some(spent_in) => self.link_spend(spent_in, put),
            None => put(self.conn.borrow()),
        }?;

        Ok(())
    }

    fn mark_sapling_note_spent(
        &mut self,
        nf: &::sapling::Nullifier,
        tx_ref: Self::TxRef,
    ) -> Result<bool, Self::Error> {
        self.link_spend(tx_ref, |conn| {
            wallet::sapling::mark_sapling_note_spent(conn, tx_ref, nf)
        })
    }

    fn track_block_sapling_nullifiers(
        &mut self,
        block_height: BlockHeight,
        nfs: &[(TxIndex, TxId, Vec<::sapling::Nullifier>)],
    ) -> Result<(), Self::Error> {
        wallet::insert_nullifier_map(self.conn.borrow(), block_height, ShieldedPool::Sapling, nfs)
    }

    #[cfg(feature = "orchard")]
    fn put_received_orchard_note<T: ReceivedOrchardOutput<AccountId = Self::AccountId>>(
        &mut self,
        output: &T,
        tx_ref: Self::TxRef,
        target_or_mined_height: Option<BlockHeight>,
        spent_in: Option<Self::TxRef>,
    ) -> Result<(), Self::Error> {
        let put = |conn: &rusqlite::Transaction<'a>| {
            wallet::orchard::put_received_note(
                conn,
                &self.params,
                ShieldedPool::Orchard,
                output,
                tx_ref,
                target_or_mined_height,
                spent_in,
                #[cfg(feature = "transparent-inputs")]
                &self.gap_limits,
            )
        };

        match spent_in {
            Some(spent_in) => self.link_spend(spent_in, put),
            None => put(self.conn.borrow()),
        }?;

        Ok(())
    }

    #[cfg(feature = "orchard")]
    fn put_received_ironwood_note<T: ReceivedOrchardOutput<AccountId = Self::AccountId>>(
        &mut self,
        output: &T,
        tx_ref: Self::TxRef,
        target_or_mined_height: Option<BlockHeight>,
        spent_in: Option<Self::TxRef>,
    ) -> Result<(), Self::Error> {
        let put = |conn: &rusqlite::Transaction<'a>| {
            wallet::orchard::put_received_note(
                conn,
                &self.params,
                ShieldedPool::Ironwood,
                output,
                tx_ref,
                target_or_mined_height,
                spent_in,
                #[cfg(feature = "transparent-inputs")]
                &self.gap_limits,
            )
        };

        match spent_in {
            Some(spent_in) => self.link_spend(spent_in, put),
            None => put(self.conn.borrow()),
        }?;

        Ok(())
    }

    #[cfg(feature = "orchard")]
    fn mark_orchard_note_spent(
        &mut self,
        nf: &::orchard::note::Nullifier,
        tx_ref: Self::TxRef,
    ) -> Result<bool, Self::Error> {
        self.link_spend(tx_ref, |conn| {
            wallet::orchard::mark_orchard_note_spent(conn, tx_ref, nf)
        })
    }

    #[cfg(feature = "orchard")]
    fn mark_ironwood_note_spent(
        &mut self,
        nf: &::orchard::note::Nullifier,
        tx_ref: Self::TxRef,
    ) -> Result<bool, Self::Error> {
        self.link_spend(tx_ref, |conn| {
            wallet::orchard::mark_ironwood_note_spent(conn, tx_ref, nf)
        })
    }

    #[cfg(feature = "orchard")]
    fn track_block_orchard_nullifiers(
        &mut self,
        block_height: BlockHeight,
        nfs: &[(TxIndex, TxId, Vec<::orchard::note::Nullifier>)],
    ) -> Result<(), Self::Error> {
        wallet::insert_nullifier_map(
            self.conn.borrow(),
            block_height,
            ShieldedPool::Orchard,
            &nfs.iter()
                .map(|(idx, txid, nfs)| (*idx, *txid, nfs.iter().map(|n| n.to_bytes()).collect()))
                .collect::<Vec<_>>(),
        )
    }

    #[cfg(feature = "orchard")]
    fn track_block_ironwood_nullifiers(
        &mut self,
        block_height: BlockHeight,
        nfs: &[(TxIndex, TxId, Vec<::orchard::note::Nullifier>)],
    ) -> Result<(), Self::Error> {
        wallet::insert_nullifier_map(
            self.conn.borrow(),
            block_height,
            ShieldedPool::Ironwood,
            &nfs.iter()
                .map(|(idx, txid, nfs)| (*idx, *txid, nfs.iter().map(|n| n.to_bytes()).collect()))
                .collect::<Vec<_>>(),
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn track_block_transparent_spends(
        &mut self,
        block_height: BlockHeight,
        spends: &[(TxIndex, TxId, Vec<OutPoint>)],
    ) -> Result<(), Self::Error> {
        wallet::insert_transparent_spend_locator_map(self.conn.borrow(), block_height, spends)
    }

    fn prune_tracked_spends(&mut self, pruning_depth: u32) -> Result<(), Self::Error> {
        if let Some(meta) = wallet::block_fully_scanned(self.conn.borrow(), &self.params)? {
            wallet::prune_spend_maps(
                self.conn.borrow(),
                meta.block_height().saturating_sub(pruning_depth),
            )?;
        }

        Ok(())
    }

    fn put_sent_output(
        &mut self,
        from_account_uuid: Self::AccountId,
        tx_ref: Self::TxRef,
        output_index: usize,
        recipient: &zcash_client_backend::wallet::Recipient<Self::AccountId>,
        value: zcash_protocol::value::Zatoshis,
        memo: Option<&zcash_protocol::memo::MemoBytes>,
    ) -> Result<(), Self::Error> {
        wallet::put_sent_output(
            self.conn.borrow(),
            &self.params,
            from_account_uuid,
            tx_ref,
            output_index,
            recipient,
            value,
            memo,
        )
    }

    fn update_tx_fee(
        &mut self,
        tx_ref: Self::TxRef,
        fee: zcash_protocol::value::Zatoshis,
    ) -> Result<(), Self::Error> {
        wallet::update_tx_fee(self.conn.borrow(), tx_ref, fee)
    }

    #[cfg(feature = "transparent-inputs")]
    fn put_transparent_output(
        &mut self,
        output: &WalletTransparentOutput<Self::AccountId>,
        observation_height: BlockHeight,
        known_unspent: bool,
    ) -> Result<(Self::AccountId, Option<TransparentKeyScope>), Self::Error> {
        let (_, account_uuid, key_scope, _) = wallet::transparent::put_transparent_output(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            output,
            observation_height,
            known_unspent,
            wallet::transparent::GapAdvance::Immediate,
        )?;

        Ok((account_uuid, key_scope.as_transparent()))
    }

    #[cfg(feature = "transparent-inputs")]
    fn put_transparent_address_observations(
        &mut self,
        tx_ref: Self::TxRef,
        observations: &[TransparentAddressObservation],
    ) -> Result<(), Self::Error> {
        wallet::transparent::observations::put_observations(
            self.conn.borrow(),
            &self.params,
            tx_ref,
            observations,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn mark_transparent_utxo_spent(
        &mut self,
        outpoint: &OutPoint,
        spent_in_tx: Self::TxRef,
    ) -> Result<bool, Self::Error> {
        wallet::transparent::mark_transparent_utxo_spent(self.conn.borrow(), spent_in_tx, outpoint)
    }

    #[cfg(feature = "transparent-inputs")]
    fn generate_transparent_gap_addresses(
        &mut self,
        account_id: Self::AccountId,
        key_scope: TransparentKeyScope,
        request: UnifiedAddressRequest,
    ) -> Result<(), Self::Error> {
        generate_transparent_gap_addresses(self, self.gap_limits, account_id, key_scope, request)?;
        Ok(())
    }

    #[cfg(feature = "transparent-inputs")]
    fn queue_transparent_spend_detection(
        &mut self,
        receiver: TransparentReceiver,
        tx_ref: Self::TxRef,
        output_index: u32,
    ) -> Result<(), Self::Error> {
        wallet::transparent::queue_transparent_spend_detection(
            self.conn.borrow(),
            &self.params,
            receiver,
            tx_ref,
            output_index,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn queue_transparent_input_retrieval(
        &mut self,
        tx_ref: Self::TxRef,
        d_tx: &DecryptedTransaction<Transaction, Self::AccountId>,
    ) -> Result<(), Self::Error> {
        wallet::queue_transparent_input_retrieval(self.conn.borrow(), tx_ref, d_tx)
    }

    fn queue_tx_retrieval(
        &mut self,
        txids: impl Iterator<Item = TxId>,
        dependent_tx_ref: Option<Self::TxRef>,
    ) -> Result<(), Self::Error> {
        wallet::queue_tx_retrieval(self.conn.borrow(), txids, dependent_tx_ref)
    }

    fn queue_tx_status(&mut self, txid: TxId) -> Result<(), Self::Error> {
        wallet::queue_tx_status(self.conn.borrow(), txid)
    }

    fn delete_retrieval_queue_entries(&mut self, txid: TxId) -> Result<(), Self::Error> {
        wallet::delete_retrieval_queue_entries(self.conn.borrow(), txid)
    }

    fn notify_scan_complete(
        &mut self,
        range: Range<BlockHeight>,
        wallet_note_positions: &[(ShieldedPool, Position)],
    ) -> Result<(), Self::Error> {
        wallet::scanning::scan_complete(
            self.conn.borrow(),
            &self.params,
            range,
            wallet_note_positions,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn update_gap_limits(
        &mut self,
        gap_limits: &GapLimits,
        txid: TxId,
        observation_height: BlockHeight,
    ) -> Result<(), Self::Error> {
        wallet::transparent::update_gap_limits(
            self.conn.borrow(),
            &self.params,
            gap_limits,
            txid,
            observation_height,
        )
    }
}

pub(crate) type SaplingShardStore<C> = SqliteShardStore<C, sapling::Node, SAPLING_SHARD_HEIGHT>;
pub(crate) type SaplingCommitmentTree<C> =
    ShardTree<SaplingShardStore<C>, { sapling::NOTE_COMMITMENT_TREE_DEPTH }, SAPLING_SHARD_HEIGHT>;

pub(crate) fn sapling_tree<C>(
    conn: C,
) -> Result<SaplingCommitmentTree<C>, ShardTreeError<commitment_tree::Error>>
where
    SaplingShardStore<C>: ShardStore<H = sapling::Node, CheckpointId = BlockHeight>,
{
    Ok(ShardTree::new(
        SqliteShardStore::from_connection(conn, SAPLING_TABLES_PREFIX)
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?,
        PRUNING_DEPTH.try_into().unwrap(),
    ))
}

#[cfg(feature = "orchard")]
pub(crate) type OrchardShardStore<C> =
    SqliteShardStore<C, orchard::tree::MerkleHashOrchard, ORCHARD_SHARD_HEIGHT>;

#[cfg(feature = "orchard")]
pub(crate) type OrchardCommitmentTree<C> = ShardTree<
    OrchardShardStore<C>,
    { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
    ORCHARD_SHARD_HEIGHT,
>;

#[cfg(feature = "orchard")]
pub(crate) fn orchard_tree<C>(
    conn: C,
) -> Result<OrchardCommitmentTree<C>, ShardTreeError<commitment_tree::Error>>
where
    OrchardShardStore<C>:
        ShardStore<H = orchard::tree::MerkleHashOrchard, CheckpointId = BlockHeight>,
{
    Ok(ShardTree::new(
        SqliteShardStore::from_connection(conn, ORCHARD_TABLES_PREFIX)
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?,
        PRUNING_DEPTH.try_into().unwrap(),
    ))
}

/// The shard store backing the Ironwood note commitment tree.
///
/// Ironwood note commitments are Orchard-shaped, so this reuses the Orchard hash type and shard
/// height; only the backing table prefix differs (see [`IRONWOOD_TABLES_PREFIX`]). It is defined
/// as a distinct alias to make Ironwood usage self-documenting at call sites.
#[cfg(feature = "orchard")]
pub(crate) type IronwoodShardStore<C> =
    SqliteShardStore<C, orchard::tree::MerkleHashOrchard, IRONWOOD_SHARD_HEIGHT>;

#[cfg(feature = "orchard")]
pub(crate) type IronwoodCommitmentTree<C> = ShardTree<
    IronwoodShardStore<C>,
    { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
    IRONWOOD_SHARD_HEIGHT,
>;

/// Returns a handle to the Ironwood note commitment tree.
#[cfg(feature = "orchard")]
pub(crate) fn ironwood_tree<C>(
    conn: C,
) -> Result<IronwoodCommitmentTree<C>, ShardTreeError<commitment_tree::Error>>
where
    IronwoodShardStore<C>:
        ShardStore<H = orchard::tree::MerkleHashOrchard, CheckpointId = BlockHeight>,
{
    Ok(ShardTree::new(
        SqliteShardStore::from_connection(conn, IRONWOOD_TABLES_PREFIX)
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?,
        PRUNING_DEPTH.try_into().unwrap(),
    ))
}

impl<C: BorrowMut<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletCommitmentTrees
    for WalletDb<C, P, CL, R>
{
    type Error = commitment_tree::Error;
    type SaplingShardStore<'a> = SaplingShardStore<&'a rusqlite::Transaction<'a>>;

    fn with_sapling_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F:
            FnMut(&'a mut SaplingCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        let result = {
            let mut shardtree = sapling_tree(&tx)?;
            callback(&mut shardtree)?
        };

        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(result)
    }

    fn put_sapling_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<sapling::Node>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        put_shard_roots::<_, { sapling::NOTE_COMMITMENT_TREE_DEPTH }, SAPLING_SHARD_HEIGHT>(
            &tx,
            SAPLING_TABLES_PREFIX,
            start_index,
            roots,
        )?;
        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(())
    }

    fn get_sapling_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<sapling::Node>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.borrow(), SAPLING_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    type OrchardShardStore<'a> = SqliteShardStore<
        &'a rusqlite::Transaction<'a>,
        orchard::tree::MerkleHashOrchard,
        ORCHARD_SHARD_HEIGHT,
    >;

    #[cfg(feature = "orchard")]
    fn with_orchard_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F:
            FnMut(&'a mut OrchardCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        let result = {
            let mut shardtree = orchard_tree(&tx)?;
            callback(&mut shardtree)?
        };

        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(result)
    }

    #[cfg(feature = "orchard")]
    fn put_orchard_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        put_shard_roots::<_, { ORCHARD_SHARD_HEIGHT * 2 }, ORCHARD_SHARD_HEIGHT>(
            &tx,
            ORCHARD_TABLES_PREFIX,
            start_index,
            roots,
        )?;
        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(())
    }

    #[cfg(feature = "orchard")]
    fn get_orchard_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.borrow(), ORCHARD_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    fn put_ironwood_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        put_shard_roots::<_, { ORCHARD_SHARD_HEIGHT * 2 }, ORCHARD_SHARD_HEIGHT>(
            &tx,
            IRONWOOD_TABLES_PREFIX,
            start_index,
            roots,
        )?;
        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(())
    }

    #[cfg(feature = "orchard")]
    fn get_ironwood_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.borrow(), IRONWOOD_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    fn with_ironwood_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<Option<A>, E>
    where
        for<'a> F:
            FnMut(&'a mut IronwoodCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        let result = {
            let mut shardtree = ironwood_tree(&tx)?;
            callback(&mut shardtree)?
        };

        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(Some(result))
    }
}

impl<P: consensus::Parameters, CL, R> WalletCommitmentTrees
    for WalletDb<SqlTransaction<'_>, P, CL, R>
{
    type Error = commitment_tree::Error;
    type SaplingShardStore<'a> = crate::SaplingShardStore<&'a rusqlite::Transaction<'a>>;

    fn with_sapling_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F:
            FnMut(&'a mut SaplingCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<commitment_tree::Error>>,
    {
        let mut shardtree = sapling_tree(self.conn.0)?;
        let result = callback(&mut shardtree)?;

        Ok(result)
    }

    fn put_sapling_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<sapling::Node>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        put_shard_roots::<_, { sapling::NOTE_COMMITMENT_TREE_DEPTH }, SAPLING_SHARD_HEIGHT>(
            self.conn.0,
            SAPLING_TABLES_PREFIX,
            start_index,
            roots,
        )
    }

    fn get_sapling_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<sapling::Node>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.0, SAPLING_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    type OrchardShardStore<'a> = crate::OrchardShardStore<&'a rusqlite::Transaction<'a>>;

    #[cfg(feature = "orchard")]
    fn with_orchard_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F:
            FnMut(&'a mut OrchardCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let mut shardtree = orchard_tree(self.conn.0)?;
        let result = callback(&mut shardtree)?;

        Ok(result)
    }

    #[cfg(feature = "orchard")]
    fn put_orchard_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        put_shard_roots::<_, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }, ORCHARD_SHARD_HEIGHT>(
            self.conn.0,
            ORCHARD_TABLES_PREFIX,
            start_index,
            roots,
        )
    }

    #[cfg(feature = "orchard")]
    fn get_orchard_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.0, ORCHARD_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    fn put_ironwood_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        put_shard_roots::<_, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }, ORCHARD_SHARD_HEIGHT>(
            self.conn.0,
            IRONWOOD_TABLES_PREFIX,
            start_index,
            roots,
        )
    }

    #[cfg(feature = "orchard")]
    fn get_ironwood_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.0, IRONWOOD_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    fn with_ironwood_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<Option<A>, E>
    where
        for<'a> F:
            FnMut(&'a mut IronwoodCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let mut shardtree = ironwood_tree(self.conn.0)?;
        let result = callback(&mut shardtree)?;

        Ok(Some(result))
    }
}

#[cfg(feature = "transparent-inputs")]
impl<'a, C: Borrow<rusqlite::Transaction<'a>>, P: consensus::Parameters, CL: Clock, R: Rng>
    AddressStore for WalletDb<C, P, CL, R>
{
    type Error = SqliteClientError;
    type AccountRef = AccountRef;

    fn watch_window(
        &self,
        account_ref: Self::AccountRef,
        key_scope: TransparentKeyScope,
        size: NonZeroU32,
    ) -> Result<Option<Window<NonHardenedChildIndex>>, Self::Error> {
        wallet::transparent::watch_window(self.conn.borrow(), account_ref, key_scope, size)
    }

    fn store_address_range(
        &mut self,
        account_id: Self::AccountRef,
        key_scope: TransparentKeyScope,
        list: Vec<(Address, TransparentAddress, NonHardenedChildIndex)>,
    ) -> Result<(), Self::Error> {
        wallet::transparent::store_address_range(
            self.conn.borrow(),
            &self.params,
            account_id,
            key_scope,
            list,
        )
    }

    fn reconcile_stored_addresses(
        &mut self,
        _account_id: Self::AccountRef,
        _key_scope: TransparentKeyScope,
        added: &[(Address, TransparentAddress, NonHardenedChildIndex)],
    ) -> Result<ReconcileOutcome, Self::Error> {
        // The shared reconciliation helper is address-keyed, and derives each address's account
        // and key scope from its `addresses` row rather than taking them as arguments: its other
        // callers — standalone receiver import, and the whole-book pass that account creation
        // and the index migration run — have no single `(account, key scope)` to supply. The
        // uniqueness index on `cached_transparent_receiver_address` makes that derivation a
        // function, so the trait's arguments carry no information the row does not.
        wallet::transparent::observations::reconcile_address_range(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            added,
        )
    }
}

#[cfg(feature = "orchard")]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Return all Orchard notes received at or before `height`
    /// and unspent as of that height, for the given account.
    ///
    /// Unlike [`InputSource::select_unspent_notes`] (which applies confirmation,
    /// dust, and expiry filters for transaction construction), this returns every
    /// note that existed and was unspent at the given height.
    ///
    /// This function does not verify that a Merkle witness can be constructed
    /// for each returned note at `height`. Witness construction is a separate
    /// concern intended to be handled by the callers. As an example, a companion
    /// `WalletDb::generate_orchard_witnesses_at_historical_height` returns an
    /// actionable error for any position the wallet cannot witness at `height`
    /// (for example, because the wallet has not synced through `height`, the checkpoint was pruned,
    /// or the position does not belong to the wallet).
    pub fn get_unspent_orchard_notes_at_historical_height(
        &self,
        account: AccountUuid,
        height: BlockHeight,
    ) -> Result<Vec<ReceivedNote<ReceivedNoteId, orchard::note::Note>>, SqliteClientError> {
        wallet::orchard::get_unspent_orchard_notes_at_historical_height(
            self.conn.borrow(),
            &self.params,
            account,
            height,
        )
    }

    /// Returns every Ironwood note received by `height` that was unspent at that height.
    ///
    /// This does not apply transaction construction filters or check witness availability.
    /// Use [`Self::generate_ironwood_witnesses_at_historical_height`] to check the latter.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or a note cannot be reconstructed.
    pub fn get_unspent_ironwood_notes_at_historical_height(
        &self,
        account: AccountUuid,
        height: BlockHeight,
    ) -> Result<Vec<ReceivedNote<ReceivedNoteId, orchard::note::Note>>, SqliteClientError> {
        wallet::orchard::get_unspent_ironwood_notes_at_historical_height(
            self.conn.borrow(),
            &self.params,
            account,
            height,
        )
    }

    /// Generates Orchard Merkle witnesses at a historical height.
    ///
    /// Loads the wallet's Orchard shard data into an ephemeral in-memory
    /// `ShardStore`, inserts the provided frontier at `height` as a checkpoint,
    /// and generates a witness for each of the given note positions.
    ///
    /// The caller must provide the valid frontier at the given height. The wallet DB
    /// is strictly read-only; shard data is read but not modified.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`SqliteClientError::CommitmentTree`] if reading the wallet's shard
    ///   or cap data fails, or if the shard data reconstructed from the
    ///   wallet is internally inconsistent at a node the computation
    ///   requires.
    /// - [`SqliteClientError::HistoricalFrontierInvalid`] if
    ///   `frontier_at_height` is inconsistent with the shard data
    ///   reconstructed from the wallet at `height`.
    /// - [`SqliteClientError::HistoricalWitnessUnavailable`] if a witness
    ///   cannot be generated for one of `note_positions` at `height` (most
    ///   commonly because the wallet has not yet synced through that
    ///   height).
    pub fn generate_orchard_witnesses_at_historical_height(
        &self,
        note_positions: &[Position],
        frontier_at_height: incrementalmerkletree::frontier::NonEmptyFrontier<
            orchard::tree::MerkleHashOrchard,
        >,
        height: BlockHeight,
    ) -> Result<
        Vec<
            incrementalmerkletree::MerklePath<
                orchard::tree::MerkleHashOrchard,
                { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
            >,
        >,
        SqliteClientError,
    > {
        wallet::commitment_tree::generate_orchard_witnesses_at_historical_height(
            self.conn.borrow(),
            note_positions,
            frontier_at_height,
            height,
        )
    }

    /// Generates Ironwood Merkle witnesses at a historical height.
    ///
    /// Loads the wallet's Ironwood shard data into an ephemeral in-memory
    /// `ShardStore`, inserts the provided frontier at `height` as a checkpoint,
    /// and generates a witness for each of the given note positions.
    ///
    /// The caller must provide the valid frontier at the given height. The wallet DB
    /// is strictly read-only; shard data is read but not modified.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`SqliteClientError::CommitmentTree`] if reading the wallet's shard
    ///   or cap data fails, or if the shard data reconstructed from the
    ///   wallet is internally inconsistent at a node the computation
    ///   requires.
    /// - [`SqliteClientError::HistoricalFrontierInvalid`] if
    ///   `frontier_at_height` is inconsistent with the shard data
    ///   reconstructed from the wallet at `height`.
    /// - [`SqliteClientError::HistoricalWitnessUnavailable`] if a witness
    ///   cannot be generated for one of `note_positions` at `height` (most
    ///   commonly because the wallet has not yet synced through that
    ///   height).
    pub fn generate_ironwood_witnesses_at_historical_height(
        &self,
        note_positions: &[Position],
        frontier_at_height: incrementalmerkletree::frontier::NonEmptyFrontier<
            orchard::tree::MerkleHashOrchard,
        >,
        height: BlockHeight,
    ) -> Result<
        Vec<
            incrementalmerkletree::MerklePath<
                orchard::tree::MerkleHashOrchard,
                { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
            >,
        >,
        SqliteClientError,
    > {
        wallet::commitment_tree::generate_ironwood_witnesses_at_historical_height(
            self.conn.borrow(),
            note_positions,
            frontier_at_height,
            height,
        )
    }
}

/// A handle for the SQLite block source.
pub struct BlockDb(rusqlite::Connection);

impl BlockDb {
    /// Opens a connection to the wallet database stored at the specified path.
    pub fn for_path<P: AsRef<Path>>(path: P) -> Result<Self, rusqlite::Error> {
        rusqlite::Connection::open(path).map(BlockDb)
    }

    #[cfg(any(test, feature = "test-dependencies"))]
    pub(crate) fn from_connection(conn: rusqlite::Connection) -> Self {
        Self(conn)
    }
}

impl BlockSource for BlockDb {
    type Error = SqliteClientError;

    fn with_blocks<F, DbErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        with_row: F,
    ) -> Result<(), data_api::chain::error::Error<DbErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), data_api::chain::error::Error<DbErrT, Self::Error>>,
    {
        chain::blockdb_with_blocks(self, from_height, limit, with_row)
    }
}

/// A block source that reads block data from disk and block metadata from a SQLite database.
///
/// This block source expects each compact block to be stored on disk in the `blocks` subdirectory
/// of the `blockstore_root` path provided at the time of construction. Each block should be
/// written, as the serialized bytes of its protobuf representation, where the path for each block
/// has the pattern:
///
/// `<blockstore_root>/blocks/<block_height>-<block_hash>-compactblock`
///
/// where `<block_height>` is the decimal value of the height at which the block was mined, and
/// `<block_hash>` is the hexadecimal representation of the block hash, as produced by the
/// [`fmt::Display`] implementation for [`zcash_primitives::block::BlockHash`].
///
/// This block source is intended to be used with the following data flow:
/// * When the cache is being filled:
///   * The caller requests the current maximum height at which cached data is available
///     using [`FsBlockDb::get_max_cached_height`]. If no cached data is available, the caller
///     can use the wallet's synced-to height for the following operations instead.
///   * (recommended for privacy) the caller should round the returned height down to some 100- /
///     1000-block boundary.
///   * The caller uses the lightwalletd's `getblock` gRPC method to obtain a stream of blocks.
///     For each block returned, the caller writes the compact block to `blocks_dir` using the
///     path format specified above. It is fine to overwrite an existing block, since block hashes
///     are immutable and collision-resistant.
///   * Once a caller-determined number of blocks have been successfully written to disk, the
///     caller should invoke [`FsBlockDb::write_block_metadata`] with the metadata for each block
///     written to disk.
/// * The cache can then be scanned using the [`BlockSource`] implementation, providing the
///   wallet's synced-to-height as a starting point.
/// * When part of the cache is no longer needed:
///   * The caller determines some height `H` that is the earliest block data it needs to preserve.
///     This might be determined based on where the wallet is fully-synced to, or other heuristics.
///   * The caller searches the defined filesystem folder for all files beginning in `HEIGHT-*` where
///     `HEIGHT < H`, and deletes those files.
///
/// Note: This API is unstable, and may change in the future. In particular, the [`BlockSource`]
/// API and the above description currently assume that scanning is performed in linear block
/// order; this assumption is likely to be weakened and/or removed in a future update.
#[cfg(feature = "unstable")]
pub struct FsBlockDb {
    conn: rusqlite::Connection,
    blocks_dir: PathBuf,
}

/// Errors that can be generated by the filesystem/sqlite-backed
/// block source.
#[derive(Debug)]
#[cfg(feature = "unstable")]
#[non_exhaustive]
pub enum FsBlockDbError {
    /// Filesystem I/O error.
    Fs(io::Error),
    /// SQLite database error.
    Db(rusqlite::Error),
    /// Protobuf decoding error.
    Protobuf(prost::DecodeError),
    /// The expected block file was not found at the given path.
    MissingBlockPath(PathBuf),
    /// The block store root directory is invalid.
    InvalidBlockstoreRoot(PathBuf),
    /// A block file path within the store is invalid.
    InvalidBlockPath(PathBuf),
    /// Data in the block store is corrupted.
    CorruptedData(String),
    /// The requested block was not found in the cache.
    CacheMiss(BlockHeight),
}

#[cfg(feature = "unstable")]
impl From<io::Error> for FsBlockDbError {
    fn from(err: io::Error) -> Self {
        FsBlockDbError::Fs(err)
    }
}

#[cfg(feature = "unstable")]
impl From<rusqlite::Error> for FsBlockDbError {
    fn from(err: rusqlite::Error) -> Self {
        FsBlockDbError::Db(err)
    }
}

#[cfg(feature = "unstable")]
impl From<prost::DecodeError> for FsBlockDbError {
    fn from(e: prost::DecodeError) -> Self {
        FsBlockDbError::Protobuf(e)
    }
}

#[cfg(feature = "unstable")]
impl FsBlockDb {
    /// Creates a filesystem-backed block store at the given path.
    ///
    /// This will construct or open a SQLite database at the path
    /// `<fsblockdb_root>/blockmeta.sqlite` and will ensure that a directory exists at
    /// `<fsblockdb_root>/blocks` where this block store will expect to find serialized block
    /// files as described for [`FsBlockDb`].
    ///
    /// An application using this constructor should ensure that they call
    /// [`crate::chain::init::init_blockmeta_db`] at application startup to ensure
    /// that the resulting metadata database is properly initialized and has had all required
    /// migrations applied before use.
    pub fn for_path<P: AsRef<Path>>(fsblockdb_root: P) -> Result<Self, FsBlockDbError> {
        let meta = fs::metadata(&fsblockdb_root).map_err(FsBlockDbError::Fs)?;
        if meta.is_dir() {
            let db_path = fsblockdb_root.as_ref().join("blockmeta.sqlite");
            let blocks_dir = fsblockdb_root.as_ref().join("blocks");
            fs::create_dir_all(&blocks_dir)?;
            Ok(FsBlockDb {
                conn: rusqlite::Connection::open(db_path).map_err(FsBlockDbError::Db)?,
                blocks_dir,
            })
        } else {
            Err(FsBlockDbError::InvalidBlockstoreRoot(
                fsblockdb_root.as_ref().to_path_buf(),
            ))
        }
    }

    /// Returns the maximum height of blocks known to the block metadata database.
    pub fn get_max_cached_height(&self) -> Result<Option<BlockHeight>, FsBlockDbError> {
        Ok(chain::blockmetadb_get_max_cached_height(&self.conn)?)
    }

    /// Adds a set of block metadata entries to the metadata database, overwriting any
    /// existing entries at the given block heights.
    ///
    /// This will return an error if any block file corresponding to one of these metadata records
    /// is absent from the blocks directory.
    pub fn write_block_metadata(&self, block_meta: &[BlockMeta]) -> Result<(), FsBlockDbError> {
        for m in block_meta {
            let block_path = m.block_file_path(&self.blocks_dir);
            match fs::metadata(&block_path) {
                Err(e) => {
                    return Err(match e.kind() {
                        io::ErrorKind::NotFound => FsBlockDbError::MissingBlockPath(block_path),
                        _ => FsBlockDbError::Fs(e),
                    });
                }
                Ok(meta) => {
                    if !meta.is_file() {
                        return Err(FsBlockDbError::InvalidBlockPath(block_path));
                    }
                }
            }
        }

        Ok(chain::blockmetadb_insert(&self.conn, block_meta)?)
    }

    /// Returns the metadata for the block with the given height, if it exists in the
    /// database.
    pub fn find_block(&self, height: BlockHeight) -> Result<Option<BlockMeta>, FsBlockDbError> {
        Ok(chain::blockmetadb_find_block(&self.conn, height)?)
    }

    /// Rewinds the BlockMeta Db to the `block_height` provided.
    ///
    /// This doesn't delete any files referenced by the records
    /// stored in BlockMeta.
    ///
    /// If the requested height is greater than or equal to the height
    /// of the last scanned block, or if the DB is empty, this function
    /// does nothing.
    pub fn truncate_to_height(&self, block_height: BlockHeight) -> Result<(), FsBlockDbError> {
        Ok(chain::blockmetadb_truncate_to_height(
            &self.conn,
            block_height,
        )?)
    }
}

#[cfg(feature = "unstable")]
impl BlockSource for FsBlockDb {
    type Error = FsBlockDbError;

    fn with_blocks<F, DbErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        with_row: F,
    ) -> Result<(), data_api::chain::error::Error<DbErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), data_api::chain::error::Error<DbErrT, Self::Error>>,
    {
        fsblockdb_with_blocks(self, from_height, limit, with_row)
    }
}

#[cfg(feature = "unstable")]
impl std::fmt::Display for FsBlockDbError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            FsBlockDbError::Fs(io_error) => {
                write!(f, "Failed to access the file system: {io_error}")
            }
            FsBlockDbError::Db(e) => {
                write!(f, "There was a problem with the sqlite db: {e}")
            }
            FsBlockDbError::Protobuf(e) => {
                write!(f, "Failed to parse protobuf-encoded record: {e}")
            }
            FsBlockDbError::MissingBlockPath(block_path) => {
                write!(
                    f,
                    "CompactBlock file expected but not found at {}",
                    block_path.display(),
                )
            }
            FsBlockDbError::InvalidBlockstoreRoot(fsblockdb_root) => {
                write!(
                    f,
                    "The block storage root {} is not a directory",
                    fsblockdb_root.display(),
                )
            }
            FsBlockDbError::InvalidBlockPath(block_path) => {
                write!(
                    f,
                    "CompactBlock path {} is not a file",
                    block_path.display(),
                )
            }
            FsBlockDbError::CorruptedData(e) => {
                write!(
                    f,
                    "The block cache has corrupted data and this caused an error: {e}",
                )
            }
            FsBlockDbError::CacheMiss(height) => {
                write!(
                    f,
                    "Requested height {height} does not exist in the block cache"
                )
            }
        }
    }
}

#[cfg(test)]
#[macro_use]
extern crate assert_matches;

#[cfg(test)]
mod tests {
    use std::{
        rc::Rc,
        sync::Arc,
        time::{Duration, SystemTime},
    };

    use rusqlite::{
        ToSql, TransactionBehavior, TransactionState, hooks::Authorization, types::Value,
    };
    use secrecy::{ExposeSecret, Secret, SecretVec};
    use uuid::Uuid;
    #[cfg(feature = "orchard")]
    use zcash_client_backend::data_api::error::FindAccountForAddressError;
    use zcash_client_backend::{
        data_api::{
            Account, AccountBirthday, AccountPurpose, AccountSource, MaxSpendMode,
            SAPLING_SHARD_HEIGHT, WalletCommitmentTrees, WalletRead, WalletTest, WalletWrite,
            chain::{ChainState, CommitmentTreeRoot},
            testing::{AddressType, TestBuilder, TestState},
            wallet::ConfirmationsPolicy,
        },
        fees::StandardFeeRule,
        wallet::OvkPolicy,
    };
    use zcash_keys::{
        address::{Address, TransparentReceiver, UnifiedAddress},
        keys::{
            ReceiverRequirement::*, UnifiedAddressRequest, UnifiedFullViewingKey,
            UnifiedIncomingViewingKey, UnifiedSpendingKey,
        },
    };
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{
        consensus, local_consensus::LocalNetwork, value::Zatoshis, zip315::Epoch,
    };
    use zip32::DiversifierIndex;
    #[cfg(feature = "orchard")]
    use {
        zcash_client_backend::data_api::error::Error,
        zcash_protocol::{PoolType, zip315::Parameters as _},
    };

    use crate::{
        AccountUuid, AuthorizerGuard, PUBLIC_VIEWS, WalletDb,
        error::SqliteClientError,
        testing::{
            BlockCache,
            db::{TestDb, TestDbFactory},
        },
        util::{Clock as _, SystemClock},
        wallet::MIN_SHIELDED_DIVERSIFIER_OFFSET,
    };

    use incrementalmerkletree::Hashable as _;
    #[cfg(feature = "unstable")]
    use {
        crate::testing::FsBlockCache, zcash_keys::keys::sapling,
        zcash_protocol::consensus::NetworkConstants,
    };
    #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
    use {
        crate::{AccountRef, wallet::transparent},
        zcash_client_backend::data_api::TransactionExpiry,
        zcash_keys::keys::transparent::NonHardenedChildIndex,
    };
    #[cfg(feature = "transparent-inputs")]
    use {
        crate::{GapLimits, wallet::transparent::transaction_data_requests},
        ::transparent::{
            address::TransparentAddress,
            bundle::{OutPoint, TxOut},
        },
        proptest::prelude::*,
        rusqlite::named_params,
        secp256k1::{PublicKey, SecretKey},
        std::{collections::BTreeSet, num::NonZeroU8},
        zcash_address::unified::testing::arb_zip273_receiver,
        zcash_client_backend::{data_api::TransactionDataRequest, wallet::WalletTransparentOutput},
        zcash_keys::keys::{
            transparent::{
                TransparentKeyScope,
                zip48::{P2shFullViewingKey, P2shKey},
            },
            zip273::receiver_output,
        },
        zcash_primitives::block::testing::arb_block_hash,
        zcash_protocol::{consensus::BlockHeight, value::testing::arb_zatoshis},
    };

    #[test]
    fn get_wallet_recover_until_is_max_across_accounts() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        // The fixture account has no recovery horizon.
        assert_eq!(st.wallet().get_wallet_recover_until().unwrap(), None);
        // The result reflects the maximum recover_until height across accounts.
        st.wallet_mut()
            .conn_mut()
            .execute("UPDATE accounts SET recover_until_height = 123456", [])
            .unwrap();
        assert_eq!(
            st.wallet().get_wallet_recover_until().unwrap(),
            Some(zcash_protocol::consensus::BlockHeight::from_u32(123456))
        );
    }

    /// The name given to an account by the `set_account_name` tests.
    const RENAMED_ACCOUNT_NAME: &str = "Renamed account";

    #[test]
    fn set_account_name_updates_account_name() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account_id = st.test_account().unwrap().id();

        st.wallet_mut()
            .set_account_name(account_id, RENAMED_ACCOUNT_NAME)
            .unwrap();

        let account = st.wallet().get_account(account_id).unwrap().unwrap();
        assert_eq!(account.name(), Some(RENAMED_ACCOUNT_NAME));
    }

    #[test]
    fn set_account_name_replaces_null_name() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account_id = st.test_account().unwrap().id();
        st.wallet_mut()
            .conn_mut()
            .execute("UPDATE accounts SET name = NULL", [])
            .unwrap();
        assert_eq!(
            st.wallet().get_account(account_id).unwrap().unwrap().name(),
            None
        );

        st.wallet_mut()
            .set_account_name(account_id, RENAMED_ACCOUNT_NAME)
            .unwrap();

        let account = st.wallet().get_account(account_id).unwrap().unwrap();
        assert_eq!(account.name(), Some(RENAMED_ACCOUNT_NAME));
    }

    #[test]
    fn set_account_name_rejects_unknown_account() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let result = st
            .wallet_mut()
            .set_account_name(AccountUuid(Uuid::nil()), RENAMED_ACCOUNT_NAME);

        assert_matches!(result, Err(SqliteClientError::AccountUnknown));
    }

    #[test]
    fn set_account_name_preserves_keys_and_birthday() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account_id = st.test_account().unwrap().id();
        let network = *st.network();
        let before = st.wallet().get_account(account_id).unwrap().unwrap();

        st.wallet_mut()
            .set_account_name(account_id, RENAMED_ACCOUNT_NAME)
            .unwrap();

        let after = st.wallet().get_account(account_id).unwrap().unwrap();
        assert_eq!(
            after.ufvk().map(|ufvk| ufvk.encode(&network)),
            before.ufvk().map(|ufvk| ufvk.encode(&network))
        );
        assert_eq!(
            after.uivk().encode(&network),
            before.uivk().encode(&network)
        );
        assert_eq!(after.birthday_height(), before.birthday_height());
        assert_eq!(after.source(), before.source());
    }

    /// The length in bytes of the seeds from which the `set_account_name` tests derive
    /// their accounts.
    const SET_ACCOUNT_NAME_SEED_LEN: usize = 32;

    /// The fill byte of the seed for the first of two accounts in a `set_account_name` test.
    const FIRST_ACCOUNT_SEED_BYTE: u8 = 0;

    /// The fill byte of the seed for the second of two accounts in a `set_account_name`
    /// test; differs from [`FIRST_ACCOUNT_SEED_BYTE`] so the accounts do not collide.
    const SECOND_ACCOUNT_SEED_BYTE: u8 = 1;

    /// The initial name of the first of two accounts in a `set_account_name` test.
    const FIRST_ACCOUNT_NAME: &str = "first";

    /// The initial name of the second of two accounts in a `set_account_name` test.
    const SECOND_ACCOUNT_NAME: &str = "second";

    /// An account name made of non-ASCII characters, including one outside the Basic
    /// Multilingual Plane.
    const UNICODE_ACCOUNT_NAME: &str = "Ünïcødé 🔐";

    /// The empty account name.
    const EMPTY_ACCOUNT_NAME: &str = "";

    #[test]
    fn set_account_name_only_renames_the_given_account() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let first_seed = Secret::new(vec![FIRST_ACCOUNT_SEED_BYTE; SET_ACCOUNT_NAME_SEED_LEN]);
        let second_seed = Secret::new(vec![SECOND_ACCOUNT_SEED_BYTE; SET_ACCOUNT_NAME_SEED_LEN]);
        let (first_id, _) = st
            .wallet_mut()
            .create_account(FIRST_ACCOUNT_NAME, &first_seed, &birthday, None)
            .unwrap();
        let (second_id, _) = st
            .wallet_mut()
            .create_account(SECOND_ACCOUNT_NAME, &second_seed, &birthday, None)
            .unwrap();

        st.wallet_mut()
            .set_account_name(first_id, RENAMED_ACCOUNT_NAME)
            .unwrap();

        let first = st.wallet().get_account(first_id).unwrap().unwrap();
        let second = st.wallet().get_account(second_id).unwrap().unwrap();
        assert_eq!(first.name(), Some(RENAMED_ACCOUNT_NAME));
        assert_eq!(second.name(), Some(SECOND_ACCOUNT_NAME));
    }

    #[test]
    fn set_account_name_allows_duplicate_names() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let first_seed = Secret::new(vec![FIRST_ACCOUNT_SEED_BYTE; SET_ACCOUNT_NAME_SEED_LEN]);
        let second_seed = Secret::new(vec![SECOND_ACCOUNT_SEED_BYTE; SET_ACCOUNT_NAME_SEED_LEN]);
        let (first_id, _) = st
            .wallet_mut()
            .create_account(FIRST_ACCOUNT_NAME, &first_seed, &birthday, None)
            .unwrap();
        let (second_id, _) = st
            .wallet_mut()
            .create_account(SECOND_ACCOUNT_NAME, &second_seed, &birthday, None)
            .unwrap();

        st.wallet_mut()
            .set_account_name(first_id, RENAMED_ACCOUNT_NAME)
            .unwrap();
        st.wallet_mut()
            .set_account_name(second_id, RENAMED_ACCOUNT_NAME)
            .unwrap();

        let first = st.wallet().get_account(first_id).unwrap().unwrap();
        let second = st.wallet().get_account(second_id).unwrap().unwrap();
        assert_eq!(first.name(), Some(RENAMED_ACCOUNT_NAME));
        assert_eq!(second.name(), Some(RENAMED_ACCOUNT_NAME));
    }

    #[test]
    fn set_account_name_renames_an_imported_view_only_account_to_any_text() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let seed = Secret::new(vec![FIRST_ACCOUNT_SEED_BYTE; SET_ACCOUNT_NAME_SEED_LEN]);
        let usk = UnifiedSpendingKey::from_seed(
            st.network(),
            seed.expose_secret(),
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let account = st
            .wallet_mut()
            .import_account_ufvk(
                FIRST_ACCOUNT_NAME,
                &ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap();
        let account_id = account.id();
        assert_matches!(
            account.source(),
            AccountSource::Imported {
                purpose: AccountPurpose::ViewOnly,
                ..
            }
        );

        // The final step renames the account to the name it already has, which must
        // still succeed rather than report the account as unknown.
        for name in [UNICODE_ACCOUNT_NAME, EMPTY_ACCOUNT_NAME, EMPTY_ACCOUNT_NAME] {
            st.wallet_mut().set_account_name(account_id, name).unwrap();

            let renamed = st.wallet().get_account(account_id).unwrap().unwrap();
            assert_eq!(renamed.name(), Some(name));
            assert_eq!(renamed.source(), account.source());
        }
    }

    #[test]
    fn get_subtree_root_round_trips_put_subtree_roots() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let root = ::sapling::Node::empty_root(SAPLING_SHARD_HEIGHT.into());
        st.wallet_mut()
            .db_mut()
            .put_sapling_subtree_roots(
                0,
                &[CommitmentTreeRoot::from_parts(
                    zcash_protocol::consensus::BlockHeight::from_u32(500_000),
                    root,
                )],
            )
            .unwrap();
        assert_eq!(
            st.wallet_mut()
                .db_mut()
                .get_sapling_subtree_root(0)
                .unwrap(),
            Some(root)
        );
        assert_eq!(
            st.wallet_mut()
                .db_mut()
                .get_sapling_subtree_root(1)
                .unwrap(),
            None
        );
    }

    /// Builds a test wallet with a single account and an application-owned extension
    /// table (`ext_test_notes`), simulating an external migration having created it.
    fn ext_test_state() -> TestState<(), TestDb, LocalNetwork> {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        st.wallet_mut()
            .conn_mut()
            .execute_batch(
                "CREATE TABLE ext_test_notes (account_uuid BLOB NOT NULL, note TEXT NOT NULL);",
            )
            .unwrap();
        st
    }

    /// Returns an owned seed and birthday suitable for creating a second account, released
    /// from any borrow of `st` so the wallet may be borrowed mutably afterwards.
    fn account_creation_inputs(
        st: &TestState<(), TestDb, LocalNetwork>,
    ) -> (SecretVec<u8>, AccountBirthday) {
        let birthday = st.test_account().unwrap().birthday().clone();
        let seed = SecretVec::new(st.test_seed().unwrap().expose_secret().to_vec());
        (seed, birthday)
    }

    #[test]
    fn transactionally_with_extension_commits_both() {
        let mut st = ext_test_state();
        let (seed, birthday) = account_creation_inputs(&st);

        let new_account = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension::<_, _, SqliteClientError>(|wdb, ext| {
                let (account_id, _usk) = wdb.create_account("second", &seed, &birthday, None)?;
                ext.execute(
                    "INSERT INTO ext_test_notes (account_uuid, note) VALUES (?1, ?2)",
                    (account_id.expose_uuid(), "hello"),
                )?;
                Ok(account_id)
            })
            .unwrap();

        // The wallet write persisted.
        let account_exists: bool = st
            .wallet()
            .conn()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM accounts WHERE uuid = ?1)",
                [new_account.expose_uuid()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(account_exists);

        // The extension write persisted, in the same transaction.
        let note: String = st
            .wallet()
            .conn()
            .query_row(
                "SELECT note FROM ext_test_notes WHERE account_uuid = ?1",
                [new_account.expose_uuid()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(note, "hello");
    }

    #[test]
    fn transactionally_with_extension_rolls_back_on_error() {
        let mut st = ext_test_state();
        let (seed, birthday) = account_creation_inputs(&st);

        let accounts_before: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            .unwrap();

        let result: Result<(), SqliteClientError> = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension(|wdb, ext| {
                let (account_id, _usk) = wdb.create_account("second", &seed, &birthday, None)?;
                ext.execute(
                    "INSERT INTO ext_test_notes (account_uuid, note) VALUES (?1, ?2)",
                    (account_id.expose_uuid(), "hello"),
                )?;
                // Fail after both writes; everything in this transaction must roll back.
                Err(SqliteClientError::AccountUnknown)
            });
        assert_matches!(result, Err(SqliteClientError::AccountUnknown));

        // Neither the wallet write nor the extension write persisted.
        let accounts_after: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(accounts_before, accounts_after);
        let ext_rows: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM ext_test_notes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(ext_rows, 0);
    }

    #[test]
    fn transactionally_with_extension_denies_wallet_table_write() {
        let mut st = ext_test_state();

        let accounts_before: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            .unwrap();

        let result: Result<(), SqliteClientError> = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension(|_wdb, ext| {
                // Deleting from a wallet-owned table is denied by the authorizer.
                ext.execute("DELETE FROM accounts", [])?;
                Ok(())
            });
        assert!(result.is_err());

        // The wallet handle remains usable, and the denied statement had no effect: the
        // account is still present and a fresh wallet read succeeds.
        let accounts_after: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(accounts_before, accounts_after);
        assert!(!st.wallet().get_account_ids().unwrap().is_empty());
    }

    #[test]
    fn denied_extension_statement_does_not_restrict_later_wallet_writes() {
        let mut st = ext_test_state();
        let (seed, birthday) = account_creation_inputs(&st);

        let (denied, exp_account) = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension::<_, _, SqliteClientError>(|wdb, ext| {
                let denied = ext.execute("DELETE FROM accounts", []);
                let (account_id, _usk) = wdb.create_account("second", &seed, &birthday, None)?;
                Ok((denied, account_id))
            })
            .unwrap();
        let accounts = st.wallet().get_account_ids().unwrap();

        assert!(denied.is_err());
        assert!(accounts.contains(&exp_account));
    }

    #[test]
    fn transactionally_with_extension_denies_transaction_control() {
        let mut st = ext_test_state();

        let result: Result<(), SqliteClientError> = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension(|_wdb, ext| {
                // Transaction-control statements are denied so extension SQL cannot break
                // out of the enclosing transaction.
                ext.execute("COMMIT", [])?;
                Ok(())
            });
        assert!(result.is_err());

        // The wallet handle remains usable afterwards.
        assert!(!st.wallet().get_account_ids().unwrap().is_empty());
    }

    #[test]
    fn with_extension_reader_reads_public_views_and_extension_tables() {
        let mut st = ext_test_state();
        let account = st.test_account().unwrap().id();
        st.wallet_mut()
            .conn_mut()
            .execute(
                "INSERT INTO ext_test_notes (account_uuid, note) VALUES (?1, ?2)",
                (account.expose_uuid(), "hello"),
            )
            .unwrap();

        let (transactions, outputs, notes) = st
            .wallet_mut()
            .db_mut()
            .with_extension_reader::<_, _, rusqlite::Error>(|reader| {
                // Both public views read wallet-owned tables to produce their rows; those
                // reads are the views' own, not the caller's.
                let transactions: i64 =
                    reader
                        .query_row("SELECT COUNT(*) FROM v_transactions", [], |row| row.get(0))?;
                let outputs: i64 =
                    reader.query_row("SELECT COUNT(*) FROM v_tx_outputs", [], |row| row.get(0))?;
                let mut stmt = reader.prepare("SELECT note FROM ext_test_notes ORDER BY note")?;
                let notes = stmt
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((transactions, outputs, notes))
            })
            .unwrap();
        assert_eq!(transactions, 0);
        assert_eq!(outputs, 0);
        assert_eq!(notes, vec!["hello".to_string()]);
    }

    #[test]
    fn with_extension_reader_denies_reads_of_internal_schema() {
        let mut st = ext_test_state();

        for sql in [
            "SELECT uuid FROM accounts",
            "SELECT raw FROM transactions",
            "SELECT hash FROM blocks",
            "SELECT value FROM v_received_outputs",
            "SELECT name FROM sqlite_master",
            "SELECT name FROM pragma_table_info('accounts')",
        ] {
            let result: Result<(), rusqlite::Error> =
                st.wallet_mut().db_mut().with_extension_reader(|reader| {
                    reader.prepare(sql)?;
                    Ok(())
                });
            assert_matches!(
                result,
                Err(rusqlite::Error::SqliteFailure(e, _))
                    if e.code == rusqlite::ErrorCode::AuthorizationForStatementDenied,
                "{sql} was not denied"
            );
        }

        // The wallet handle remains usable afterwards.
        assert!(!st.wallet_mut().get_account_ids().unwrap().is_empty());
    }

    #[test]
    fn with_extension_reader_checks_a_statements_own_ctes() {
        let mut st = ext_test_state();

        // A common table expression reports its own name as the accessor of the reads it
        // makes. The public views do not make these reads under these names, so they are
        // denied.
        for sql in [
            "WITH x AS (SELECT uuid FROM accounts) SELECT * FROM x",
            "WITH unioned AS (SELECT hash FROM blocks) SELECT * FROM unioned",
        ] {
            let result: Result<(), rusqlite::Error> =
                st.wallet_mut().db_mut().with_extension_reader(|reader| {
                    reader.prepare(sql)?;
                    Ok(())
                });
            assert_matches!(
                result,
                Err(rusqlite::Error::SqliteFailure(e, _))
                    if e.code == rusqlite::ErrorCode::AuthorizationForStatementDenied,
                "{sql} was not denied"
            );
        }

        // A common table expression over a public view or an extension table is permitted,
        // including one that SQLite does not flatten into the statement that uses it.
        for sql in [
            "WITH x AS (SELECT txid FROM v_transactions) SELECT COUNT(*) FROM x",
            "WITH x AS (SELECT DISTINCT txid FROM v_transactions) SELECT COUNT(*) FROM x",
            "WITH x AS (SELECT note FROM ext_test_notes LIMIT 5) SELECT COUNT(*) FROM x",
        ] {
            let result: Result<(), rusqlite::Error> =
                st.wallet_mut().db_mut().with_extension_reader(|reader| {
                    reader.prepare(sql)?;
                    Ok(())
                });
            assert_matches!(result, Ok(()), "{sql} was denied");
        }

        // The wallet handle remains usable afterwards.
        assert!(!st.wallet_mut().get_account_ids().unwrap().is_empty());
    }

    #[test]
    fn with_extension_reader_reads_every_column_of_each_public_view() {
        let mut st = ext_test_state();

        for view in PUBLIC_VIEWS {
            let columns = st
                .wallet_mut()
                .db_mut()
                .with_extension_reader::<_, _, rusqlite::Error>(|reader| {
                    let stmt = reader.prepare(&format!("SELECT * FROM {view}"))?;
                    Ok(stmt.column_names().map(String::from).collect::<Vec<_>>())
                })
                .unwrap();
            assert!(!columns.is_empty());

            // The reads that SQLite reports for a view depend on the columns that the
            // statement selects from it, so each column is also selected alone.
            for selection in columns.iter().map(String::as_str).chain(["COUNT(*)"]) {
                let result: Result<(), rusqlite::Error> =
                    st.wallet_mut().db_mut().with_extension_reader(|reader| {
                        reader.prepare(&format!("SELECT {selection} FROM {view}"))?;
                        Ok(())
                    });
                assert_matches!(result, Ok(()), "{selection} of {view} was not readable");
            }
        }
    }

    #[test]
    fn with_extension_reader_filters_by_a_list_of_values() {
        let mut st = ext_test_state();
        for note in ["a", "b", "c"] {
            st.wallet_mut()
                .conn_mut()
                .execute(
                    "INSERT INTO ext_test_notes (account_uuid, note) VALUES (x'00', ?1)",
                    [note],
                )
                .unwrap();
        }
        let exp_notes = vec!["a".to_string(), "c".to_string()];

        let array = Rc::new(
            exp_notes
                .iter()
                .cloned()
                .map(Value::from)
                .collect::<Vec<_>>(),
        );
        let (from_array, from_json_each, from_json_tree) = st
            .wallet_mut()
            .db_mut()
            .with_extension_reader::<_, _, rusqlite::Error>(|reader| {
                let notes = |sql: &str, list: &dyn ToSql| {
                    reader
                        .prepare(sql)?
                        .query_map([list], |row| row.get::<_, String>(0))?
                        .collect::<Result<Vec<_>, _>>()
                };
                Ok((
                    notes(
                        "SELECT note FROM ext_test_notes WHERE note IN rarray(?1) ORDER BY note",
                        &array,
                    )?,
                    notes(
                        "SELECT note FROM ext_test_notes
                         WHERE note IN (SELECT value FROM json_each(?1)) ORDER BY note",
                        &r#"["a", "c"]"#,
                    )?,
                    notes(
                        "SELECT note FROM ext_test_notes
                         WHERE note IN (SELECT atom FROM json_tree(?1)) ORDER BY note",
                        &r#"{"x": ["a", {"y": "c"}]}"#,
                    )?,
                ))
            })
            .unwrap();

        assert_eq!(from_array, exp_notes);
        assert_eq!(from_json_each, exp_notes);
        assert_eq!(from_json_tree, exp_notes);
    }

    /// Records a documented limit of the [`ExtensionReader`] policy: a statement can count the
    /// rows of a table that it reads no column of. The same allowance must not run a `PRAGMA`
    /// through the table-valued function that SQLite provides for it.
    #[test]
    fn with_extension_reader_allows_only_row_counts_of_internal_tables() {
        let mut st = ext_test_state();

        let accounts: Result<i64, rusqlite::Error> =
            st.wallet_mut().db_mut().with_extension_reader(|reader| {
                reader.query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            });
        assert_matches!(accounts, Ok(1));

        let pragma: Result<i64, rusqlite::Error> =
            st.wallet_mut().db_mut().with_extension_reader(|reader| {
                reader.query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('accounts')",
                    [],
                    |row| row.get(0),
                )
            });
        assert_matches!(pragma, Err(rusqlite::Error::SqliteFailure(_, _)));
    }

    /// Records a documented limit of the [`ExtensionReader`] policy: SQLite reports only the
    /// name of a common table expression, so the authorizer cannot tell one that has the name
    /// of a public view from the view itself.
    #[test]
    fn with_extension_reader_allows_a_cte_that_has_the_name_of_a_public_view() {
        let mut st = ext_test_state();

        let result: Result<(), rusqlite::Error> =
            st.wallet_mut().db_mut().with_extension_reader(|reader| {
                reader.prepare(
                    "WITH v_transactions AS (SELECT raw FROM transactions)
                     SELECT raw FROM v_transactions",
                )?;
                Ok(())
            });
        assert_matches!(result, Ok(()));

        // A column that no public view reads is denied under the same name.
        let result: Result<(), rusqlite::Error> =
            st.wallet_mut().db_mut().with_extension_reader(|reader| {
                reader.prepare(
                    "WITH v_transactions AS (SELECT ufvk FROM accounts)
                     SELECT ufvk FROM v_transactions",
                )?;
                Ok(())
            });
        assert_matches!(
            result,
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::AuthorizationForStatementDenied
        );
    }

    #[test]
    fn with_extension_reader_takes_no_write_lock_on_an_immediate_connection() {
        let mut st = ext_test_state();
        st.wallet_mut()
            .conn_mut()
            .set_transaction_behavior(TransactionBehavior::Immediate);

        let state = st
            .wallet_mut()
            .db_mut()
            .with_extension_reader::<_, _, rusqlite::Error>(|reader| {
                reader.query_row("SELECT COUNT(*) FROM v_transactions", [], |_| Ok(()))?;
                reader.conn.transaction_state(Some("main"))
            })
            .unwrap();
        assert_eq!(state, TransactionState::Read);
    }

    #[test]
    fn with_extension_reader_refuses_an_extension_view_over_internal_schema() {
        let mut st = ext_test_state();
        st.wallet_mut()
            .conn_mut()
            .execute_batch("CREATE VIEW ext_test_accounts AS SELECT uuid FROM accounts;")
            .unwrap();

        // The view is named by the `ext_` prefix, but it reads `accounts` in a way no
        // public view does.
        let result: Result<(), rusqlite::Error> =
            st.wallet_mut().db_mut().with_extension_reader(|reader| {
                reader.prepare("SELECT uuid FROM ext_test_accounts")?;
                Ok(())
            });
        assert_matches!(
            result,
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::AuthorizationForStatementDenied
        );

        // The wallet handle remains usable afterwards.
        assert!(!st.wallet_mut().get_account_ids().unwrap().is_empty());
    }

    #[test]
    fn with_extension_reader_denies_every_write() {
        let mut st = ext_test_state();

        for sql in [
            "INSERT INTO ext_test_notes (account_uuid, note) VALUES (x'00', 'no')",
            "DELETE FROM ext_test_notes",
            "DELETE FROM accounts",
            "CREATE TABLE ext_other (x INTEGER)",
            "PRAGMA user_version = 7",
            "COMMIT",
        ] {
            let result: Result<(), rusqlite::Error> =
                st.wallet_mut().db_mut().with_extension_reader(|reader| {
                    reader.prepare(sql)?;
                    Ok(())
                });
            assert_matches!(
                result,
                Err(rusqlite::Error::SqliteFailure(e, _))
                    if e.code == rusqlite::ErrorCode::AuthorizationForStatementDenied,
                "{sql} was not denied"
            );
        }

        // The denied statements had no effect, and the handle remains usable afterwards.
        let notes: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM ext_test_notes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(notes, 0);
        assert!(!st.wallet_mut().get_account_ids().unwrap().is_empty());
    }

    #[test]
    fn with_extension_reader_applies_its_policy_when_a_statement_is_recompiled() {
        let st = ext_test_state();
        st.wallet()
            .conn()
            .execute_batch("CREATE VIEW ext_test_summary AS SELECT 1 AS id;")
            .unwrap();

        // A second connection can only open a wallet database that is stored in a file.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.sqlite");
        st.wallet()
            .conn()
            .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
            .unwrap();
        let mut db = WalletDb::for_path(&path, *st.network(), SystemClock, rand::rng()).unwrap();

        let result: Result<i64, rusqlite::Error> = db.with_extension_reader(|reader| {
            let mut stmt = reader.prepare("SELECT id FROM ext_test_summary")?;
            rusqlite::Connection::open(&path)?.execute_batch(
                "DROP VIEW ext_test_summary;
                 CREATE VIEW ext_test_summary AS SELECT COUNT(uuid) AS id FROM accounts;",
            )?;
            stmt.query_row([], |row| row.get(0))
        });
        assert_matches!(
            result,
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::AuthorizationForStatementDenied
        );
    }

    #[test]
    fn with_extension_reader_does_not_restrict_later_writes() {
        let mut st = ext_test_state();

        // The restriction ends when the closure succeeds, and when it returns an error.
        for (sql, exp_success) in [("SELECT 1", true), ("SELECT uuid FROM accounts", false)] {
            let result: Result<(), rusqlite::Error> = st
                .wallet_mut()
                .db_mut()
                .with_extension_reader(|reader| reader.query_row(sql, [], |_| Ok(())));
            assert_eq!(result.is_ok(), exp_success);

            assert!(st.wallet().conn().is_autocommit());
            st.wallet_mut()
                .conn_mut()
                .execute(
                    "INSERT INTO ext_test_notes (account_uuid, note) VALUES (x'00', 'after')",
                    [],
                )
                .unwrap();
        }
    }

    #[test]
    fn authorizer_guard_removes_its_authorizer_when_dropped() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        // The authorizer owns `owned`, so `owned` lives as long as the authorizer is installed.
        let owned = Arc::new(());
        let observer = Arc::downgrade(&owned);

        let guard = AuthorizerGuard::install(&mut conn, move |_| {
            let _owned = &owned;
            Authorization::Allow
        })
        .unwrap();
        assert!(observer.upgrade().is_some());

        drop(guard);
        assert!(observer.upgrade().is_none());
    }

    #[test]
    fn validate_seed() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().unwrap();

        assert!({
            st.wallet()
                .validate_seed(account.id(), st.test_seed().unwrap())
                .unwrap()
        });

        // check that passing an invalid account results in a failure
        assert!({
            let wrong_account_uuid = AccountUuid(Uuid::nil());
            !st.wallet()
                .validate_seed(wrong_account_uuid, st.test_seed().unwrap())
                .unwrap()
        });

        // check that passing an invalid seed results in a failure
        assert!({
            !st.wallet()
                .validate_seed(account.id(), &SecretVec::new(vec![1u8; 32]))
                .unwrap()
        });
    }

    /// The Sapling activation height of every network that [`epoch_test_network`] returns, and the
    /// birthday of the test account on such a network.
    #[cfg(feature = "orchard")]
    const EPOCH_TEST_BIRTHDAY: consensus::BlockHeight = consensus::BlockHeight::from_u32(100_000);

    /// Returns a network on which Sapling activates at [`EPOCH_TEST_BIRTHDAY`], NU5 at `nu5`, and
    /// NU8 at `nu8`.
    #[cfg(feature = "orchard")]
    fn epoch_test_network(
        nu5: consensus::BlockHeight,
        nu8: consensus::BlockHeight,
    ) -> LocalNetwork {
        LocalNetwork::new(&[
            (
                consensus::NetworkUpgrade::Overwinter,
                consensus::BlockHeight::from_u32(1),
            ),
            (consensus::NetworkUpgrade::Sapling, EPOCH_TEST_BIRTHDAY),
            (consensus::NetworkUpgrade::Nu5, nu5),
            (consensus::NetworkUpgrade::Nu8, nu8),
        ])
        .expect("the network upgrades activate in order")
    }

    /// Returns a wallet on `network` that has one account, born at [`EPOCH_TEST_BIRTHDAY`].
    #[cfg(feature = "orchard")]
    fn epoch_test_state(network: LocalNetwork) -> TestState<(), TestDb, LocalNetwork> {
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build()
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn the_default_address_of_an_account_has_the_receivers_of_its_birthday_epoch() {
        let later = EPOCH_TEST_BIRTHDAY + 100;
        for (network, exp_sapling) in [
            // Unified Addresses did not exist at the birthday.
            (epoch_test_network(later, later + 100), true),
            (epoch_test_network(EPOCH_TEST_BIRTHDAY, later), true),
            (
                epoch_test_network(EPOCH_TEST_BIRTHDAY, EPOCH_TEST_BIRTHDAY),
                false,
            ),
        ] {
            let st = epoch_test_state(network);
            let account = st.test_account().cloned().unwrap();

            let addresses = st.wallet().list_addresses(account.id()).unwrap();
            let default_address = addresses
                .iter()
                .find_map(|info| match info.address() {
                    Address::Unified(ua) => Some(ua),
                    _ => None,
                })
                .expect("the wallet stores a default address");

            assert!(default_address.has_orchard());
            assert_eq!(default_address.has_sapling(), exp_sapling);
        }
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn an_address_of_an_earlier_epoch_is_current_until_the_wallet_generates_another() {
        let nu8 = EPOCH_TEST_BIRTHDAY + 100;
        let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, nu8);
        let mut st = epoch_test_state(network);
        let account = st.test_account().cloned().unwrap();
        st.wallet_mut().update_chain_tip(nu8).unwrap();
        let epoch = network.epoch(nu8).expect("NU5 is active");
        let request = UnifiedAddressRequest::AllAvailableKeys(epoch);

        let earlier = st
            .wallet()
            .get_last_generated_address_matching(account.id(), request)
            .unwrap()
            .expect("the default address matches the request");
        let pruned = earlier
            .prune_to_request(request)
            .expect("the address has an Orchard receiver");
        let (generated, _) = st
            .wallet_mut()
            .get_next_available_address(account.id(), request)
            .unwrap()
            .expect("the account exists");
        let current = st
            .wallet()
            .get_last_generated_address_matching(account.id(), request)
            .unwrap();

        assert_eq!(epoch, Epoch::Zip219);
        assert!(earlier.has_sapling());
        assert!(!pruned.has_sapling());
        assert_eq!(pruned.orchard(), earlier.orchard());
        assert_eq!(pruned.transparent(), earlier.transparent());
        assert!(!generated.has_sapling());
        assert_eq!(current, Some(generated));
    }

    /// Imports the viewing key of a fixed seed into a new wallet on `network`, with a birthday at
    /// `birthday`, and returns the wallet and the account.
    #[cfg(feature = "orchard")]
    fn epoch_test_import(
        network: LocalNetwork,
        birthday: consensus::BlockHeight,
    ) -> (TestState<(), TestDb, LocalNetwork>, AccountUuid) {
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let ufvk = UnifiedSpendingKey::from_seed(&network, &[0; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let account = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &ufvk,
                &empty_birthday_at(birthday),
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap();
        (st, account.id())
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn two_accounts_with_one_key_and_different_birthdays_have_the_same_default_address() {
        let nu5 = EPOCH_TEST_BIRTHDAY + 100;
        let nu8 = nu5 + 100;
        let network = epoch_test_network(nu5, nu8);
        let wallets = [EPOCH_TEST_BIRTHDAY + 1, nu5, nu8]
            .map(|birthday| epoch_test_import(network, birthday));

        let default_at = |height| {
            let defaults = wallets
                .each_ref()
                .map(|(st, account)| st.wallet().get_default_address(*account, height).unwrap());
            assert!(defaults.iter().all(|address| address == &defaults[0]));
            defaults[0].clone()
        };

        assert_eq!(default_at(EPOCH_TEST_BIRTHDAY - 1), None);
        let Some(Address::Sapling(sapling)) = default_at(nu5 - 1) else {
            panic!("the default address before NU5 is a bare Sapling address");
        };
        let Some(Address::Unified(before_nu8)) = default_at(nu8 - 1) else {
            panic!("the default address from NU5 is a Unified Address");
        };
        let Some(Address::Unified(from_nu8)) = default_at(nu8) else {
            panic!("the default address from NU8 is a Unified Address");
        };
        assert_eq!(before_nu8.sapling(), Some(&*sapling));
        assert_eq!(from_nu8.sapling(), None);
        assert!(from_nu8.has_orchard());
        assert_eq!(from_nu8.orchard(), before_nu8.orchard());
        assert_eq!(from_nu8.transparent(), before_nu8.transparent());
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn a_request_for_the_address_of_an_unknown_account_is_an_error() {
        let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, EPOCH_TEST_BIRTHDAY);
        let st = epoch_test_state(network);
        let unknown = AccountUuid(Uuid::nil());

        assert_matches!(
            st.wallet()
                .get_default_address(unknown, EPOCH_TEST_BIRTHDAY),
            Err(SqliteClientError::AccountUnknown)
        );
        assert_matches!(
            st.wallet()
                .get_last_generated_address(unknown, EPOCH_TEST_BIRTHDAY),
            Err(SqliteClientError::AccountUnknown)
        );
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn the_last_generated_address_has_the_receivers_of_the_requested_height() {
        let nu8 = EPOCH_TEST_BIRTHDAY + 100;
        let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, nu8);
        let mut st = epoch_test_state(network);
        let account = st.test_account().unwrap().id();
        let tip = nu8 - 50;
        st.wallet_mut().update_chain_tip(tip).unwrap();
        let default_type = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
        let (generated, _) = st
            .wallet_mut()
            .get_next_available_address(account, default_type)
            .unwrap()
            .unwrap();
        // An address that a custom request gives is not a default-type address.
        st.wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::ORCHARD)
            .unwrap()
            .unwrap();
        let last_at = |height| {
            st.wallet()
                .get_last_generated_address(account, height)
                .unwrap()
        };
        let default_at = |height| st.wallet().get_default_address(account, height).unwrap();

        assert_eq!(last_at(EPOCH_TEST_BIRTHDAY - 1), None);
        assert!(default_at(tip - 1).is_some());
        assert_eq!(last_at(tip - 1), default_at(tip - 1));
        assert_eq!(last_at(tip), Some(Address::from(generated.clone())));
        assert_eq!(
            last_at(nu8),
            generated
                .prune_to_request(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip219))
                .map(Address::from)
        );
        // The wallet still returns the address as the wallet recorded it.
        assert_eq!(
            st.wallet()
                .get_last_generated_address_matching(account, default_type)
                .unwrap(),
            Some(generated)
        );
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn a_default_type_request_at_the_index_of_an_address_of_another_epoch_gives_the_current_form() {
        let nu8 = EPOCH_TEST_BIRTHDAY + 100;
        let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, nu8);
        let mut st = epoch_test_state(network);
        let account = st.test_account().cloned().unwrap();
        st.wallet_mut().update_chain_tip(nu8).unwrap();
        let earlier = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
        let current = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip219);
        let (recorded, index) = account
            .usk()
            .to_unified_full_viewing_key()
            .default_address(earlier)
            .unwrap();
        let addresses_before = st.wallet().list_addresses(account.id()).unwrap();

        let given = st
            .wallet_mut()
            .get_address_for_index(account.id(), index, current)
            .unwrap();
        let custom = st.wallet_mut().get_address_for_index(
            account.id(),
            index,
            UnifiedAddressRequest::ORCHARD,
        );

        assert_eq!(given, recorded.prune_to_request(current));
        assert_matches!(
            custom,
            Err(SqliteClientError::DiversifierIndexReuse(i, address))
                if i == index && *address == recorded
        );
        let addresses_after = st.wallet().list_addresses(account.id()).unwrap();
        assert_eq!(
            addresses_before
                .iter()
                .map(|a| a.address())
                .collect::<Vec<_>>(),
            addresses_after
                .iter()
                .map(|a| a.address())
                .collect::<Vec<_>>()
        );
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn an_account_whose_key_gains_a_sapling_item_exposes_its_new_default_address() {
        let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, EPOCH_TEST_BIRTHDAY + 100);
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let request = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
        let (ufvk, exp_address) = (0..=u8::MAX)
            .find_map(|seed_byte| {
                let ufvk = UnifiedSpendingKey::from_seed(
                    &network,
                    &[seed_byte; 32],
                    zip32::AccountId::ZERO,
                )
                .ok()?
                .to_unified_full_viewing_key();
                let (address, index) = ufvk.default_address(request).ok()?;
                (index != DiversifierIndex::new()).then_some((ufvk, address))
            })
            .expect("about half of all Sapling keys have an invalid diversifier at index 0");
        let without_sapling = UnifiedFullViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            ufvk.p2pkh().cloned(),
            None,
            ufvk.orchard().cloned(),
        )
        .unwrap();
        let birthday = empty_birthday_at(EPOCH_TEST_BIRTHDAY + 1);
        let mut import = |key: &UnifiedFullViewingKey| {
            let account = st
                .wallet_mut()
                .import_account_ufvk("", key, &birthday, AccountPurpose::ViewOnly, None)
                .unwrap()
                .id();
            let is_exposed = st
                .wallet()
                .list_addresses(account)
                .unwrap()
                .iter()
                .any(|info| info.address() == &Address::from(exp_address.clone()));
            (account, is_exposed)
        };

        let (account, exposed_before) = import(&without_sapling);
        let (upgraded, exposed_after) = import(&ufvk);

        assert_eq!(account, upgraded);
        assert!(!exposed_before);
        assert!(exposed_after);
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn when_the_wallet_cannot_record_the_new_default_address_the_account_keeps_its_earlier_key() {
        let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, EPOCH_TEST_BIRTHDAY + 100);
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let request = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
        let ufvk = (0..=u8::MAX)
            .find_map(|seed_byte| {
                let ufvk = UnifiedSpendingKey::from_seed(
                    &network,
                    &[seed_byte; 32],
                    zip32::AccountId::ZERO,
                )
                .ok()?
                .to_unified_full_viewing_key();
                let (_, index) = ufvk.default_address(request).ok()?;
                (index != DiversifierIndex::new()).then_some(ufvk)
            })
            .expect("about half of all Sapling keys have an invalid diversifier at index 0");
        let without_sapling = UnifiedFullViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            ufvk.p2pkh().cloned(),
            None,
            ufvk.orchard().cloned(),
        )
        .unwrap();
        let birthday = empty_birthday_at(EPOCH_TEST_BIRTHDAY + 1);
        let account = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &without_sapling,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap()
            .id();
        let addresses = |st: &TestState<(), TestDb, LocalNetwork>| {
            st.wallet()
                .list_addresses(account)
                .unwrap()
                .iter()
                .map(|info| info.address().clone())
                .collect::<Vec<_>>()
        };
        let exp_addresses = addresses(&st);
        // The triggers reject each write to the table after the wallet has updated the account.
        st.wallet()
            .conn()
            .execute_batch(
                "CREATE TEMP TRIGGER reject_insert BEFORE INSERT ON addresses
                 BEGIN SELECT RAISE(ABORT, 'rejected'); END;
                 CREATE TEMP TRIGGER reject_update BEFORE UPDATE ON addresses
                 BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
            )
            .unwrap();

        let result = st.wallet_mut().import_account_ufvk(
            "",
            &ufvk,
            &birthday,
            AccountPurpose::ViewOnly,
            None,
        );

        assert_matches!(result, Err(SqliteClientError::DbError(_)));
        let stored = st.wallet().get_account(account).unwrap().unwrap();
        assert!(stored.ufvk().unwrap().is_equivalent_to(&without_sapling));
        assert_eq!(addresses(&st), exp_addresses);
    }

    /// The value of the output that the tests of upgraded accounts pay to a default address.
    #[cfg(all(feature = "orchard", feature = "transparent-key-import"))]
    const UPGRADE_TEST_VALUE: u64 = 50_000;

    /// If the wallet has stored a payment to the transparent receiver of the default address, an
    /// account that gains a transparent item gets the payment, also from an account that imported
    /// the receiver.
    #[cfg(all(feature = "orchard", feature = "transparent-key-import"))]
    #[test]
    fn an_account_whose_key_gains_a_transparent_item_watches_its_new_default_receiver() {
        use crate::wallet::transparent::observations::tests::{
            paying_tx, received_outputs, store_tx,
        };
        use ::transparent::bundle::OutPoint;

        for is_imported in [false, true] {
            let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, EPOCH_TEST_BIRTHDAY + 100);
            let mut st = epoch_test_state(network);
            let other = st.test_account().unwrap().id();
            let ufvk = UnifiedSpendingKey::from_seed(&network, &[10; 32], zip32::AccountId::ZERO)
                .unwrap()
                .to_unified_full_viewing_key();
            let shielded =
                UnifiedFullViewingKey::new(None, ufvk.sapling().cloned(), ufvk.orchard().cloned())
                    .unwrap();
            let birthday = empty_birthday_at(EPOCH_TEST_BIRTHDAY + 1);
            let height = birthday.height();
            let account = st
                .wallet_mut()
                .import_account_ufvk("", &shielded, &birthday, AccountPurpose::ViewOnly, None)
                .unwrap()
                .id();
            let request = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
            let recorded = st
                .wallet()
                .get_last_generated_address_matching(account, request)
                .unwrap()
                .unwrap();
            let (exp_default, _) = ufvk.default_address(request).unwrap();
            let receiver = *exp_default.transparent().and_then(|r| r.legacy()).unwrap();
            if is_imported {
                st.wallet_mut()
                    .import_standalone_transparent_address(other, receiver)
                    .unwrap();
            }
            {
                let conn = st.wallet().conn().unchecked_transaction().unwrap();
                let tx = paying_tx(receiver, UPGRADE_TEST_VALUE, OutPoint::new([1; 32], 0));
                store_tx(&conn, &network, &tx, Some(u32::from(height)));
                conn.commit().unwrap();
            }

            let upgraded = st
                .wallet_mut()
                .import_account_ufvk("", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
                .unwrap()
                .id();

            assert_eq!(upgraded, account);
            assert_eq!(
                st.wallet().get_default_address(account, height).unwrap(),
                Some(Address::from(exp_default.clone()))
            );
            assert_eq!(
                st.wallet()
                    .get_last_generated_address(account, height)
                    .unwrap(),
                Some(Address::from(exp_default.clone()))
            );
            assert!(
                st.wallet()
                    .get_transparent_receivers(account, true, true)
                    .unwrap()
                    .contains_key(&TransparentReceiver::from(receiver))
            );
            for address in [Address::from(receiver), Address::from(exp_default)] {
                assert_eq!(
                    st.wallet()
                        .find_account_for_address(&network, &address)
                        .unwrap(),
                    Some(account)
                );
            }
            let outputs = received_outputs(st.wallet().conn());
            assert_eq!(outputs.len(), 1);
            let output_account: Uuid = st
                .wallet()
                .conn()
                .query_row(
                    "SELECT accounts.uuid FROM transparent_received_outputs tro
                     JOIN addresses ON addresses.id = tro.address_id
                     JOIN accounts ON accounts.id = tro.account_id
                                  AND accounts.id = addresses.account_id",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(AccountUuid(output_account), account);
            // The address that the wallet exposed before the upgrade does not change.
            let listed = st.wallet().list_addresses(account).unwrap();
            assert!(
                listed
                    .iter()
                    .any(|info| info.address() == &Address::from(recorded.clone()))
            );
        }
    }

    /// Returns a wallet in which one account has imported the default transparent receiver of a
    /// second account, whose viewing key has only its shielded items. The wallet exposed the
    /// receiver one block before the birthday of the second account.
    ///
    /// Also returns the second account, the complete viewing key of the second account, the
    /// birthday of the second account, and the default transparent receiver.
    #[cfg(all(feature = "orchard", feature = "transparent-key-import"))]
    fn wallet_with_an_imported_default_receiver() -> (
        TestState<(), TestDb, LocalNetwork>,
        AccountUuid,
        UnifiedFullViewingKey,
        AccountBirthday,
        TransparentAddress,
    ) {
        let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, EPOCH_TEST_BIRTHDAY + 100);
        let mut st = epoch_test_state(network);
        let other = st.test_account().unwrap().id();
        let ufvk = UnifiedSpendingKey::from_seed(&network, &[10; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let shielded =
            UnifiedFullViewingKey::new(None, ufvk.sapling().cloned(), ufvk.orchard().cloned())
                .unwrap();
        let birthday = empty_birthday_at(EPOCH_TEST_BIRTHDAY + 1);
        let account = st
            .wallet_mut()
            .import_account_ufvk("", &shielded, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap()
            .id();
        let receiver = *ufvk
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .unwrap()
            .0
            .transparent()
            .and_then(|r| r.legacy())
            .unwrap();
        st.wallet_mut()
            .import_standalone_transparent_address(other, receiver)
            .unwrap();
        st.wallet()
            .conn()
            .execute(
                "UPDATE addresses SET exposed_at_height = :height WHERE key_scope = :key_scope",
                named_params![
                    ":height": u32::from(birthday.height() - 1),
                    ":key_scope": crate::KeyScope::Foreign.encode(),
                ],
            )
            .unwrap();
        (st, account, ufvk, birthday, receiver)
    }

    #[cfg(all(feature = "orchard", feature = "transparent-key-import"))]
    #[test]
    fn when_an_account_takes_over_an_imported_receiver_its_unified_address_keeps_its_exposure_height()
     {
        let (mut st, account, ufvk, birthday, receiver) =
            wallet_with_an_imported_default_receiver();
        let height = birthday.height();
        let last_at = |st: &TestState<(), TestDb, LocalNetwork>, height| {
            st.wallet()
                .get_last_generated_address(account, height)
                .unwrap()
        };
        assert_eq!(last_at(&st, height - 1), None);

        st.wallet_mut()
            .import_account_ufvk("", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap();

        assert_eq!(last_at(&st, height - 1), None);
        assert!(last_at(&st, height).is_some());
        assert_eq!(
            st.wallet()
                .find_account_for_address(st.network(), &Address::from(receiver))
                .unwrap(),
            Some(account)
        );
    }

    #[cfg(all(feature = "orchard", feature = "transparent-key-import"))]
    #[test]
    fn when_the_wallet_cannot_move_an_imported_receiver_the_import_and_its_output_do_not_change() {
        use crate::wallet::transparent::observations::tests::{paying_tx, store_tx};
        use ::transparent::bundle::OutPoint;

        /// The columns of a row that the takeover of an imported receiver changes.
        type Row = (i64, i64, Option<i64>, Option<String>);

        fn rows(conn: &rusqlite::Connection, query: &str) -> Vec<Row> {
            conn.prepare(query)
                .unwrap()
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        }
        let stored = |st: &TestState<(), TestDb, LocalNetwork>| {
            let conn = st.wallet().conn();
            (
                rows(
                    conn,
                    "SELECT id, account_id, exposed_at_height, cached_transparent_receiver_address
                     FROM addresses ORDER BY id",
                ),
                rows(
                    conn,
                    "SELECT id, account_id, address_id, address
                     FROM transparent_received_outputs ORDER BY id",
                ),
            )
        };

        let (mut st, account, ufvk, birthday, receiver) =
            wallet_with_an_imported_default_receiver();
        let network = *st.network();
        {
            let conn = st.wallet().conn().unchecked_transaction().unwrap();
            let tx = paying_tx(receiver, UPGRADE_TEST_VALUE, OutPoint::new([1; 32], 0));
            store_tx(&conn, &network, &tx, Some(u32::from(birthday.height())));
            crate::wallet::transparent::reconcile_and_extend_gaps(
                &conn,
                &network,
                &GapLimits::default(),
                crate::wallet::transparent::observations::ReconcileScope::AllAddresses,
            )
            .unwrap();
            conn.commit().unwrap();
        }
        let exp_stored = stored(&st);
        let exp_ufvk = st.wallet().get_account(account).unwrap().unwrap();
        assert_eq!(exp_stored.1.len(), 1);
        // The trigger rejects the last write of the takeover, after the wallet has moved the
        // output and deleted the row of the import.
        st.wallet()
            .conn()
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER reject_takeover
                 BEFORE UPDATE OF cached_transparent_receiver_address ON addresses
                 WHEN NOT EXISTS (SELECT 1 FROM addresses WHERE key_scope = {})
                 BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
                crate::KeyScope::Foreign.encode()
            ))
            .unwrap();

        let result = st.wallet_mut().import_account_ufvk(
            "",
            &ufvk,
            &birthday,
            AccountPurpose::ViewOnly,
            None,
        );

        assert_matches!(result, Err(SqliteClientError::DbError(_)));
        assert_eq!(stored(&st), exp_stored);
        let account = st.wallet().get_account(account).unwrap().unwrap();
        assert!(
            account
                .ufvk()
                .unwrap()
                .is_equivalent_to(exp_ufvk.ufvk().unwrap())
        );
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn an_upgrade_of_a_key_keeps_the_exposure_height_of_an_address_at_the_new_default_index() {
        let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, EPOCH_TEST_BIRTHDAY);
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let request = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip219);
        let (ufvk, index) = (0..=u8::MAX)
            .find_map(|seed_byte| {
                let ufvk = UnifiedSpendingKey::from_seed(
                    &network,
                    &[seed_byte; 32],
                    zip32::AccountId::ZERO,
                )
                .ok()?
                .to_unified_full_viewing_key();
                let (_, index) = ufvk.default_address(request).ok()?;
                (index != DiversifierIndex::new()).then_some((ufvk, index))
            })
            .expect("about half of all Sapling keys have an invalid diversifier at index 0");
        let without_sapling = UnifiedFullViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            ufvk.p2pkh().cloned(),
            None,
            ufvk.orchard().cloned(),
        )
        .unwrap();
        let birthday = empty_birthday_at(EPOCH_TEST_BIRTHDAY + 1);
        let account = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &without_sapling,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap()
            .id();
        let exposed_at = birthday.height() + 10;
        st.wallet_mut().update_chain_tip(exposed_at).unwrap();
        let address = st
            .wallet_mut()
            .get_address_for_index(account, index, request)
            .unwrap()
            .map(Address::from);

        st.wallet_mut()
            .import_account_ufvk("", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap();

        let last_at = |height| {
            st.wallet()
                .get_last_generated_address(account, height)
                .unwrap()
        };
        assert!(address.is_some());
        assert_ne!(last_at(exposed_at - 1), address);
        assert_eq!(last_at(exposed_at), address);
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn when_a_key_gains_an_orchard_item_the_last_address_is_the_default_address_until_the_next_exposure()
     {
        let network = epoch_test_network(EPOCH_TEST_BIRTHDAY, EPOCH_TEST_BIRTHDAY + 100);
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let ufvk = UnifiedSpendingKey::from_seed(&network, &[10; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let without_orchard = UnifiedFullViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            ufvk.p2pkh().cloned(),
            ufvk.sapling().cloned(),
            None,
        )
        .unwrap();
        let birthday = empty_birthday_at(EPOCH_TEST_BIRTHDAY + 1);
        let account = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &without_orchard,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap()
            .id();
        let height = birthday.height() + 10;
        st.wallet_mut().update_chain_tip(height).unwrap();
        let request = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
        let next_address = |st: &mut TestState<(), TestDb, LocalNetwork>| {
            st.wallet_mut()
                .get_next_available_address(account, request)
                .unwrap()
                .map(|(address, _)| Address::from(address))
        };
        let last_address = |st: &TestState<(), TestDb, LocalNetwork>| {
            st.wallet()
                .get_last_generated_address(account, height)
                .unwrap()
        };
        let before_upgrade = next_address(&mut st);
        assert!(before_upgrade.is_some());
        assert_eq!(last_address(&st), before_upgrade);

        st.wallet_mut()
            .import_account_ufvk("", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap();

        assert_eq!(
            last_address(&st),
            st.wallet().get_default_address(account, height).unwrap()
        );
        // The wallet still lists the address that it exposed before the upgrade.
        let listed = st.wallet().list_addresses(account).unwrap();
        assert!(
            listed
                .iter()
                .any(|info| Some(info.address()) == before_upgrade.as_ref())
        );
        let after_upgrade = next_address(&mut st);
        assert!(after_upgrade.is_some());
        assert_eq!(last_address(&st), after_upgrade);
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn a_custom_request_that_omits_the_sapling_receiver_does_not_match_an_address_that_has_one() {
        let nu8 = EPOCH_TEST_BIRTHDAY + 100;
        let st = epoch_test_state(epoch_test_network(EPOCH_TEST_BIRTHDAY, nu8));
        let account = st.test_account().cloned().unwrap();

        let address = st
            .wallet()
            .get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::unsafe_custom(Require, Omit, Allow),
            )
            .unwrap();

        assert_eq!(address, None);
    }

    #[test]
    pub(crate) fn get_next_available_address() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().cloned().unwrap();

        // We have to have the chain tip height in order to allocate new addresses, to record the
        // exposed-at height.
        st.wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();

        let current_addr = st
            .wallet()
            .get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
            )
            .unwrap();
        assert!(current_addr.is_some());

        let addr2 = st
            .wallet_mut()
            .get_next_available_address(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
            )
            .unwrap()
            .map(|(a, _)| a);
        assert!(addr2.is_some());
        assert_ne!(current_addr, addr2);

        let addr2_cur = st
            .wallet()
            .get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
            )
            .unwrap();
        assert_eq!(addr2, addr2_cur);

        // Perform similar tests for shielded-only addresses. These should be timestamp-based; we
        // will tick the clock between each generation.
        #[cfg(feature = "orchard")]
        let shielded_only_request = UnifiedAddressRequest::unsafe_custom(Require, Require, Omit);
        #[cfg(not(feature = "orchard"))]
        let shielded_only_request = UnifiedAddressRequest::unsafe_custom(Omit, Require, Omit);

        let cur_shielded_only = st
            .wallet()
            .get_last_generated_address_matching(account.id(), shielded_only_request)
            .unwrap();
        // If transparent support is disabled, then the previous "transparent-including"
        // addresses were actually shielded-only, so we do have a current address.
        #[cfg(not(feature = "transparent-inputs"))]
        assert_eq!(cur_shielded_only, addr2);
        // If transparent support is enabled, this works as expected.
        #[cfg(feature = "transparent-inputs")]
        assert!(cur_shielded_only.is_none());

        let di_lower = st
            .wallet()
            .db()
            .clock
            .now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("current time is valid")
            .as_secs()
            .saturating_add(MIN_SHIELDED_DIVERSIFIER_OFFSET);

        let (shielded_only, di) = st
            .wallet_mut()
            .get_next_available_address(account.id(), shielded_only_request)
            .unwrap()
            .expect("generated a shielded-only address");

        // since not every Sapling diversifier index is valid, the resulting index will be bounded
        // by the current time, but may not be equal to it
        assert!(u128::from(di) >= u128::from(di_lower));

        let cur_shielded_only = st
            .wallet()
            .get_last_generated_address_matching(account.id(), shielded_only_request)
            .unwrap()
            .expect("retrieved the last-generated shielded-only address");
        assert_eq!(cur_shielded_only, shielded_only);

        // This gives around a 2^{-32} probability of `di` and `di_2` colliding, which is
        // low enough for unit tests.
        let collision_offset = 32;

        st.wallet_mut()
            .db_mut()
            .clock
            .tick(Duration::from_secs(collision_offset));

        let (shielded_only_2, di_2) = st
            .wallet_mut()
            .get_next_available_address(account.id(), shielded_only_request)
            .unwrap()
            .expect("generated a shielded-only address");
        assert_ne!(shielded_only_2, shielded_only);
        assert!(u128::from(di_2) >= u128::from(di_lower) + u128::from(collision_offset));
    }

    #[test]
    pub(crate) fn import_account_hd_0() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .set_account_index(zip32::AccountId::ZERO)
            .build();
        assert_matches!(
            st.test_account().unwrap().account().source(),
            AccountSource::Derived { derivation, .. } if derivation.account_index() == zip32::AccountId::ZERO);
    }

    #[test]
    pub(crate) fn import_account_hd_1_then_2() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = Secret::new(vec![0u8; 32]);
        let zip32_index_1 = zip32::AccountId::ZERO.next().unwrap();

        let first = st
            .wallet_mut()
            .import_account_hd("", &seed, zip32_index_1, &birthday, None)
            .unwrap();
        assert_matches!(
            first.0.source(),
            AccountSource::Derived { derivation, .. } if derivation.account_index() == zip32_index_1);

        let zip32_index_2 = zip32_index_1.next().unwrap();
        let second = st
            .wallet_mut()
            .import_account_hd("", &seed, zip32_index_2, &birthday, None)
            .unwrap();
        assert_matches!(
            second.0.source(),
            AccountSource::Derived { derivation, .. } if derivation.account_index() == zip32_index_2);
    }

    /// The ZIP 32 account index that `zcashd` uses for its legacy account.
    const ZCASHD_LEGACY_INDEX: u32 = 0x7FFF_FFFF;

    /// `create_account` chooses the index that it would choose if the wallet did not have the
    /// `zcashd` legacy account.
    #[test]
    fn create_account_disregards_zcashd_legacy_account() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
        let seed = Secret::new(vec![0u8; 32]);
        let legacy_index = zip32::AccountId::try_from(ZCASHD_LEGACY_INDEX).unwrap();
        st.wallet_mut()
            .import_account_hd("legacy", &seed, legacy_index, &birthday, None)
            .unwrap();

        for exp_index in [0, 1] {
            let (account_id, _) = st
                .wallet_mut()
                .create_account("", &seed, &birthday, None)
                .unwrap();

            let account = st.wallet().get_account(account_id).unwrap().unwrap();
            let derivation = account.source().key_derivation().unwrap();
            assert_eq!(u32::from(derivation.account_index()), exp_index);
        }
    }

    /// `create_account` returns an error if the only index after the indices in use is the index
    /// of the `zcashd` legacy account.
    #[test]
    fn create_account_never_chooses_zcashd_legacy_index() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
        let seed = Secret::new(vec![0u8; 32]);
        let last_index = zip32::AccountId::try_from(ZCASHD_LEGACY_INDEX - 1).unwrap();
        st.wallet_mut()
            .import_account_hd("last", &seed, last_index, &birthday, None)
            .unwrap();

        let result = st.wallet_mut().create_account("", &seed, &birthday, None);

        assert_matches!(result, Err(SqliteClientError::Zip32AccountIndexOutOfRange));
    }

    fn check_collisions<C, DbT: WalletTest + WalletWrite, P: consensus::Parameters>(
        st: &mut TestState<C, DbT, P>,
        ufvk: &UnifiedFullViewingKey,
        birthday: &AccountBirthday,
        is_account_collision: impl Fn(&<DbT as WalletRead>::Error) -> bool,
    ) where
        DbT::Account: core::fmt::Debug,
    {
        // Re-importing the same UFVK is a duplicate (no new capability added), so
        // it should produce an AccountCollision error.
        assert_matches!(
            st.wallet_mut()
                .import_account_ufvk("", ufvk, birthday, AccountPurpose::Spending { derivation: None }, None),
            Err(e) if is_account_collision(&e)
        );

        // Importing a UFVK with fewer components than the existing account should fail:
        // the existing IVK items are not a subset of the new (smaller) FVK's items.
        #[cfg(feature = "transparent-inputs")]
        {
            assert!(ufvk.p2pkh().is_some());
            let subset_ufvk = UnifiedFullViewingKey::new(
                None,
                ufvk.sapling().cloned(),
                #[cfg(feature = "orchard")]
                ufvk.orchard().cloned(),
            )
            .unwrap();
            assert_matches!(
                st.wallet_mut().import_account_ufvk(
                    "",
                    &subset_ufvk,
                    birthday,
                    AccountPurpose::Spending { derivation: None },
                    None,
                ),
                Err(e) if is_account_collision(&e)
            );
        }

        // Remove the Orchard component: still a collision since existing has Orchard.
        #[cfg(feature = "orchard")]
        {
            assert!(ufvk.orchard().is_some());
            let subset_ufvk = UnifiedFullViewingKey::new(
                #[cfg(feature = "transparent-inputs")]
                ufvk.p2pkh().cloned(),
                ufvk.sapling().cloned(),
                None,
            )
            .unwrap();
            assert_matches!(
                st.wallet_mut().import_account_ufvk(
                    "",
                    &subset_ufvk,
                    birthday,
                    AccountPurpose::Spending { derivation: None },
                    None,
                ),
                Err(e) if is_account_collision(&e)
            );
        }
    }

    #[test]
    pub(crate) fn import_account_hd_1_then_conflicts() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = Secret::new(vec![0u8; 32]);
        let zip32_index_1 = zip32::AccountId::ZERO.next().unwrap();

        let (first_account, _) = st
            .wallet_mut()
            .import_account_hd("", &seed, zip32_index_1, &birthday, None)
            .unwrap();
        let ufvk = first_account.ufvk().unwrap();

        assert_matches!(
            st.wallet_mut().import_account_hd("", &seed, zip32_index_1, &birthday, None),
            Err(SqliteClientError::AccountCollision(id)) if id == first_account.id());

        check_collisions(
            &mut st,
            ufvk,
            &birthday,
            |e| matches!(e, SqliteClientError::AccountCollision(id) if *id == first_account.id()),
        );
    }

    /// A spending key that holds only a Sapling key spends from the account that its viewing
    /// key was imported as.
    #[test]
    fn sapling_only_spending_key_spends_from_imported_account() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let seed_derived_usk =
            UnifiedSpendingKey::from_seed(st.network(), &[0u8; 32], zip32::AccountId::ZERO)
                .unwrap();
        let usk = UnifiedSpendingKey::from_parts(
            #[cfg(feature = "transparent-inputs")]
            None,
            seed_derived_usk.sapling().cloned(),
            #[cfg(feature = "orchard")]
            None,
        )
        .unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        let account = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &ufvk,
                &birthday,
                AccountPurpose::Spending { derivation: None },
                None,
            )
            .unwrap();

        let value = Zatoshis::const_from_u64(60000);
        let (height, _, _) =
            st.generate_next_block(ufvk.sapling().unwrap(), AddressType::DefaultExternal, value);
        st.scan_cached_blocks(height, 1);

        let recipient_usk =
            UnifiedSpendingKey::from_seed(st.network(), &[1u8; 32], zip32::AccountId::ZERO)
                .unwrap();
        let recipient = Address::Sapling(Box::new(
            recipient_usk
                .sapling()
                .unwrap()
                .to_diversifiable_full_viewing_key()
                .default_address()
                .1,
        ))
        .to_zcash_address(st.network());

        let proposal = st
            .propose_send_max_transfer(
                account.id(),
                &StandardFeeRule::Zip317,
                recipient,
                None,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
            )
            .unwrap();

        let txids = st
            .create_proposed_transactions::<std::convert::Infallible, _, std::convert::Infallible, _>(
                &usk,
                OvkPolicy::Sender,
                &proposal,
            )
            .unwrap();
        assert_eq!(txids.len(), 1);
    }

    /// A spending key that holds only a Sapling key cannot spend an Orchard note, even though
    /// its viewing key identifies an account that holds that note.
    #[cfg(feature = "orchard")]
    #[test]
    fn sapling_only_spending_key_cannot_spend_orchard_notes() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let seed_derived_usk =
            UnifiedSpendingKey::from_seed(st.network(), &[0u8; 32], zip32::AccountId::ZERO)
                .unwrap();
        let seed_derived_ufvk = seed_derived_usk.to_unified_full_viewing_key();
        let account = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &seed_derived_ufvk,
                &birthday,
                AccountPurpose::Spending { derivation: None },
                None,
            )
            .unwrap();

        let value = Zatoshis::const_from_u64(60000);
        let (height, _, _) = st.generate_next_block(
            seed_derived_ufvk.orchard().unwrap(),
            AddressType::DefaultExternal,
            value,
        );
        st.scan_cached_blocks(height, 1);

        let recipient_usk =
            UnifiedSpendingKey::from_seed(st.network(), &[1u8; 32], zip32::AccountId::ZERO)
                .unwrap();
        let recipient = Address::Sapling(Box::new(
            recipient_usk
                .sapling()
                .unwrap()
                .to_diversifiable_full_viewing_key()
                .default_address()
                .1,
        ))
        .to_zcash_address(st.network());

        let proposal = st
            .propose_send_max_transfer(
                account.id(),
                &StandardFeeRule::Zip317,
                recipient,
                None,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
            )
            .unwrap();

        let sapling_only_usk = UnifiedSpendingKey::from_parts(
            #[cfg(feature = "transparent-inputs")]
            None,
            seed_derived_usk.sapling().cloned(),
            None,
        )
        .unwrap();

        assert_matches!(
            st.create_proposed_transactions::<std::convert::Infallible, _, std::convert::Infallible, _>(
                &sapling_only_usk,
                OvkPolicy::Sender,
                &proposal,
            ),
            Err(Error::KeyNotAvailable(PoolType::ORCHARD))
        );
    }

    /// A test birthday with empty commitment trees through the preceding block.
    fn empty_birthday_at(height: consensus::BlockHeight) -> AccountBirthday {
        AccountBirthday::from_parts(ChainState::empty(height - 1, BlockHash([0; 32])), None)
    }

    #[test]
    fn import_account_ufvk_checks_birthday() {
        // Start scanning at the key birthday or one block earlier.
        for blocks_earlier in [0u32, 1] {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .build();
            let key_height = st.sapling_activation_height() + 1;
            let birthday = empty_birthday_at(key_height - blocks_earlier);
            let late = empty_birthday_at(key_height + 1);
            let ufvk = UnifiedSpendingKey::from_seed(
                st.network(),
                &[FIRST_ACCOUNT_SEED_BYTE; SET_ACCOUNT_NAME_SEED_LEN],
                zip32::AccountId::ZERO,
            )
            .unwrap()
            .to_unified_full_viewing_key()
            .with_birthday_height(Some(key_height))
            .unwrap();

            // A later birthday must abort the transaction, including a preceding valid import.
            let db = st.wallet_mut().db_mut();
            let result = db.transactionally(|wdb| {
                wdb.import_account_ufvk(
                    EMPTY_ACCOUNT_NAME,
                    &ufvk,
                    &birthday,
                    AccountPurpose::ViewOnly,
                    None,
                )?;
                wdb.import_account_ufvk(
                    EMPTY_ACCOUNT_NAME,
                    &ufvk,
                    &late,
                    AccountPurpose::ViewOnly,
                    None,
                )
            });
            assert_matches!(
                result,
                Err(SqliteClientError::AccountBirthdayAfterKeyBirthday { account_birthday, key_birthday })
                    if account_birthday == late.height() && key_birthday == key_height
            );
            assert!(db.get_account_ids().unwrap().is_empty());
            assert!(db.suggest_scan_ranges().unwrap().is_empty());

            let account = db
                .import_account_ufvk(
                    EMPTY_ACCOUNT_NAME,
                    &ufvk,
                    &birthday,
                    AccountPurpose::ViewOnly,
                    None,
                )
                .unwrap();
            assert_eq!(
                db.get_account_birthday(account.id()).unwrap(),
                birthday.height()
            );
        }
    }

    #[test]
    pub(crate) fn import_account_ufvk_then_conflicts() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = Secret::new(vec![0u8; 32]);
        let zip32_index_0 = zip32::AccountId::ZERO;
        let usk = UnifiedSpendingKey::from_seed(st.network(), seed.expose_secret(), zip32_index_0)
            .unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        let account = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &ufvk,
                &birthday,
                AccountPurpose::Spending { derivation: None },
                None,
            )
            .unwrap();
        assert!(ufvk.is_equivalent_to(account.ufvk().unwrap()));

        assert_matches!(
            account.source(),
            AccountSource::Imported {
                purpose: AccountPurpose::Spending { .. },
                ..
            }
        );

        assert_matches!(
            st.wallet_mut().import_account_hd("", &seed, zip32_index_0, &birthday, None),
            Err(SqliteClientError::AccountCollision(id)) if id == account.id());

        check_collisions(
            &mut st,
            &ufvk,
            &birthday,
            |e| matches!(e, SqliteClientError::AccountCollision(id) if *id == account.id()),
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn import_transparent_only_account_ufvk() {
        use crate::wallet::encoding::KeyScope;
        use zcash_keys::keys::transparent::AccountPrivKey;
        use zcash_protocol::consensus::Parameters;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let network = *st.network();
        let account_pubkey =
            AccountPrivKey::from_seed(&network, &[7u8; 32], zip32::AccountId::ZERO)
                .unwrap()
                .to_account_pubkey();
        let ufvk = UnifiedFullViewingKey::new(
            Some(account_pubkey),
            None,
            #[cfg(feature = "orchard")]
            None,
        )
        .unwrap();

        let account = st
            .wallet_mut()
            .import_account_ufvk(
                "transparent-only",
                &ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .expect("a transparent-only UFVK can be imported");

        // The account was persisted with its UFVK.
        let stored = st
            .wallet()
            .get_account(account.id())
            .unwrap()
            .expect("the account was persisted");
        assert!(
            stored
                .ufvk()
                .expect("the account has a UFVK")
                .is_equivalent_to(&ufvk)
        );

        // The account's default address was stored, and is a transparent-only Revision 2
        // Unified Address. Matching on `AllAvailableKeys` also pins the stored row's
        // `receiver_flags` to exactly P2PKH: a row with any shielded flag would not match.
        let ua = st
            .wallet()
            .get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
            )
            .unwrap()
            .expect("the default address was stored");
        // The default address is derived at the smallest valid diversifier index.
        assert_eq!(
            ua.transparent().and_then(TransparentReceiver::legacy),
            ufvk.default_transparent_address()
                .map(|(addr, _)| addr)
                .as_ref(),
        );
        assert!(ua.has_transparent());
        assert!(!ua.has_sapling());
        assert!(!ua.has_orchard());

        // It round-trips through the `tu` encoding.
        let encoded = ua.encode(&network);
        assert!(
            encoded.starts_with(zcash_address::constants::hrp_unified_address_r2_ti(
                network.network_type()
            )),
            "{encoded} is not a transparent-including Revision 2 Unified Address",
        );
        assert_eq!(
            Address::decode(&network, &encoded).expect("the stored address is decodable"),
            Address::from(ua.clone()),
        );

        // The transparent gap-limit machinery ran for the external key scope: a gap limit's
        // worth of external addresses are present, including the default address.
        let gap_limits = st.wallet().db().gap_limits;
        let receivers = st
            .wallet()
            .get_transparent_receivers(account.id(), false, false)
            .unwrap();
        assert_eq!(
            receivers.len(),
            usize::try_from(gap_limits.external().get()).unwrap()
        );
        assert!(receivers.contains_key(ua.transparent().unwrap()));

        // Every external-scope address row is stored in the transparent-including Revision 2
        // encoding, not as a bare transparent address.
        let expected_hrp =
            zcash_address::constants::hrp_unified_address_r2_ti(network.network_type());
        let stored_addresses = st
            .wallet()
            .conn()
            .prepare(
                "SELECT a.address
                 FROM addresses a
                 JOIN accounts acc ON acc.id = a.account_id
                 WHERE acc.uuid = :uuid AND a.key_scope = :key_scope",
            )
            .unwrap()
            .query_map(
                named_params![
                    ":uuid": account.id().expose_uuid(),
                    ":key_scope": KeyScope::EXTERNAL.encode(),
                ],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            stored_addresses.len(),
            usize::try_from(gap_limits.external().get()).unwrap()
        );
        for address in &stored_addresses {
            assert!(
                address.starts_with(expected_hrp),
                "stored address {address} is not a transparent-including Revision 2 Unified Address",
            );
        }

        // Further addresses can be allocated for the account.
        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();
        let next = st
            .wallet_mut()
            .get_next_available_address(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
            )
            .unwrap()
            .expect("a further address can be allocated")
            .0;
        assert!(next.has_transparent());
        assert_ne!(next.transparent(), ua.transparent());
    }

    #[test]
    pub(crate) fn create_account_then_conflicts() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = Secret::new(vec![0u8; 32]);
        let zip32_index_0 = zip32::AccountId::ZERO;
        let seed_based = st
            .wallet_mut()
            .create_account("", &seed, &birthday, None)
            .unwrap();
        let seed_based_account = st.wallet().get_account(seed_based.0).unwrap().unwrap();
        let ufvk = seed_based_account.ufvk().unwrap();

        assert_matches!(
            st.wallet_mut().import_account_hd("", &seed, zip32_index_0, &birthday, None),
            Err(SqliteClientError::AccountCollision(id)) if id == seed_based.0);

        check_collisions(
            &mut st,
            ufvk,
            &birthday,
            |e| matches!(e, SqliteClientError::AccountCollision(id) if *id == seed_based.0),
        );
    }

    #[test]
    pub(crate) fn ivk_only_account_upgrade_paths() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = empty_birthday_at(st.sapling_activation_height() + 1);

        let seed = vec![0u8; 32];
        let usk =
            UnifiedSpendingKey::from_seed(st.network(), &seed, zip32::AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let full_uivk = ufvk.to_unified_incoming_viewing_key().unwrap();

        // Create a UIVK with only the Sapling component (a subset of the full UIVK).
        let sapling_only_uivk = UnifiedIncomingViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            None,
            full_uivk.sapling().clone(),
            #[cfg(feature = "orchard")]
            None,
            vec![],
            None,
            None,
            vec![],
        );

        // Import the sapling-only IVK as an IVK-only account.
        let ivk_account = st
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "ivk-only",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::incoming(sapling_only_uivk.clone())?,
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            })
            .unwrap();

        // (a) Same IVK import should fail (duplicate, no new capability).
        assert_matches!(
            st.wallet_mut().db_mut().transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "duplicate",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::incoming(sapling_only_uivk.clone())?,
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            }),
            Err(SqliteClientError::AccountCollision(id)) if id == ivk_account.id()
        );

        // Even with a matching argument, the upgrade would retain the later stored birthday.
        let earlier = empty_birthday_at(birthday.height() - 1);
        let earlier_key = ufvk
            .clone()
            .with_birthday_height(Some(earlier.height()))
            .unwrap();
        assert_matches!(
            st.wallet_mut().import_account_ufvk(
                EMPTY_ACCOUNT_NAME,
                &earlier_key,
                &earlier,
                AccountPurpose::ViewOnly,
                None,
            ),
            Err(SqliteClientError::AccountBirthdayAfterKeyBirthday { account_birthday, key_birthday })
                if account_birthday == birthday.height() && key_birthday == earlier.height()
        );
        assert!(
            st.wallet()
                .get_account(ivk_account.id())
                .unwrap()
                .unwrap()
                .ufvk()
                .is_none()
        );

        // (b) UFVK that subsumes the existing IVK should succeed as an upgrade.
        let ufvk_upgraded = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &ufvk,
                &birthday,
                AccountPurpose::Spending { derivation: None },
                None,
            )
            .unwrap();
        // Should return the same account, now with the UFVK.
        assert_eq!(ufvk_upgraded.id(), ivk_account.id());
        assert!(ufvk_upgraded.ufvk().is_some());
        assert!(ufvk_upgraded.ufvk().unwrap().is_equivalent_to(&ufvk));

        // (c) IVK import over an account that now has a UFVK should fail.
        assert_matches!(
            st.wallet_mut().db_mut().transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "downgrade",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::incoming(full_uivk)?,
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            }),
            Err(SqliteClientError::AccountCollision(id)) if id == ivk_account.id()
        );
    }

    #[test]
    fn a_wallet_refuses_to_import_a_viewing_key_with_pq_keys_or_an_index_mapping() {
        use ::transparent::bundle::pq::bonsai::PUBLIC_KEY_BYTES;
        use zcash_address::unified::{
            Encoding as _, Fvk, Ivk, MetadataItem, MetadataTypecode, Revision, Typecode, Ufvk,
            Uitem, Uivk, Zip273Fvk, Zip273IndexMapping, Zip273Receiver, Zip273Receivers,
            Zip273Scheme, Zip273ScriptPattern,
        };
        use zcash_keys::keys::UnifiedIncomingViewingKey;
        use zcash_protocol::consensus::Parameters as _;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let network_type = st.network().network_type();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let pq_item = Zip273Fvk::from_parts(
            Zip273Scheme::BONSAI,
            Zip273ScriptPattern::SINGLE_KEY,
            1,
            &[7; PUBLIC_KEY_BYTES],
        )
        .unwrap();
        let container =
            Ufvk::try_from_items(Revision::R2, vec![Uitem::Data(Fvk::Zip273(pq_item))]).unwrap();
        let ufvk = UnifiedFullViewingKey::parse(&container).unwrap();
        assert!(ufvk.to_unified_incoming_viewing_key().is_ok());
        assert_matches!(
            st.wallet_mut().import_account_ufvk(
                "",
                &ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            ),
            Err(SqliteClientError::UnsupportedViewingKeyItem(
                Typecode::ZIP273
            ))
        );

        let receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [7; 32]);
        let container = Uivk::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Ivk::Zip273(
                    Zip273Receivers::from_receivers(&[receiver]).unwrap(),
                )),
                Uitem::Metadata(MetadataItem::Zip273IndexMapping(Zip273IndexMapping::empty())),
            ],
        )
        .unwrap();
        let uivk =
            UnifiedIncomingViewingKey::decode(st.network(), &container.encode(&network_type))
                .unwrap();
        assert_matches!(
            crate::wallet::ViewingKey::incoming(uivk),
            Err(SqliteClientError::UnsupportedViewingKeyItem(
                Typecode::Metadata(MetadataTypecode::Zip273IndexMapping)
            ))
        );
        assert!(st.wallet().get_account_ids().unwrap().is_empty());
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn a_wallet_refuses_to_import_a_ufvk_with_an_unsupported_zip273_item() {
        use zcash_address::unified::{
            Encoding as _, Fvk, Revision, Typecode, Ufvk, Uitem, Zip273Fvk, Zip273Scheme,
            Zip273ScriptPattern,
        };
        use zcash_keys::keys::IncomingViewingKeyError;

        /// A script pattern that no ZIP assigns.
        const UNASSIGNED_PATTERN: Zip273ScriptPattern = Zip273ScriptPattern::from_u8(0xFF);

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let usk =
            UnifiedSpendingKey::from_seed(st.network(), &[0; 32], zip32::AccountId::ZERO).unwrap();
        let orchard_fvk = usk
            .to_unified_full_viewing_key()
            .orchard()
            .unwrap()
            .to_bytes();
        let pq_item =
            Zip273Fvk::from_parts(Zip273Scheme::BONSAI, UNASSIGNED_PATTERN, 1, &[7; 32]).unwrap();
        let container = Ufvk::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Fvk::Orchard(orchard_fvk)),
                Uitem::Data(Fvk::Zip273(pq_item)),
            ],
        )
        .unwrap();
        let ufvk = UnifiedFullViewingKey::parse(&container).unwrap();

        let result = st.wallet_mut().import_account_ufvk(
            "",
            &ufvk,
            &birthday,
            AccountPurpose::ViewOnly,
            None,
        );

        assert!(matches!(
            result,
            Err(SqliteClientError::UnsupportedViewingKey(
                IncomingViewingKeyError::UnsupportedItem(Typecode::ZIP273)
            ))
        ));
        assert_eq!(st.wallet().get_account_ids().unwrap(), vec![]);
    }

    /// A UIVK-only account (imported via `ViewingKey::Incoming`, so it has no
    /// UFVK) whose UIVK includes a transparent component must be able to generate
    /// new unified addresses that require a transparent receiver.
    #[cfg(feature = "transparent-inputs")]
    #[test]
    pub(crate) fn uivk_only_account_generates_transparent_addresses() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = vec![0u8; 32];
        let usk =
            UnifiedSpendingKey::from_seed(st.network(), &seed, zip32::AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let full_uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
        assert!(
            full_uivk.p2pkh().is_some(),
            "the test requires the UIVK to have a transparent component"
        );

        // Import the full UIVK (transparent included) as a view-only account. The
        // account holds no UFVK, only the UIVK.
        let account = st
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "uivk-only",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::incoming(full_uivk)?,
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            })
            .unwrap();
        assert!(account.ufvk().is_none());

        // New-address allocation requires a chain tip.
        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();

        // A request that requires a transparent receiver: the UIVK has one, so
        // the account must be able to produce a new address.
        let request = UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require);
        let addr = st
            .wallet_mut()
            .get_next_available_address(account.id(), request);
        assert!(
            addr.is_ok(),
            "get_next_available_address failed: {:?}",
            addr.as_ref().err()
        );
        assert!(
            addr.unwrap().is_some(),
            "no address was generated for the UIVK-only account"
        );
    }

    /// An account whose viewing key has a P2SH component must be able to receive a
    /// transparent output at its default address, even though no gap-limit addresses are
    /// generated for that component.
    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn p2sh_account_receives_utxo_at_default_address() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let cosigners = [1u8, 2, 3]
            .iter()
            .map(|i| {
                let sk = SecretKey::from_secret_bytes([*i; 32]).expect("valid secret key");
                P2shKey::new([*i; 32], PublicKey::from_secret_key(&sk))
            })
            .collect::<Vec<_>>();
        let p2sh_fvk = P2shFullViewingKey::new(NonZeroU8::new(2).unwrap(), cosigners)
            .expect("valid cosigner set");
        let ufvk = UnifiedFullViewingKey::from_p2sh(p2sh_fvk).expect("constructible");

        let account = st
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "p2sh",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::full(ufvk)?,
                    &birthday,
                    &GapLimits::default(),
                )
            })
            .unwrap();

        let (default_address, _) = account
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .unwrap();
        let taddr = *default_address
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .expect("the default address has a P2SH receiver");

        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();

        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::fake(),
            TxOut::new(Zatoshis::const_from_u64(100_000), taddr.script().into()),
            Some(birthday.height()),
            Some(account.id()),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .expect("a P2SH account accepts a UTXO at its default address");
    }

    /// Tests that importing a UIVK with additional items over an existing IVK-only
    /// account succeeds as an additive upgrade. Only meaningful when features provide
    /// more than one shielded pool (e.g. `orchard`).
    #[cfg(feature = "orchard")]
    #[test]
    pub(crate) fn ivk_over_ivk_additive_upgrade() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = vec![0u8; 32];
        let usk =
            UnifiedSpendingKey::from_seed(st.network(), &seed, zip32::AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let full_uivk = ufvk.to_unified_incoming_viewing_key().unwrap();

        // Create a UIVK with only Sapling (a strict subset of the full UIVK).
        let sapling_only_uivk = UnifiedIncomingViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            None,
            full_uivk.sapling().clone(),
            None, // no Orchard
            vec![],
            None,
            None,
            vec![],
        );

        // Import the sapling-only IVK.
        let ivk_account = st
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "sapling-only",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::incoming(sapling_only_uivk)?,
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            })
            .unwrap();

        // Import the full UIVK (sapling + orchard) — should upgrade.
        let upgraded = st
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "upgraded",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::incoming(full_uivk)?,
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            })
            .unwrap();

        assert_eq!(upgraded.id(), ivk_account.id());
        assert!(upgraded.ufvk().is_none());
        // The upgraded UIVK strictly extends the original.
        assert!(upgraded.uivk().subsumes(&ivk_account.uivk()));
        assert!(!ivk_account.uivk().subsumes(&upgraded.uivk()));
    }

    #[cfg(feature = "transparent-inputs")]
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn unsupported_pq_receiver_has_no_metadata_or_schedule_and_rolls_back_exposure(
            prev_hash in arb_block_hash(),
            pq in arb_zip273_receiver(),
            offset_seconds in 1..=3600u32,
        ) {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_block_cache(BlockCache::new())
                .with_account_from_sapling_activation(prev_hash)
                .build();
            let account = st.test_account().unwrap();
            let account_id = account.id();
            let (legacy, _) = account.usk().default_transparent_address();
            let legacy = TransparentReceiver::from(legacy);
            let pq = TransparentReceiver::from(pq);
            let untracked = TransparentReceiver::from(TransparentAddress::ScriptHash([0; 20]));
            let exp_legacy = st.wallet().get_transparent_address_metadata(account_id, &legacy)
                .unwrap().unwrap();

            let metadata = st.wallet().get_transparent_address_metadata(account_id, &pq).unwrap();
            prop_assert_eq!(metadata, None);
            let receivers = [pq, legacy, untracked, pq, legacy];
            let metadata = st.wallet().get_transparent_addresses_metadata(account_id, &receivers).unwrap();
            let exp_metadata = [None, Some(exp_legacy.clone()), None, None, Some(exp_legacy.clone())];
            prop_assert_eq!(metadata, exp_metadata);
            let next_check = st.wallet_mut().schedule_next_check(&pq, offset_seconds).unwrap();
            prop_assert_eq!(next_check, None);

            let height = BlockHeight::from(1);
            let exposures = [(legacy, height), (pq, height)];
            let result = st.wallet_mut().mark_transparent_addresses_exposed(&exposures);
            prop_assert!(matches!(
                result, Err(SqliteClientError::AddressNotRecognized(receiver)) if receiver == pq
            ));
            let metadata = st.wallet().get_transparent_address_metadata(account_id, &legacy).unwrap();
            prop_assert_eq!(metadata, Some(exp_legacy));

            let exposures = [(untracked, height), (pq, height)];
            let result = st.wallet_mut().mark_transparent_addresses_exposed(&exposures);
            prop_assert!(matches!(
                result, Err(SqliteClientError::AddressNotRecognized(receiver)) if receiver == untracked
            ));
        }

        #[test]
        fn untracked_pq_coin_does_not_advance_the_chain_tip(
            prev_hash in arb_block_hash(),
            pq in arb_zip273_receiver(),
            value in arb_zatoshis(),
        ) {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_block_cache(BlockCache::new())
                .with_account_from_sapling_activation(prev_hash)
                .build();
            let (scanned_height, _) = st.generate_empty_block();
            st.scan_cached_blocks(scanned_height, 1);
            let exp_tip = st.wallet().chain_height().unwrap();
            let mined_height = scanned_height + 1;
            let coin = receiver_output(&pq, value);
            let outpoint = OutPoint::fake();
            let output = WalletTransparentOutput::from_pq_coin(
                outpoint, coin, Some(mined_height), None, None, None,
            );
            let result = st.wallet_mut().put_received_transparent_utxo(&output);
            let exp_receiver = TransparentReceiver::from(pq);
            prop_assert!(matches!(
                result, Err(SqliteClientError::AddressNotRecognized(receiver)) if receiver == exp_receiver
            ));
            let tip = st.wallet().chain_height().unwrap();
            prop_assert_eq!(tip, exp_tip);
        }
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn transparent_receivers() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().unwrap();
        let ufvk = account.usk().to_unified_full_viewing_key();
        let (taddr, _) = account.usk().default_transparent_address();
        let birthday = account.birthday().height();
        let account_id = account.id();

        let receivers = st
            .wallet()
            .get_transparent_receivers(account.id(), false, true)
            .unwrap();

        // The receiver for the default UA should be in the set.
        assert!(
            receivers.contains_key(
                ufvk.default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                    .expect("A valid default address exists for the UFVK")
                    .0
                    .transparent()
                    .unwrap()
            )
        );

        // The default t-addr should be in the set.
        assert!(receivers.contains_key(&taddr.into()));

        // The chain tip height must be known in order to query for data requests.
        st.wallet_mut().update_chain_tip(birthday).unwrap();

        // Transaction data requests should include a request for each ephemeral address
        let ephemeral_addrs = st
            .wallet()
            .get_known_ephemeral_addresses(account_id, None)
            .unwrap();

        assert_eq!(
            ephemeral_addrs.len(),
            GapLimits::default().ephemeral().get() as usize
        );

        st.wallet_mut()
            .db_mut()
            .schedule_ephemeral_address_checks()
            .unwrap();
        let data_requests =
            transaction_data_requests(st.wallet().conn(), &st.wallet().db().params, birthday)
                .unwrap();

        let base_time = st.wallet().db().clock.now();
        let day = Duration::from_secs(60 * 60 * 24);
        let mut check_times = BTreeSet::new();
        for (addr, _) in ephemeral_addrs {
            let has_valid_request = data_requests.iter().any(|req| match req {
                TransactionDataRequest::TransactionsInvolvingAddress(req) => {
                    if let Some(t) = req.request_at() {
                        req.address() == addr.into() && t > base_time && {
                            let t_delta = t.duration_since(base_time).unwrap();
                            // This is an imprecise check; the objective of the randomized time
                            // selection is that all ephemeral address checks be performed within a
                            // day, and that their check times be distinct. We are bounding the
                            // overall delta to two days to limit the probability of test failure,
                            // since due to randomization of the check intervals it's possible that
                            // scheduled checks might exceed one day; if we find an example where
                            // checks exceed two days then we're in some long tail of the
                            // distribution.
                            let result = t_delta < 2 * day && !check_times.contains(&t);
                            check_times.insert(t);
                            result
                        }
                    } else {
                        false
                    }
                }
                _ => false,
            });

            assert!(has_valid_request);
        }
    }

    #[cfg(feature = "unstable")]
    #[test]
    pub(crate) fn fsblockdb_api() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(FsBlockCache::new())
            .build();

        // The BlockMeta DB starts off empty.
        assert_eq!(st.cache().get_max_cached_height().unwrap(), None);

        // Generate some fake CompactBlocks.
        let seed = [0u8; 32];
        let hd_account_index = zip32::AccountId::ZERO;
        let extsk = sapling::spending_key(&seed, st.network().coin_type(), hd_account_index)
            .expect("the derivation path yields a valid key");
        let dfvk = extsk.to_diversifiable_full_viewing_key();
        let (h1, meta1, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5),
        );
        let (h2, meta2, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10),
        );

        // The BlockMeta DB is not updated until we do so explicitly.
        assert_eq!(st.cache().get_max_cached_height().unwrap(), None);

        // Inform the BlockMeta DB about the newly-persisted CompactBlocks.
        st.cache()
            .write_block_metadata(&[meta1.block_meta, meta2.block_meta])
            .unwrap();

        // The BlockMeta DB now sees blocks up to height 2.
        assert_eq!(st.cache().get_max_cached_height().unwrap(), Some(h2),);
        assert_eq!(st.cache().find_block(h1).unwrap(), Some(meta1.block_meta));
        assert_eq!(st.cache().find_block(h2).unwrap(), Some(meta2.block_meta));
        assert_eq!(st.cache().find_block(h2 + 1).unwrap(), None);

        // Rewinding to height 1 should cause the metadata for height 2 to be deleted.
        st.cache().truncate_to_height(h1).unwrap();
        assert_eq!(st.cache().get_max_cached_height().unwrap(), Some(h1));
        assert_eq!(st.cache().find_block(h1).unwrap(), Some(meta1.block_meta));
        assert_eq!(st.cache().find_block(h2).unwrap(), None);
        assert_eq!(st.cache().find_block(h2 + 1).unwrap(), None);
    }

    #[test]
    fn find_account_for_address_returns_matching_account_for_own_ua() {
        // Create a test wallet with one account and expose one of its own UAs
        let mut state = create_test_wallet_with_one_account();
        let account = state.test_account().cloned().unwrap();

        state
            .wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();

        let (ua, _) = generate_unified_address_with_all_available_keys(&mut state, account.id());

        // Asserts that looking up the exact same UA returns the owning account
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &Address::Unified(Box::new(ua)));

        assert_eq!(result.unwrap(), Some(account.id()));
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn find_account_for_address_matches_address_stored_at_any_revision() {
        // The wallet stores each address in its most compatible encoding, but earlier
        // releases stored addresses at a fixed revision, and no migration re-encodes them.
        // Address lookup must resolve a row whatever revision its address was stored at.
        let mut state = create_test_wallet_with_one_account();
        let account = state.test_account().cloned().unwrap();
        state
            .wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();

        let (ua, _) = generate_unified_address_with_all_available_keys(&mut state, account.id());
        let address = Address::Unified(Box::new(ua));
        let mut stored = address.encode(state.network());

        for revision in [
            zcash_address::unified::Revision::R2,
            zcash_address::unified::Revision::R0,
        ] {
            let encoded = address.encode_revision(state.network(), revision).unwrap();
            state
                .wallet_mut()
                .conn_mut()
                .execute(
                    "UPDATE addresses SET address = :encoded WHERE address = :stored",
                    named_params![":encoded": encoded, ":stored": stored],
                )
                .unwrap();
            stored = encoded;

            assert_eq!(
                state
                    .wallet()
                    .find_account_for_address(state.network(), &address)
                    .unwrap(),
                Some(account.id()),
                "lookup failed for an address stored at {revision:?}",
            );
        }
    }

    #[test]
    fn find_account_for_address_returns_none_for_unknown_address() {
        // Create a test wallet with one account
        let st = create_test_wallet_with_one_account();

        // Build a transparent address that is not present in the wallet DB
        let unknown_address = Address::Transparent(
            ::transparent::address::TransparentAddress::PublicKeyHash([0u8; 20]),
        );

        // Asserts that an unrelated address does not resolve to any account
        assert_eq!(
            st.wallet()
                .find_account_for_address(st.network(), &unknown_address)
                .unwrap(),
            None
        );
    }

    #[test]
    fn find_account_for_address_returns_matching_account_for_receivers_of_own_ua() {
        // Create a test wallet with one account and expose one of its own UAs
        let mut state = create_test_wallet_with_one_account();
        let account = state.test_account().cloned().unwrap();
        state
            .wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();
        let (ua, _) = generate_unified_address_with_all_available_keys(&mut state, account.id());
        // Asserts that looking up a receiver address extracted from the stored UA
        // returns the owning account via the non-UA query path.
        if let Some(taddr) = ua.transparent().and_then(TransparentReceiver::legacy) {
            let result = state
                .wallet()
                .find_account_for_address(state.network(), &Address::Transparent(*taddr));
            assert_eq!(result.unwrap(), Some(account.id()));
        }
        if let Some(pa) = ua.sapling() {
            let result = state
                .wallet()
                .find_account_for_address(state.network(), &Address::Sapling(Box::new(*pa)));
            assert_eq!(result.unwrap(), Some(account.id()));
        }
    }

    #[test]
    fn find_account_for_address_finds_sapling_address_that_wallet_never_generated() {
        // Create a wallet with two accounts that have different viewing keys.
        let mut state = create_test_wallet_with_one_account();
        let first_account_id = state.test_account().unwrap().id();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(state.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let (second_account_id, _) = state
            .wallet_mut()
            .create_account("", &Secret::new(vec![1u8; 32]), &birthday, None)
            .unwrap();

        for account_id in [first_account_id, second_account_id] {
            let address = sapling_address_that_wallet_never_generated(&state, account_id);

            // The lookup finds the account whose viewing key derives the address.
            assert_eq!(
                state
                    .wallet()
                    .find_account_for_address(state.network(), &Address::Sapling(Box::new(address)))
                    .unwrap(),
                Some(account_id),
            );
        }
    }

    #[test]
    fn find_account_for_address_returns_none_for_sapling_address_of_unknown_key() {
        let state = create_test_wallet_with_one_account();

        // Derive a Sapling address from a key that no account in the wallet holds.
        let address =
            UnifiedSpendingKey::from_seed(&state.network(), &[99u8; 32], zip32::AccountId::ZERO)
                .expect("valid seed")
                .to_unified_full_viewing_key()
                .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                .expect("default address must be derivable")
                .0
                .sapling()
                .cloned()
                .expect("UA must have sapling receiver");

        assert_eq!(
            state
                .wallet()
                .find_account_for_address(state.network(), &Address::Sapling(Box::new(address)))
                .unwrap(),
            None,
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn find_account_for_address_finds_tex_address_of_tracked_transparent_address() {
        // Create a test wallet with one account and expose one of its own UAs
        let mut state = create_test_wallet_with_one_account();
        let account = state.test_account().cloned().unwrap();
        state
            .wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();
        let (ua, _) = generate_unified_address_with_all_available_keys(&mut state, account.id());

        // A TEX address holds the public key hash of a transparent P2PKH address.
        let ::transparent::address::TransparentAddress::PublicKeyHash(pubkey_hash) = ua
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .expect("UA must have transparent receiver")
        else {
            panic!("the transparent receiver of the UA must be a P2PKH address");
        };

        // The lookup finds the account that controls the P2PKH address.
        assert_eq!(
            state
                .wallet()
                .find_account_for_address(state.network(), &Address::Tex(*pubkey_hash))
                .unwrap(),
            Some(account.id()),
        );
    }

    #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
    #[test]
    fn find_account_for_ua_finds_via_transparent_receiver_cache() {
        // Create a test wallet with one account
        let mut state = create_test_wallet_with_one_account();
        let account = state.test_account().cloned().unwrap();
        let acc1_id = account.id();

        let account_rowid = delete_account_addresses(&mut state, acc1_id);

        // Inserts in the DB one row representing a transparent address of that account
        let transparent_address =
            UnifiedSpendingKey::from_seed(&state.network(), &[7u8; 32], zip32::AccountId::ZERO)
                .expect("valid seed")
                .to_unified_full_viewing_key()
                .default_address(UnifiedAddressRequest::unsafe_custom(Omit, Require, Require))
                .unwrap()
                .0
                .transparent()
                .and_then(TransparentReceiver::legacy)
                .cloned()
                .expect("UA must have transparent receiver");

        state
            .wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();

        state
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                transparent::store_address_range(
                    wdb.conn.0,
                    wdb.params(),
                    AccountRef(account_rowid),
                    TransparentKeyScope::EXTERNAL,
                    vec![(
                        Address::Transparent(transparent_address),
                        transparent_address,
                        NonHardenedChildIndex::ZERO,
                    )],
                )?;
                transparent::reserve_next_n_addresses(
                    wdb.conn.0,
                    wdb.params(),
                    &GapLimits::default(),
                    AccountRef(account_rowid),
                    TransparentKeyScope::EXTERNAL,
                    1,
                    TransactionExpiry::NEVER,
                )?;
                Ok::<_, SqliteClientError>(())
            })
            .unwrap();

        // Builds a new UA that shares the transparent receiver, but also has an
        // Orchard receiver coming from a different seed
        let usk_external =
            UnifiedSpendingKey::from_seed(&state.network(), &[99u8; 32], zip32::AccountId::ZERO)
                .expect("valid seed");

        let o_external = usk_external
            .to_unified_full_viewing_key()
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .expect("default address must be derivable")
            .0
            .orchard()
            .cloned()
            .expect("orchard receiver must be present");
        let address = Address::Unified(Box::new(
            UnifiedAddress::from_receivers(
                Some(o_external),
                None,
                Some(transparent_address),
                None,
                None,
            )
            .expect("orchard+transparent UA must be valid"),
        ));

        // Asserts that the unique possible account is found anyways, based on the transparent address,
        // since there are no UA conflicts.
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &address);
        assert_eq!(result.unwrap(), Some(acc1_id));
    }

    #[test]
    fn find_account_for_ua_finds_via_sapling() {
        // Create a test wallet with one account
        let mut state = create_test_wallet_with_one_account();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(state.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let sapling_activation = state.sapling_activation_height();

        let (acc1_id, _) = state
            .wallet_mut()
            .create_account("", &Secret::new(vec![0u8; 32]), &birthday, None)
            .unwrap();

        state
            .wallet_mut()
            .update_chain_tip(sapling_activation)
            .unwrap();

        // Expose a normal UA for that account and keep only its Sapling receiver
        let (ua1, _) = generate_unified_address_with_all_available_keys(&mut state, acc1_id);

        let sapling_receiver = ua1
            .sapling()
            .cloned()
            .expect("UA must have sapling receiver");

        let address = Address::Unified(Box::new(
            {
                #[cfg(feature = "orchard")]
                {
                    UnifiedAddress::from_receivers(None, Some(sapling_receiver), None, None, None)
                }

                #[cfg(not(feature = "orchard"))]
                {
                    UnifiedAddress::from_receivers(Some(sapling_receiver), None, None, None)
                }
            }
            .expect("sapling-only UA must be valid"),
        ));

        // Asserts that the account is still found via the shielded receiver flags path
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &address);

        assert_eq!(result.unwrap(), Some(acc1_id));
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn find_account_for_ua_finds_via_orchard() {
        // Create a test wallet with one account
        let mut state = create_test_wallet_with_one_account();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(state.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let sapling_activation = state.sapling_activation_height();

        let (acc1_id, _) = state
            .wallet_mut()
            .create_account("", &Secret::new(vec![0u8; 32]), &birthday, None)
            .unwrap();

        state
            .wallet_mut()
            .update_chain_tip(sapling_activation)
            .unwrap();

        // Expose a normal UA for that account and keep only its Orchard receiver
        let (ua1, _) = generate_unified_address_with_all_available_keys(&mut state, acc1_id);

        let orchard_receiver = ua1
            .orchard()
            .cloned()
            .expect("UA must have orchard receiver");

        let address = Address::Unified(Box::new(
            UnifiedAddress::from_receivers(Some(orchard_receiver), None, None, None, None)
                .expect("orchard-only UA must be valid"),
        ));

        // Asserts that the account is still found via the shielded receiver flags path
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &address);

        assert_eq!(result.unwrap(), Some(acc1_id));
    }

    /// A UA whose Sapling receiver belongs to account 1 and whose Orchard receiver
    /// belongs to account 2 must produce a `UnifiedAddressConflict` error.
    #[cfg(feature = "orchard")]
    #[test]
    fn find_account_for_ua_errors_when_receivers_map_to_different_accounts() {
        // Create a test wallet with two different accounts
        let mut state = create_test_wallet_with_one_account();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(state.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let sapling_activation = state.sapling_activation_height();

        let seed1 = Secret::new(vec![0u8; 32]);
        let seed2 = Secret::new(vec![1u8; 32]);

        let (acc1_id, _) = state
            .wallet_mut()
            .create_account("", &seed1, &birthday, None)
            .unwrap();
        let (acc2_id, _) = state
            .wallet_mut()
            .create_account("", &seed2, &birthday, None)
            .unwrap();

        state
            .wallet_mut()
            .update_chain_tip(sapling_activation)
            .unwrap();

        let (ua1, _) = generate_unified_address_with_all_available_keys(&mut state, acc1_id);
        let (ua2, _) = generate_unified_address_with_all_available_keys(&mut state, acc2_id);

        // Build a synthetic UA that mixes receivers from two different accounts
        let sapling_receiver_1 = ua1.sapling().cloned().unwrap();
        let orchard_receiver_2 = ua2.orchard().cloned().unwrap();

        let invalid_address = Address::Unified(Box::new(
            UnifiedAddress::from_receivers(
                Some(orchard_receiver_2),
                Some(sapling_receiver_1),
                None,
                None,
                None,
            )
            .expect("sapling+orchard UA must be valid"),
        ));

        // Asserts that the lookup reports a conflict instead of arbitrarily choosing one account
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &invalid_address);
        assert!(matches!(
            result,
            Err(FindAccountForAddressError::UnifiedAddressConflict)
        ));
    }

    fn create_test_wallet_with_one_account() -> TestState<(), TestDb, LocalNetwork> {
        TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build()
    }

    fn generate_unified_address_with_all_available_keys(
        state: &mut TestState<(), TestDb, LocalNetwork>,
        account_id: AccountUuid,
    ) -> (UnifiedAddress, DiversifierIndex) {
        state
            .wallet_mut()
            .get_next_available_address(
                account_id,
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
            )
            .unwrap()
            .expect("address generation for account 1 must succeed")
    }

    /// Derives a Sapling address that belongs to an account, but that the wallet does not
    /// track.
    ///
    /// - Preconditions: the wallet contains the account, and the viewing key of the account
    ///   has a Sapling component.
    /// - Inputs: the wallet state, and the identifier of the account.
    /// - Outputs: an address that the Sapling incoming viewing key of the account derives.
    ///   The wallet has no record of this address.
    /// - Side effects: none.
    fn sapling_address_that_wallet_never_generated(
        state: &TestState<(), TestDb, LocalNetwork>,
        account_id: AccountUuid,
    ) -> ::sapling::PaymentAddress {
        let account = state
            .wallet()
            .get_account(account_id)
            .unwrap()
            .expect("the wallet contains the account");
        let (_, address) = account
            .uivk()
            .sapling()
            .as_ref()
            .expect("the account has a Sapling viewing key")
            .find_address(DiversifierIndex::from(1_000_000u32))
            .expect("a valid diversifier exists at or above the start index");

        let tracked_addresses = state.wallet().list_addresses(account_id).unwrap();
        assert!(
            tracked_addresses
                .iter()
                .all(|tracked| match tracked.address() {
                    Address::Sapling(tracked) => **tracked != address,
                    Address::Unified(tracked) => tracked.sapling() != Some(&address),
                    Address::Transparent(_) | Address::Tex(_) => true,
                }),
            "the wallet must not track the address",
        );

        address
    }

    #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
    fn delete_account_addresses(
        state: &mut TestState<(), TestDb, LocalNetwork>,
        account_id: AccountUuid,
    ) -> i64 {
        // Remove from the DB all the addresses associated to the account
        let account_rowid: i64 = state
            .wallet()
            .conn()
            .query_row(
                "SELECT id FROM accounts WHERE uuid = :uuid",
                named_params![":uuid": account_id.expose_uuid()],
                |row| row.get(0),
            )
            .unwrap();

        state
            .wallet()
            .conn()
            .execute(
                "DELETE FROM addresses WHERE account_id = :account_id",
                named_params![":account_id": account_rowid],
            )
            .unwrap();
        account_rowid
    }
}
