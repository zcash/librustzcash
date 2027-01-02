//! Functions for initializing the various databases.

use std::{
    borrow::{Borrow, BorrowMut},
    collections::HashSet,
    fmt,
    rc::Rc,
};

use rand_core::Rng;
use regex::Regex;
use schemerz::{Migrator, MigratorError};
use schemerz_rusqlite::{RusqliteAdapter, RusqliteMigration};
use secrecy::SecretVec;
use shardtree::error::ShardTreeError;
use uuid::Uuid;

use zcash_client_backend::data_api::{SeedRelevance, WalletRead};
use zcash_keys::{encoding::UnifiedEncodingError, keys::AddressGenerationError};
use zcash_protocol::{consensus, value::BalanceError, zip315};

use self::migrations::verify_network_compatibility;

use super::commitment_tree;
use crate::{AccountUuid, WalletDb, error::SqliteClientError, util::Clock};

pub mod migrations;

const SQLITE_MAJOR_VERSION: u32 = 3;
const MIN_SQLITE_MINOR_VERSION: u32 = 35;

const MIGRATIONS_TABLE: &str = "schemer_migrations";

/// Errors that can occur when applying migrations to the wallet database.
#[derive(Debug)]
#[non_exhaustive]
pub enum WalletMigrationError {
    /// A feature required by the wallet database is not supported by the version of
    /// SQLite that the migration is running against.
    DatabaseNotSupported(String),

    /// The seed is required for the migration.
    SeedRequired,

    /// A seed was provided that is not relevant to any of the accounts within the wallet.
    ///
    /// Specifically, it is not relevant to any account for which [`Account::source`] is
    /// [`AccountSource::Derived`]. We do not check whether the seed is relevant to any
    /// imported account, because that would require brute-forcing the ZIP 32 account
    /// index space.
    ///
    /// [`Account::source`]: zcash_client_backend::data_api::Account::source
    /// [`AccountSource::Derived`]: zcash_client_backend::data_api::AccountSource::Derived
    SeedNotRelevant,

    /// Decoding of an existing value from its serialized form has failed.
    CorruptedData(String),

    /// An error occurred in migrating a Zcash address or key.
    AddressGeneration(AddressGenerationError),

    /// Wrapper for rusqlite errors.
    DbError(rusqlite::Error),

    /// Wrapper for amount balance violations
    BalanceError(BalanceError),

    /// Wrapper for commitment tree invariant violations
    CommitmentTree(Box<ShardTreeError<commitment_tree::Error>>),

    /// Reverting the specified migration is not supported.
    CannotRevert(Uuid),

    /// The stored unified viewing key of the account cannot be decoded.
    UnparsableViewingKey(AccountUuid, zcash_address::unified::ParseError),

    /// The stored unified viewing key of the account has a P2SH viewing key item that holds
    /// the same public key more than once. This version of the crate cannot decode such a
    /// key, so the account must be removed with an earlier version before the migration.
    RepeatedP2shPublicKey(AccountUuid),

    /// Some other unexpected violation of database business rules occurred
    Other(Box<SqliteClientError>),
}

impl From<rusqlite::Error> for WalletMigrationError {
    fn from(e: rusqlite::Error) -> Self {
        WalletMigrationError::DbError(e)
    }
}

impl From<BalanceError> for WalletMigrationError {
    fn from(e: BalanceError) -> Self {
        WalletMigrationError::BalanceError(e)
    }
}

impl From<ShardTreeError<commitment_tree::Error>> for WalletMigrationError {
    fn from(e: ShardTreeError<commitment_tree::Error>) -> Self {
        WalletMigrationError::CommitmentTree(Box::new(e))
    }
}

impl From<UnifiedEncodingError> for WalletMigrationError {
    fn from(e: UnifiedEncodingError) -> Self {
        WalletMigrationError::Other(Box::new(SqliteClientError::UnifiedEncoding(e)))
    }
}

impl From<AddressGenerationError> for WalletMigrationError {
    fn from(e: AddressGenerationError) -> Self {
        WalletMigrationError::AddressGeneration(e)
    }
}

impl From<SqliteClientError> for WalletMigrationError {
    fn from(value: SqliteClientError) -> Self {
        match value {
            SqliteClientError::CorruptedData(err) => WalletMigrationError::CorruptedData(err),
            SqliteClientError::DbError(err) => WalletMigrationError::DbError(err),
            SqliteClientError::CommitmentTree(err) => {
                WalletMigrationError::CommitmentTree(Box::new(err))
            }
            SqliteClientError::BalanceError(err) => WalletMigrationError::BalanceError(err),
            SqliteClientError::AddressGeneration(err) => {
                WalletMigrationError::AddressGeneration(err)
            }
            other => WalletMigrationError::Other(Box::new(other)),
        }
    }
}

impl fmt::Display for WalletMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self {
            WalletMigrationError::DatabaseNotSupported(version) => {
                write!(
                    f,
                    "The installed SQLite version {version} does not support operations required by the wallet."
                )
            }
            WalletMigrationError::SeedRequired => {
                write!(
                    f,
                    "The wallet seed is required in order to update the database."
                )
            }
            WalletMigrationError::SeedNotRelevant => {
                write!(
                    f,
                    "The provided seed is not relevant to any derived accounts in the database."
                )
            }
            WalletMigrationError::CorruptedData(reason) => {
                write!(f, "Wallet database is corrupted: {reason}")
            }
            WalletMigrationError::DbError(e) => write!(f, "{e}"),
            WalletMigrationError::BalanceError(e) => write!(f, "Balance error: {e:?}"),
            WalletMigrationError::CommitmentTree(e) => write!(f, "Commitment tree error: {e:?}"),
            WalletMigrationError::AddressGeneration(e) => {
                write!(f, "Address generation error: {e:?}")
            }
            WalletMigrationError::CannotRevert(uuid) => {
                write!(f, "Reverting migration {uuid} is not supported")
            }
            WalletMigrationError::UnparsableViewingKey(account, e) => {
                write!(
                    f,
                    "The viewing key of account {} cannot be decoded: {e}",
                    account.expose_uuid(),
                )
            }
            WalletMigrationError::RepeatedP2shPublicKey(account) => {
                write!(
                    f,
                    "The P2SH viewing key item of account {} holds the same public key more than once",
                    account.expose_uuid(),
                )
            }
            WalletMigrationError::Other(err) => {
                write!(f, "Unexpected violation of database business rules: {err}")
            }
        }
    }
}

impl std::error::Error for WalletMigrationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self {
            WalletMigrationError::DbError(e) => Some(e),
            WalletMigrationError::BalanceError(e) => Some(e),
            WalletMigrationError::CommitmentTree(e) => Some(e),
            WalletMigrationError::AddressGeneration(e) => Some(e),
            WalletMigrationError::Other(e) => Some(e),
            WalletMigrationError::UnparsableViewingKey(_, e) => Some(e),
            _ => None,
        }
    }
}

/// Helper to enable calling regular `WalletDb` methods inside the migration code.
///
/// In this context we can know the full set of errors that are generated by any call we
/// make, so we mark errors as unreachable instead of adding new `WalletMigrationError`
/// variants.
fn sqlite_client_error_to_wallet_migration_error(e: SqliteClientError) -> WalletMigrationError {
    match e {
        SqliteClientError::CorruptedData(e) => WalletMigrationError::CorruptedData(e),
        SqliteClientError::Protobuf(e) => WalletMigrationError::CorruptedData(e.to_string()),
        SqliteClientError::InvalidNote => {
            WalletMigrationError::CorruptedData("invalid note".into())
        }
        SqliteClientError::DecodingError(e) => WalletMigrationError::CorruptedData(e.to_string()),
        #[cfg(feature = "transparent-inputs")]
        SqliteClientError::TransparentDerivation(e) => {
            WalletMigrationError::CorruptedData(e.to_string())
        }
        #[cfg(feature = "transparent-inputs")]
        SqliteClientError::TransparentAddress(e) => {
            WalletMigrationError::CorruptedData(e.to_string())
        }
        SqliteClientError::DbError(e) => WalletMigrationError::DbError(e),
        SqliteClientError::Io(e) => WalletMigrationError::CorruptedData(e.to_string()),
        SqliteClientError::InvalidMemo(e) => WalletMigrationError::CorruptedData(e.to_string()),
        SqliteClientError::AddressGeneration(e) => WalletMigrationError::AddressGeneration(e),
        SqliteClientError::UnifiedEncoding(e) => {
            WalletMigrationError::Other(Box::new(SqliteClientError::UnifiedEncoding(e)))
        }
        e @ (SqliteClientError::UnsupportedViewingKey(_)
        | SqliteClientError::UnsupportedViewingKeyItem(_)) => {
            WalletMigrationError::Other(Box::new(e))
        }
        SqliteClientError::BadAccountData(e) => WalletMigrationError::CorruptedData(e),
        #[cfg(feature = "transparent-inputs")]
        e @ SqliteClientError::UnsupportedStoredAddressScope(_) => {
            WalletMigrationError::Other(Box::new(e))
        }
        #[cfg(feature = "transparent-inputs")]
        e @ SqliteClientError::UnparsableRedeemScript(_) => {
            WalletMigrationError::Other(Box::new(e))
        }
        #[cfg(feature = "transparent-inputs")]
        e @ (SqliteClientError::InvalidStoredPublicKeyLength
        | SqliteClientError::StandaloneAddressesNotSupported) => {
            WalletMigrationError::Other(Box::new(e))
        }
        #[cfg(feature = "transparent-inputs")]
        e @ SqliteClientError::Zip48Address(_) => WalletMigrationError::Other(Box::new(e)),
        #[cfg(feature = "zip-48")]
        e @ SqliteClientError::Zip48(_) => WalletMigrationError::Other(Box::new(e)),
        SqliteClientError::CommitmentTree(e) => WalletMigrationError::CommitmentTree(Box::new(e)),
        SqliteClientError::UnsupportedPoolType(pool) => WalletMigrationError::CorruptedData(
            format!("Wallet DB contains unsupported pool type {pool}"),
        ),
        SqliteClientError::BalanceError(e) => WalletMigrationError::BalanceError(e),
        SqliteClientError::TableNotEmpty => unreachable!("wallet already initialized"),
        SqliteClientError::BlockConflict(_)
        | SqliteClientError::NonSequentialBlocks
        | SqliteClientError::DivergedCheckpoints { .. }
        | SqliteClientError::PutBlocksCommitmentTree { .. }
        | SqliteClientError::TruncateCommitmentTree { .. }
        | SqliteClientError::RequestedRewindInvalid { .. }
        | SqliteClientError::PruneAboveWalletBirthday { .. }
        | SqliteClientError::KeyDerivationError(_)
        | SqliteClientError::Zip32AccountIndexOutOfRange
        | SqliteClientError::AccountCollision(_)
        | SqliteClientError::AccountBirthdayAfterKeyBirthday { .. }
        | SqliteClientError::CacheMiss(_)
        | SqliteClientError::BackendError(_) => {
            unreachable!("we only call WalletRead methods; mutations can't occur")
        }
        #[cfg(feature = "transparent-inputs")]
        SqliteClientError::AddressNotRecognized(_) => {
            unreachable!("we only call WalletRead methods; mutations can't occur")
        }
        SqliteClientError::AccountUnknown => {
            unreachable!("all accounts are known in migration context")
        }
        SqliteClientError::UnknownZip32Derivation => {
            unreachable!("we don't call methods that require operating on imported accounts")
        }
        SqliteClientError::ChainHeightUnknown => {
            unreachable!("we don't call methods that require a known chain height")
        }
        #[cfg(feature = "transparent-inputs")]
        SqliteClientError::ReachedGapLimit(..) => {
            unreachable!("we don't do ephemeral address tracking")
        }
        #[cfg(feature = "zip-48")]
        e @ SqliteClientError::MultipleChangeAddresses => WalletMigrationError::Other(Box::new(e)),
        SqliteClientError::DiversifierIndexReuse(i, _) => {
            WalletMigrationError::CorruptedData(format!(
                "invalid attempt to overwrite address at diversifier index {}",
                u128::from(i)
            ))
        }
        SqliteClientError::IneligibleNotes => {
            unreachable!("there are no ineligible notes in migrations")
        }
        SqliteClientError::AddressReuse(_, _) => {
            unreachable!("we don't create transactions in migrations")
        }
        SqliteClientError::NoteFilterInvalid(_) => {
            unreachable!("we don't do note selection in migrations")
        }
        #[cfg(feature = "transparent-inputs")]
        SqliteClientError::Scheduling(e) => {
            WalletMigrationError::Other(Box::new(SqliteClientError::Scheduling(e)))
        }
        #[cfg(feature = "transparent-inputs")]
        SqliteClientError::NotificationMismatch { .. }
        | SqliteClientError::PqHistoryFilterMismatch => {
            unreachable!("we don't service transaction data requests in migrations")
        }
        #[cfg(feature = "transparent-key-import")]
        SqliteClientError::StandaloneImportConflict(_) => {
            unreachable!("we do not import standalone transparent addresses in migrations")
        }
        #[cfg(feature = "orchard")]
        SqliteClientError::HistoricalFrontierInvalid(_)
        | SqliteClientError::HistoricalWitnessUnavailable { .. } => {
            unreachable!("we do not generate historical witnesses in migrations")
        }
        #[cfg(feature = "transparent-inputs")]
        SqliteClientError::FeeRuleError(_) => {
            unreachable!("we don't use fee rules in migrations")
        }
        #[cfg(feature = "transparent-inputs")]
        e @ (SqliteClientError::TransparentOutputConflict(_)
        | SqliteClientError::PqReceiverGap { .. }
        | SqliteClientError::PqReceiverMismatch(_)
        | SqliteClientError::PqSpendingKeyMismatch(_)
        | SqliteClientError::PqSpendingKeyModeMismatch(_)
        | SqliteClientError::PqReceiverConflict(_)
        | SqliteClientError::PqReceiversNotProvisioned(_)
        | SqliteClientError::PqWindowFull(_)
        | SqliteClientError::ThresholdPolicyNetworkMismatch { .. }
        | SqliteClientError::ThresholdPolicyWithoutAddress
        | SqliteClientError::ThresholdPolicyNotAnExtension(_)
        | SqliteClientError::NotAThresholdPolicyAccount(_)
        | SqliteClientError::ReceiversOfThresholdPolicyAccount(_)
        | SqliteClientError::ThresholdPolicyAddressIssuance(_)) => {
            WalletMigrationError::Other(Box::new(e))
        }
    }
}

/// Sets up the internal structure of the data database.
///
/// This procedure will automatically perform migration operations to update the wallet database to
/// the database structure required by the current version of this library, and should be invoked
/// at least once any time a client program upgrades to a new version of this library.  The
/// operation of this procedure is idempotent, so it is safe (though not required) to invoke this
/// operation every time the wallet is opened.
///
/// In order to correctly apply migrations to accounts derived from a seed, sometimes the
/// optional `seed` argument is required. This function should first be invoked with
/// `seed` set to `None`; if a pending migration requires the seed, the function returns
/// `Err(schemerz::MigratorError::Migration { error: WalletMigrationError::SeedRequired, .. })`.
/// The caller can then re-call this function with the necessary seed.
///
/// > Note that currently only one seed can be provided; as such, wallets containing
/// > accounts derived from several different seeds are unsupported, and will result in an
/// > error. Support for multi-seed wallets is being tracked in [zcash/librustzcash#1284].
///
/// When the `seed` argument is provided, the seed is checked against the database for
/// _relevance_: if any account in the wallet for which [`Account::source`] is
/// [`AccountSource::Derived`] can be derived from the given seed, the seed is relevant to
/// the wallet. If the given seed is not relevant, the function returns
/// `Err(schemerz::MigratorError::Migration { error: WalletMigrationError::SeedNotRelevant, .. })`
/// or `Err(schemerz::MigratorError::Adapter(WalletMigrationError::SeedNotRelevant))`.
///
/// We do not check whether the seed is relevant to any imported account, because that
/// would require brute-forcing the ZIP 32 account index space. Consequentially, seed-requiring
/// migrations cannot be applied to imported accounts.
///
/// It is safe to use a wallet database previously created without the ability to create
/// transparent spends with a build that enables transparent spends (via use of the
/// `transparent-inputs` feature flag.) The reverse is unsafe, as wallet balance calculations would
/// ignore the transparent UTXOs already controlled by the wallet.
///
/// [zcash/librustzcash#1284]: https://github.com/zcash/librustzcash/issues/1284
/// [`Account::source`]: zcash_client_backend::data_api::Account::source
/// [`AccountSource::Derived`]: zcash_client_backend::data_api::AccountSource::Derived
///
/// # Examples
///
/// ```
/// # use std::error::Error;
/// # use secrecy::SecretVec;
/// # use tempfile::NamedTempFile;
/// use rand::{rand_core::UnwrapErr, rngs::SysRng};
/// use zcash_protocol::consensus::Network;
/// use zcash_client_sqlite::{
///     WalletDb,
///     util::SystemClock,
///     wallet::init::{WalletMigrationError, init_wallet_db},
/// };
///
/// # fn main() -> Result<(), Box<dyn Error>> {
/// # let data_file = NamedTempFile::new().unwrap();
/// # let get_data_db_path = || data_file.path();
/// # let load_seed = || -> Result<_, String> { Ok(SecretVec::new(vec![])) };
/// let mut db = WalletDb::for_path(get_data_db_path(), Network::TestNetwork, SystemClock, UnwrapErr(SysRng))?;
/// match init_wallet_db(&mut db, None) {
///     Err(e)
///         if matches!(
///             e.source().and_then(|e| e.downcast_ref()),
///             Some(&WalletMigrationError::SeedRequired)
///         ) =>
///     {
///         let seed = load_seed()?;
///         init_wallet_db(&mut db, Some(seed))
///     }
///     res => res,
/// }?;
/// # Ok(())
/// # }
/// ```
// TODO: It would be possible to make the transition from providing transparent support to no
// longer providing transparent support safe, by including a migration that verifies that no
// unspent transparent outputs exist in the wallet at the time of upgrading to a version of
// the library that does not support transparent use. It might be a good idea to add an explicit
// check for unspent transparent outputs whenever running initialization with a version of the
// library *not* compiled with the `transparent-inputs` feature flag, and fail if any are present.
pub fn init_wallet_db<
    C: BorrowMut<rusqlite::Connection>,
    P: consensus::Parameters + zip315::Parameters + 'static,
    CL: Clock + Clone + 'static,
    R: Rng + Clone + 'static,
>(
    wdb: &mut WalletDb<C, P, CL, R>,
    seed: Option<SecretVec<u8>>,
) -> Result<(), MigratorError<Uuid, WalletMigrationError>> {
    if let Some(seed) = seed {
        WalletMigrator::new().with_seed(seed)
    } else {
        WalletMigrator::new()
    }
    .init_or_migrate(wdb)
}

/// A migrator that sets up the internal structure of the wallet database.
///
/// This procedure will automatically perform migration operations to update the wallet
/// database to the database structure required by the current version of this library,
/// and should be invoked at least once any time a client program upgrades to a new
/// version of this library. The operation of this procedure is idempotent, so it is safe
/// (though not required) to invoke this operation every time the wallet is opened.
///
/// In order to correctly apply migrations to accounts derived from a seed, sometimes the
/// seed is required. The migrator should first be used without calling [`Self::with_seed`];
/// if a pending migration requires the seed, [`Self::init_or_migrate`] returns
/// `Err(schemerz::MigratorError::Migration { error: WalletMigrationError::SeedRequired, .. })`.
/// The caller can then call [`Self::with_seed`] and then re-call [`Self::init_or_migrate`]
/// with the necessary seed.
///
/// > Note that currently only one seed can be provided; as such, wallets containing
/// > accounts derived from several different seeds are unsupported, and will result in an
/// > error. Support for multi-seed wallets is being tracked in [zcash/librustzcash#1284].
///
/// When a seed is provided, it is checked against the database for _relevance_: if any
/// account in the wallet for which [`Account::source`] is [`AccountSource::Derived`] can
/// be derived from the given seed, the seed is relevant to the wallet. If the given seed
/// is not relevant, [`Self::init_or_migrate`] returns
/// `Err(schemerz::MigratorError::Migration { error: WalletMigrationError::SeedNotRelevant, .. })`
/// or `Err(schemerz::MigratorError::Adapter(WalletMigrationError::SeedNotRelevant))`.
///
/// We do not check whether the seed is relevant to any imported account, because that
/// would require brute-forcing the ZIP 32 account index space. Consequentially, seed-requiring
/// migrations cannot be applied to imported accounts.
///
/// It is safe to use a wallet database previously created without the ability to create
/// transparent spends with a build that enables transparent spends (via use of the
/// `transparent-inputs` feature flag.) The reverse is unsafe, as wallet balance
/// calculations would ignore the transparent UTXOs already controlled by the wallet.
///
/// [zcash/librustzcash#1284]: https://github.com/zcash/librustzcash/issues/1284
/// [`Account::source`]: zcash_client_backend::data_api::Account::source
/// [`AccountSource::Derived`]: zcash_client_backend::data_api::AccountSource::Derived
///
/// # Examples
///
/// ```
/// # use std::error::Error;
/// # use secrecy::SecretVec;
/// # use tempfile::NamedTempFile;
/// use rand::{rand_core::UnwrapErr, rngs::SysRng};
/// use zcash_protocol::consensus::Network;
/// use zcash_client_sqlite::{
///     WalletDb,
///     util::SystemClock,
///     wallet::init::{WalletMigrationError, WalletMigrator},
/// };
///
/// # fn main() -> Result<(), Box<dyn Error>> {
/// # let data_file = NamedTempFile::new().unwrap();
/// # let get_data_db_path = || data_file.path();
/// # let load_seed = || -> Result<_, String> { Ok(SecretVec::new(vec![])) };
/// let mut db = WalletDb::for_path(get_data_db_path(), Network::TestNetwork, SystemClock, UnwrapErr(SysRng))?;
/// match WalletMigrator::new().init_or_migrate(&mut db) {
///     Err(e)
///         if matches!(
///             e.source().and_then(|e| e.downcast_ref()),
///             Some(&WalletMigrationError::SeedRequired)
///         ) =>
///     {
///         let seed = load_seed()?;
///         WalletMigrator::new()
///             .with_seed(seed)
///             .init_or_migrate(&mut db)
///     }
///     res => res,
/// }?;
/// # Ok(())
/// # }
/// ```
pub struct WalletMigrator {
    seed: Option<SecretVec<u8>>,
    verify_seed_relevance: bool,
    external_migrations: Option<Vec<Box<dyn RusqliteMigration<Error = WalletMigrationError>>>>,
}

impl Default for WalletMigrator {
    fn default() -> Self {
        Self::new()
    }
}

impl WalletMigrator {
    /// Constructs a new wallet migrator.
    pub fn new() -> Self {
        Self {
            seed: None,
            verify_seed_relevance: true,
            external_migrations: None,
        }
    }

    /// Sets the seed for the migrator to use.
    pub fn with_seed(mut self, seed: SecretVec<u8>) -> Self {
        self.seed = Some(seed);
        self
    }

    /// API for internal test usage only.
    #[cfg(test)]
    pub(crate) fn ignore_seed_relevance(mut self) -> Self {
        self.verify_seed_relevance = false;
        self
    }

    /// Sets the external migration graph to apply alongside the internal migrations.
    ///
    /// From a data management perspective, it can be useful to store additional data
    /// alongside the `zcash_client_sqlite` wallet database. This method enables you to
    /// provide an external [`schemerz`] migration graph that the migrator will apply to
    /// the wallet database.
    ///
    /// # WARNING
    ///
    /// **DO NOT** depend on or modify internal details of the `zcash_client_sqlite`
    /// schema!
    ///
    /// The internal migrations are written to take into account internal relationships
    /// between the `zcash_client_sqlite` tables, but they will never take into account
    /// external tables. In particular, this means that you **MUST NOT**:
    /// - Modify the structure or contents of any internal table.
    /// - Assume that internal IDs will exist indefinitely (instead have a backup plan for
    ///   recovering your data relationships if a new internal migration affects your
    ///   foreign keys).
    ///
    /// The `zcash_client_sqlite` schema does not have any common prefix it uses for
    /// tables, indexes, or views. However, we promise to not use the prefix `ext_` for
    /// any internal names. Schema created by external migrations **MUST** use name
    /// prefixing with a prefix that is unlikely to collide with either the internal names
    /// or other potential external schemas (e.g. `ext_myappname_*`).
    ///
    /// # Integration
    ///
    /// In order to enable anchoring your external migrations correctly with respect to
    /// this library's internal migrations, we provide constants in the [`migrations`]
    /// module (for each release that adds a migration) which you can include within your
    /// [`schemerz::Migration::dependencies`] set. Prefer these release constants: each
    /// names a state of the migration graph that a published release exposed, so it is
    /// unaffected by the migrations that later releases add.
    ///
    /// When no released state is precise enough — most commonly when your migration
    /// depends on schema that has been added since the most recent release — the
    /// `migrations::ids` module, behind the `unstable` feature, provides the identifier
    /// of each individual internal migration. Those identifiers are for developing
    /// against unreleased schema; move the anchor to the release constant that covers
    /// it once that release exists.
    ///
    /// Each migration runs inside a database transaction, which has the following
    /// implications:
    /// - `PRAGMA foreign_keys` has no effect inside a transaction, so the migrator
    ///   handles foreign key enforcement itself:
    ///   - `PRAGMA foreign_keys = OFF` is set before running any migrations.
    ///   - `PRAGMA foreign_keys = ON` is set after all migrations are successful.
    /// - `PRAGMA legacy_alter_table` should only be used in cases where its effect is
    ///   explicitly intended, so the migrator does not use it globally. If you want to
    ///   rename tables without breaking foreign key relationships, you need to do so
    ///   yourself inside individual migrations:
    ///   ```sql
    ///   PRAGMA legacy_alter_table = ON;
    ///   DROP TABLE table_name;
    ///   ALTER TABLE table_name_new RENAME TO table_name;
    ///   PRAGMA legacy_alter_table = OFF;
    ///   ```
    pub fn with_external_migrations(
        mut self,
        migrations: Vec<Box<dyn RusqliteMigration<Error = WalletMigrationError>>>,
    ) -> Self {
        self.external_migrations = Some(migrations);
        self
    }

    /// Returns the identifiers of the migrations that [`Self::init_or_migrate`] would apply
    /// to the given wallet database.
    ///
    /// The result includes the pending migrations among those given to
    /// [`Self::with_external_migrations`]. It is empty if and only if the database has every
    /// migration that this migrator would apply; for a database that has never been
    /// initialized, it contains all of them. The seed has no effect on the result.
    ///
    /// Use this method to detect a wallet database that must be migrated before it is used,
    /// without migrating it. A migration can be recorded in the database but unknown to this
    /// migrator, for example because a later version of this library applied it. The result
    /// does not report such a migration.
    ///
    /// This method does not write to the database.
    ///
    /// # Errors
    ///
    /// Returns [`WalletMigrationError::DbError`] if reading the database fails.
    pub fn pending_migrations<C: Borrow<rusqlite::Connection>, P, CL, R>(
        &self,
        wdb: &WalletDb<C, P, CL, R>,
    ) -> Result<HashSet<Uuid>, WalletMigrationError> {
        let applied = applied_migrations(wdb.conn.borrow())?;
        let external = self.external_migrations.iter().flatten().map(|m| m.id());

        Ok(migrations::ALL_MIGRATION_IDS
            .iter()
            .copied()
            .chain(external)
            .filter(|id| !applied.contains(id))
            .collect())
    }

    /// Sets up the internal structure of the given wallet database to be compatible with
    /// this library version.
    pub fn init_or_migrate<
        C: BorrowMut<rusqlite::Connection>,
        P: consensus::Parameters + zip315::Parameters + 'static,
        CL: Clock + Clone + 'static,
        R: Rng + Clone + 'static,
    >(
        self,
        wdb: &mut WalletDb<C, P, CL, R>,
    ) -> Result<(), MigratorError<Uuid, WalletMigrationError>> {
        self.init_or_migrate_to(wdb, &[])
    }

    /// Sets up the internal structure of the given wallet database to be compatible with
    /// this library version.
    pub(crate) fn init_or_migrate_to<
        C: BorrowMut<rusqlite::Connection>,
        P: consensus::Parameters + zip315::Parameters + 'static,
        CL: Clock + Clone + 'static,
        R: Rng + Clone + 'static,
    >(
        self,
        wdb: &mut WalletDb<C, P, CL, R>,
        target_migrations: &[Uuid],
    ) -> Result<(), MigratorError<Uuid, WalletMigrationError>> {
        init_wallet_db_internal(
            wdb,
            self.seed,
            self.external_migrations,
            target_migrations,
            self.verify_seed_relevance,
        )
    }
}

/// Returns the identifiers of the migrations that the database records as applied.
///
/// The result is empty if the migrations table does not exist.
fn applied_migrations(conn: &rusqlite::Connection) -> Result<HashSet<Uuid>, rusqlite::Error> {
    if !conn.table_exists(None, MIGRATIONS_TABLE)? {
        return Ok(HashSet::new());
    }

    conn.prepare(&format!("SELECT id FROM {MIGRATIONS_TABLE}"))?
        .query_map([], |row| row.get(0))?
        .collect()
}

fn init_wallet_db_internal<
    C: BorrowMut<rusqlite::Connection>,
    P: consensus::Parameters + zip315::Parameters + 'static,
    CL: Clock + Clone + 'static,
    R: Rng + Clone + 'static,
>(
    wdb: &mut WalletDb<C, P, CL, R>,
    seed: Option<SecretVec<u8>>,
    external_migrations: Option<Vec<Box<dyn RusqliteMigration<Error = WalletMigrationError>>>>,
    target_migrations: &[Uuid],
    verify_seed_relevance: bool,
) -> Result<(), MigratorError<Uuid, WalletMigrationError>> {
    let seed = seed.map(Rc::new);

    verify_sqlite_version_compatibility(wdb.conn.borrow()).map_err(MigratorError::Adapter)?;

    // Turn off foreign key enforcement, to ensure that table replacement does not break foreign
    // key references in table definitions.
    //
    // It is necessary to perform this operation globally using the outer connection because this
    // pragma has no effect when set or unset within a transaction.
    wdb.conn
        .borrow()
        .execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(|e| MigratorError::Adapter(WalletMigrationError::from(e)))?;

    // Temporarily take ownership of the connection in a wrapper to perform the initial migration
    // table setup. This extra adapter creation could be omitted if `RusqliteAdapter` provided an
    // accessor for the connection that it wraps, or if it provided a mechanism to query to
    // determine whether a given migration has been applied. (see
    // https://github.com/zcash/schemerz/issues/6)
    {
        let adapter = RusqliteAdapter::<'_, WalletMigrationError>::new(
            wdb.conn.borrow_mut(),
            Some(MIGRATIONS_TABLE.to_string()),
        );
        adapter.init().expect("Migrations table setup succeeds.");
    }

    // Now that we are certain that the migrations table exists, verify that if the database
    // already contains account data, any stored UFVKs correspond to the same network that the
    // migrations are being run for.
    verify_network_compatibility(wdb.conn.borrow(), &wdb.params).map_err(MigratorError::Adapter)?;

    // Now create the adapter that we're actually going to use to perform the migrations, and
    // proceed.
    let adapter = RusqliteAdapter::new(wdb.conn.borrow_mut(), Some(MIGRATIONS_TABLE.to_string()));
    let mut migrator = Migrator::new(adapter);
    migrator
        .register_multiple(
            migrations::all_migrations(
                &wdb.params,
                wdb.clock.clone(),
                wdb.rng.clone(),
                seed.clone(),
                #[cfg(feature = "transparent-inputs")]
                wdb.gap_limits,
            )
            .into_iter(),
        )
        .expect("Wallet migration registration should have been successful.");
    if let Some(migrations) = external_migrations {
        migrator.register_multiple(migrations.into_iter())?;
    }
    if target_migrations.is_empty() {
        migrator.up(None)?;
    } else {
        for target_migration in target_migrations {
            migrator.up(Some(*target_migration))?;
        }
    }
    wdb.conn
        .borrow()
        .execute("PRAGMA foreign_keys = ON", [])
        .map_err(|e| MigratorError::Adapter(WalletMigrationError::from(e)))?;

    // Now that the migration succeeded, check whether the seed is relevant to the wallet.
    // We can only check this if we have migrated as far as `full_account_ids::MIGRATION_ID`,
    // but unfortunately `schemer` does not currently expose its DAG of migrations. As a
    // consequence, the caller has to choose whether or not this check should be performed
    // based upon which migrations they're asking to apply.
    if verify_seed_relevance && let Some(seed) = &seed {
        match wdb
            .seed_relevance_to_derived_accounts(seed)
            .map_err(sqlite_client_error_to_wallet_migration_error)?
        {
            SeedRelevance::Relevant { .. } => (),
            // Every seed is relevant to a wallet with no accounts; this is most likely a
            // new wallet database being initialized for the first time.
            SeedRelevance::NoAccounts => (),
            // No seed is relevant to a wallet that only has imported accounts.
            SeedRelevance::NotRelevant | SeedRelevance::NoDerivedAccounts => {
                return Err(WalletMigrationError::SeedNotRelevant.into());
            }
        }
    }

    // With the seed, answer the post-quantum receiver request of each account that the seed
    // derives. This step runs on every call that passes the seed to a fully migrated database.
    // A wallet that was migrated without the seed, or with an unrelated seed, therefore gets its
    // requested receivers on a later call with the right seed. Under the initial restrictions of
    // ZIP 333 (a window of size 1), the request of an account without receivers is key index 0.
    #[cfg(feature = "pq-transparent")]
    if target_migrations.is_empty()
        && let Some(seed) = &seed
    {
        wdb.transactionally(|wdb| {
            crate::wallet::transparent::pq::provision_requested_receivers_for_seed(
                wdb.conn.0,
                &wdb.params,
                &wdb.gap_limits,
                seed,
            )
        })
        .map_err(|e| MigratorError::Adapter(sqlite_client_error_to_wallet_migration_error(e)))?;
    }

    Ok(())
}

/// Verify that the sqlite version in use supports the features required by this library.
/// Note that the version of sqlite available to the database backend may be different
/// from what is used to query the views that are part of the public API.
fn verify_sqlite_version_compatibility(
    conn: &rusqlite::Connection,
) -> Result<(), WalletMigrationError> {
    let sqlite_version =
        conn.query_row("SELECT sqlite_version()", [], |row| row.get::<_, String>(0))?;

    let version_re = Regex::new(r"^(?<major>[0-9]+)\.(?<minor>[0-9]+).*$").unwrap();
    let captures =
        version_re
            .captures(&sqlite_version)
            .ok_or(WalletMigrationError::DatabaseNotSupported(
                "Unknown".to_owned(),
            ))?;
    let parse_version_part = |part: &str| {
        captures[part].parse::<u32>().map_err(|_| {
            WalletMigrationError::CorruptedData(format!(
                "Cannot decode SQLite {} version component {}",
                part, &captures[part]
            ))
        })
    };
    let major = parse_version_part("major")?;
    let minor = parse_version_part("minor")?;

    if major != SQLITE_MAJOR_VERSION || minor < MIN_SQLITE_MINOR_VERSION {
        Err(WalletMigrationError::DatabaseNotSupported(sqlite_version))
    } else {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use rand::Rng;
    use schemerz::MigratorError;
    use secrecy::SecretVec;
    use uuid::Uuid;
    use zcash_protocol::consensus;

    use crate::{WalletDb, util::Clock};

    use super::WalletMigrationError;

    pub(crate) fn init_wallet_db<
        P: consensus::Parameters + zcash_protocol::zip315::Parameters + 'static,
        CL: Clock + Clone + 'static,
        R: Rng + Clone + 'static,
    >(
        wdb: &mut WalletDb<rusqlite::Connection, P, CL, R>,
        seed: Option<SecretVec<u8>>,
    ) -> Result<(), MigratorError<Uuid, WalletMigrationError>> {
        super::init_wallet_db_internal(wdb, seed, None, &[], true)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use rand::Rng;
    use rusqlite::{self, Connection, ToSql, named_params};
    use schemerz_rusqlite::RusqliteMigration;
    use secrecy::Secret;

    use tempfile::NamedTempFile;
    use uuid::Uuid;

    use ::sapling::zip32::ExtendedFullViewingKey;
    use zcash_client_backend::data_api::testing::TestBuilder;
    use zcash_keys::{
        address::Address,
        encoding::{encode_extended_full_viewing_key, encode_payment_address},
        keys::{
            ReceiverRequirement::*, UnifiedAddressRequest, UnifiedFullViewingKey,
            UnifiedSpendingKey, sapling,
        },
    };
    use zcash_primitives::transaction::{TransactionData, TxVersion};
    use zcash_protocol::consensus::{self, BlockHeight, BranchId, Network, NetworkConstants};
    use zip32::AccountId;

    use super::{WalletMigrationError, WalletMigrator, migrations, testing::init_wallet_db};
    use crate::{
        UA_TRANSPARENT, WalletDb,
        testing::db::{TestDbFactory, test_clock, test_rng},
        util::Clock,
        wallet::db,
    };

    #[cfg(feature = "transparent-inputs")]
    use {
        crate::wallet::{self, PoolType, pool_code},
        zcash_address::test_vectors,
        zcash_client_backend::data_api::{AccountBirthday, AccountSource, WalletRead, WalletWrite},
        zcash_keys::address::TransparentReceiver,
        zcash_primitives::block::BlockHash,
        zcash_protocol::zip315::Epoch,
        zip32::DiversifierIndex,
    };

    use regex::Regex;

    pub(crate) fn describe_tables(conn: &Connection) -> Result<Vec<String>, rusqlite::Error> {
        let result = conn
            .prepare("SELECT sql FROM sqlite_schema WHERE type = 'table' ORDER BY tbl_name")?
            .query_and_then([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(result)
    }

    /// A schema statement's text with each parenthesis and comma surrounded by whitespace and every
    /// run of whitespace (including newlines) collapsed to a single space, so that two statements
    /// are compared for what they declare rather than how they were laid out.
    ///
    /// The comma is punctuation for the same reason the parentheses are, and it is load-bearing
    /// here: SQLite's `ALTER TABLE ... ADD COLUMN` splices the new definition into the stored text
    /// just before the closing parenthesis, so a repaired schema separates its last two columns
    /// with `\n        , ` where the `CREATE TABLE` that states the same shape writes `,\n`.
    pub(crate) fn normalize_sql(s: &str) -> String {
        let re = Regex::new(r"\s+").unwrap();
        let re_punct = Regex::new(r"([(),])").unwrap();
        re.replace_all(&re_punct.replace_all(s, " $1 "), " ")
            .trim()
            .to_string()
    }

    /// The identifier of [`ExternalMigration`].
    const EXTERNAL_MIGRATION_ID: Uuid = Uuid::from_u128(0x5f3f1ad1_0c4c_4c0e_9d55_0c2b1b7a5a36);

    /// A migration that a user of this crate applies alongside the internal migrations.
    struct ExternalMigration;

    impl schemerz::Migration<Uuid> for ExternalMigration {
        fn id(&self) -> Uuid {
            EXTERNAL_MIGRATION_ID
        }

        fn dependencies(&self) -> HashSet<Uuid> {
            migrations::CURRENT_LEAF_MIGRATIONS
                .iter()
                .copied()
                .collect()
        }

        fn description(&self) -> &'static str {
            "Adds a table that is external to the wallet schema."
        }
    }

    impl RusqliteMigration for ExternalMigration {
        type Error = WalletMigrationError;

        fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
            transaction.execute_batch("CREATE TABLE ext_test_pending (id INTEGER PRIMARY KEY)")?;
            Ok(())
        }

        fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
            Err(WalletMigrationError::CannotRevert(EXTERNAL_MIGRATION_ID))
        }
    }

    fn external_migrator() -> WalletMigrator {
        WalletMigrator::new().with_external_migrations(vec![Box::new(ExternalMigration)])
    }

    #[test]
    fn every_migration_is_pending_before_initialization() {
        let db_data =
            WalletDb::for_path(":memory:", Network::TestNetwork, test_clock(), test_rng()).unwrap();
        let exp_pending: HashSet<Uuid> = migrations::ALL_MIGRATION_IDS.iter().copied().collect();

        let pending = WalletMigrator::new().pending_migrations(&db_data).unwrap();

        assert_eq!(pending, exp_pending);
        // The check creates no table, including the table that records the migrations.
        assert_eq!(
            describe_tables(&db_data.conn).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn pending_migrations_are_those_that_the_migrator_then_applies() {
        let mut db_data =
            WalletDb::for_path(":memory:", Network::TestNetwork, test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db_data, migrations::V_0_20_0)
            .unwrap();
        let applied_before = super::applied_migrations(&db_data.conn).unwrap();

        let pending = WalletMigrator::new().pending_migrations(&db_data).unwrap();

        WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();
        let applied_after = super::applied_migrations(&db_data.conn).unwrap();
        let exp_pending: HashSet<Uuid> =
            applied_after.difference(&applied_before).copied().collect();
        assert!(!exp_pending.is_empty());
        assert_eq!(pending, exp_pending);

        let pending_after = WalletMigrator::new().pending_migrations(&db_data).unwrap();
        assert_eq!(pending_after, HashSet::new());
    }

    #[test]
    fn pending_migrations_include_external_migrations() {
        let mut db_data =
            WalletDb::for_path(":memory:", Network::TestNetwork, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();

        let pending = external_migrator().pending_migrations(&db_data).unwrap();
        assert_eq!(pending, HashSet::from([EXTERNAL_MIGRATION_ID]));

        external_migrator().init_or_migrate(&mut db_data).unwrap();
        let pending_after = external_migrator().pending_migrations(&db_data).unwrap();
        assert_eq!(pending_after, HashSet::new());

        // A migrator without the external migration does not report that the database has it.
        let pending_internal = WalletMigrator::new().pending_migrations(&db_data).unwrap();
        assert_eq!(pending_internal, HashSet::new());
    }

    #[test]
    fn verify_schema() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let normalize = normalize_sql;

        let expected_tables = vec![
            db::TABLE_ACCOUNTS,
            db::TABLE_ADDRESSES,
            db::TABLE_BLOCKS,
            db::TABLE_IRONWOOD_RECEIVED_NOTE_SPENDS,
            db::TABLE_IRONWOOD_RECEIVED_NOTES,
            db::TABLE_IRONWOOD_TREE_CAP,
            db::TABLE_IRONWOOD_TREE_CHECKPOINT_MARKS_REMOVED,
            db::TABLE_IRONWOOD_TREE_CHECKPOINTS,
            db::TABLE_IRONWOOD_TREE_RETAINED_CHECKPOINTS,
            db::TABLE_IRONWOOD_TREE_SHARDS,
            db::TABLE_NULLIFIER_MAP,
            db::TABLE_ORCHARD_IRONWOOD_MIGRATION_CROSSING_VALUES,
            db::TABLE_ORCHARD_IRONWOOD_MIGRATION_MINTED_OUTPUTS,
            db::TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING,
            db::TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_INPUTS,
            db::TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_OUTPUTS,
            db::TABLE_ORCHARD_IRONWOOD_MIGRATION_SPEND_NULLIFIERS,
            db::TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTION_DEPS,
            db::TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTIONS,
            db::TABLE_ORCHARD_IRONWOOD_MIGRATIONS,
            db::TABLE_ORCHARD_RECEIVED_NOTE_SPENDS,
            db::TABLE_ORCHARD_RECEIVED_NOTES,
            db::TABLE_ORCHARD_TREE_CAP,
            db::TABLE_ORCHARD_TREE_CHECKPOINT_MARKS_REMOVED,
            db::TABLE_ORCHARD_TREE_CHECKPOINTS,
            db::TABLE_ORCHARD_TREE_RETAINED_CHECKPOINTS,
            db::TABLE_ORCHARD_TREE_SHARDS,
            db::TABLE_SAPLING_IRONWOOD_MIGRATION_CROSSING_VALUES,
            db::TABLE_SAPLING_IRONWOOD_MIGRATION_MINTED_OUTPUTS,
            db::TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING,
            db::TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_INPUTS,
            db::TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_OUTPUTS,
            db::TABLE_SAPLING_IRONWOOD_MIGRATION_SPEND_NULLIFIERS,
            db::TABLE_SAPLING_IRONWOOD_MIGRATION_TRANSACTION_DEPS,
            db::TABLE_SAPLING_IRONWOOD_MIGRATION_TRANSACTIONS,
            db::TABLE_SAPLING_IRONWOOD_MIGRATIONS,
            db::TABLE_SAPLING_RECEIVED_NOTE_SPENDS,
            db::TABLE_SAPLING_RECEIVED_NOTES,
            db::TABLE_SAPLING_TREE_CAP,
            db::TABLE_SAPLING_TREE_CHECKPOINT_MARKS_REMOVED,
            db::TABLE_SAPLING_TREE_CHECKPOINTS,
            db::TABLE_SAPLING_TREE_RETAINED_CHECKPOINTS,
            db::TABLE_SAPLING_TREE_SHARDS,
            db::TABLE_SCAN_QUEUE,
            db::TABLE_SCHEMERZ_MIGRATIONS,
            db::TABLE_SENT_NOTES,
            db::TABLE_SQLITE_SEQUENCE,
            db::TABLE_THRESHOLD_POLICY_ACCOUNTS,
            db::TABLE_THRESHOLD_POLICY_COSIGNERS,
            db::TABLE_THRESHOLD_POLICY_KEYS,
            db::TABLE_TRANSACTIONS,
            db::TABLE_TRANSPARENT_RECEIVED_OUTPUT_SPENDS,
            db::TABLE_TRANSPARENT_RECEIVED_OUTPUTS,
            db::TABLE_TRANSPARENT_SPEND_LOCATOR_MAP,
            db::TABLE_TRANSPARENT_SPEND_MAP,
            db::TABLE_TRANSPARENT_SPEND_SEARCH_QUEUE,
            db::TABLE_TRANSPARENT_TX_ADDRESS_OBSERVATIONS,
            db::TABLE_TX_LOCATOR_MAP,
            db::TABLE_TX_RETRIEVAL_QUEUE,
            db::TABLE_ZIP48_ACCOUNT_DESCRIPTORS,
        ];

        let rows = describe_tables(&st.wallet().db().conn).unwrap();
        assert_eq!(rows.len(), expected_tables.len());
        for (actual, expected) in rows.iter().zip(expected_tables.iter()) {
            assert_eq!(normalize(actual), normalize(expected));
        }

        let expected_indices = vec![
            db::INDEX_ACCOUNTS_ORCHARD_IVK,
            db::INDEX_ACCOUNTS_P2PKH_IVK,
            db::INDEX_ACCOUNTS_P2SH_IVK,
            db::INDEX_ACCOUNTS_SAPLING_IVK,
            db::INDEX_ACCOUNTS_UFVK,
            db::INDEX_ACCOUNTS_UIVK,
            db::INDEX_ACCOUNTS_UUID,
            db::INDEX_HD_ACCOUNT,
            db::INDEX_ADDRESSES_ACCOUNTS,
            db::INDEX_ADDRESSES_CACHED_TRANSPARENT_RECEIVER_ADDRESS,
            db::INDEX_ADDRESSES_INDICES,
            db::INDEX_ADDRESSES_PQ_INDICES,
            db::INDEX_ADDRESSES_PUBKEYS,
            db::INDEX_ADDRESSES_T_INDICES,
            db::INDEX_IRONWOOD_RNS_NOTE,
            db::INDEX_IRONWOOD_RNS_TX,
            db::INDEX_IRONWOOD_RECEIVED_NOTES_ACCOUNT,
            db::INDEX_IRONWOOD_RECEIVED_NOTES_ADDRESS,
            db::INDEX_IRONWOOD_RECEIVED_NOTES_TX,
            db::INDEX_IRONWOOD_RECEIVED_NOTES_WITNESS_SETTLED_HEIGHT,
            db::INDEX_NF_MAP_LOCATOR_IDX,
            db::INDEX_ORCHARD_IRONWOOD_MIGRATION_TX_DUE,
            db::INDEX_ORCHARD_IRONWOOD_MIGRATIONS_ACCOUNT,
            db::INDEX_ORCHARD_RNS_NOTE,
            db::INDEX_ORCHARD_RNS_TX,
            db::INDEX_ORCHARD_RECEIVED_NOTES_ACCOUNT,
            db::INDEX_ORCHARD_RECEIVED_NOTES_ADDRESS,
            db::INDEX_ORCHARD_RECEIVED_NOTES_TX,
            db::INDEX_ORCHARD_RECEIVED_NOTES_WITNESS_SETTLED_HEIGHT,
            db::INDEX_SAPLING_IRONWOOD_MIGRATION_TX_DUE,
            db::INDEX_SAPLING_IRONWOOD_MIGRATIONS_ACCOUNT,
            db::INDEX_SAPLING_RNS_NOTE,
            db::INDEX_SAPLING_RNS_TX,
            db::INDEX_SAPLING_RECEIVED_NOTES_ACCOUNT,
            db::INDEX_SAPLING_RECEIVED_NOTES_ADDRESS,
            db::INDEX_SAPLING_RECEIVED_NOTES_TX,
            db::INDEX_SAPLING_RECEIVED_NOTES_WITNESS_SETTLED_HEIGHT,
            db::INDEX_SENT_NOTES_FROM_ACCOUNT,
            db::INDEX_SENT_NOTES_TO_ACCOUNT,
            db::INDEX_SENT_NOTES_TX,
            db::INDEX_TRANSPARENT_ROS_OUTPUT,
            db::INDEX_TRANSPARENT_ROS_TX,
            db::INDEX_TRANSPARENT_RECEIVED_OUTPUTS_ACCOUNT,
            db::INDEX_TRANSPARENT_RECEIVED_OUTPUTS_ADDRESS,
            db::INDEX_TRANSPARENT_RECEIVED_OUTPUTS_TX,
            db::INDEX_TRANSPARENT_RECEIVED_OUTPUTS_VALUE_ZAT,
            db::INDEX_TRANSPARENT_SPEND_LOCATOR_IDX,
            db::INDEX_TRANSPARENT_SPEND_MAP_TX,
            db::INDEX_TRANSPARENT_SPEND_SEARCH_TX,
            db::INDEX_TRANSPARENT_TX_ADDRESS_OBSERVATIONS_ADDRESS,
            db::INDEX_TX_RETIREVAL_QUEUE_DEPENDENT_TX,
        ];
        let mut indices_query = st
            .wallet()
            .db()
            .conn
            .prepare("SELECT sql FROM sqlite_master WHERE type = 'index' AND sql != '' ORDER BY tbl_name, name")
            .unwrap();
        let mut rows = indices_query.query([]).unwrap();
        let mut expected_idx = 0;
        while let Some(row) = rows.next().unwrap() {
            let actual: String = row.get(0).unwrap();
            assert_eq!(
                normalize(&actual),
                normalize(expected_indices[expected_idx])
            );
            expected_idx += 1;
        }

        let expected_views = vec![
            db::VIEW_ADDRESS_FIRST_USE.to_owned(),
            db::VIEW_ADDRESS_USES.to_owned(),
            db::view_ironwood_shard_scan_ranges(st.network()),
            db::view_ironwood_shard_unscanned_ranges(),
            db::VIEW_IRONWOOD_SHARDS_SCAN_STATE.to_owned(),
            db::view_migration_transactions(),
            db::view_orchard_shard_scan_ranges(st.network()),
            db::view_orchard_shard_unscanned_ranges(),
            db::VIEW_ORCHARD_SHARDS_SCAN_STATE.to_owned(),
            db::VIEW_RECEIVED_OUTPUT_SPENDS.to_owned(),
            db::VIEW_RECEIVED_OUTPUTS.to_owned(),
            db::view_sapling_shard_scan_ranges(st.network()),
            db::view_sapling_shard_unscanned_ranges(),
            db::VIEW_SAPLING_SHARDS_SCAN_STATE.to_owned(),
            db::VIEW_TRANSACTIONS.to_owned(),
            db::VIEW_TRANSACTIONS_WITH_PENDING_MIGRATIONS.to_owned(),
            db::VIEW_TX_OUTPUTS.to_owned(),
        ];

        let mut views_query = st
            .wallet()
            .db()
            .conn
            .prepare("SELECT sql FROM sqlite_schema WHERE type = 'view' ORDER BY tbl_name")
            .unwrap();
        let mut rows = views_query.query([]).unwrap();
        let mut expected_idx = 0;
        while let Some(row) = rows.next().unwrap() {
            let actual: String = row.get(0).unwrap();
            assert_eq!(normalize(&actual), normalize(&expected_views[expected_idx]));
            expected_idx += 1;
        }
    }

    /// The pool-migration store's canonical DDL and the schema the migrations actually leave behind
    /// are the same schema.
    ///
    /// They are written twice on purpose: `orchard_ironwood_migration_tables` is published, so it
    /// creates its tables from a frozen copy of the DDL it shipped with — down to naming the
    /// transfer ordinal `tx_id`, which `orchard_ironwood_migration_unsatisfiability` then renames —
    /// while the store's DDL states the shape those migrations converge on, and is what the
    /// fixtures that build a store without running any migration create. `verify_schema` above pins
    /// the constants compared here to the migration path, so this equates the two descriptions:
    /// were the canonical DDL to drift, a store built by a fixture would answer questions about a
    /// schema no wallet has.
    #[test]
    fn canonical_pool_migration_ddl_matches_the_migration_path() {
        let conn = Connection::open_in_memory().unwrap();
        crate::pool_migration::orchard_ironwood::init_migration_tables(&conn).unwrap();
        crate::pool_migration::sapling_ironwood::init_migration_tables(&conn).unwrap();

        let expected = [
            (
                "orchard_ironwood_migrations",
                db::TABLE_ORCHARD_IRONWOOD_MIGRATIONS,
            ),
            (
                "orchard_ironwood_migration_crossing_values",
                db::TABLE_ORCHARD_IRONWOOD_MIGRATION_CROSSING_VALUES,
            ),
            (
                "orchard_ironwood_migration_prep_inputs",
                db::TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_INPUTS,
            ),
            (
                "orchard_ironwood_migration_prep_outputs",
                db::TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_OUTPUTS,
            ),
            (
                "orchard_ironwood_migration_prep_direct_funding",
                db::TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING,
            ),
            (
                "orchard_ironwood_migration_transactions",
                db::TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTIONS,
            ),
            (
                "orchard_ironwood_migration_transaction_deps",
                db::TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTION_DEPS,
            ),
            (
                "orchard_ironwood_migration_spend_nullifiers",
                db::TABLE_ORCHARD_IRONWOOD_MIGRATION_SPEND_NULLIFIERS,
            ),
            (
                "orchard_ironwood_migration_minted_outputs",
                db::TABLE_ORCHARD_IRONWOOD_MIGRATION_MINTED_OUTPUTS,
            ),
            (
                "idx_orchard_ironwood_migration_tx_due",
                db::INDEX_ORCHARD_IRONWOOD_MIGRATION_TX_DUE,
            ),
            (
                "idx_orchard_ironwood_migrations_account",
                db::INDEX_ORCHARD_IRONWOOD_MIGRATIONS_ACCOUNT,
            ),
            (
                "sapling_ironwood_migrations",
                db::TABLE_SAPLING_IRONWOOD_MIGRATIONS,
            ),
            (
                "sapling_ironwood_migration_crossing_values",
                db::TABLE_SAPLING_IRONWOOD_MIGRATION_CROSSING_VALUES,
            ),
            (
                "sapling_ironwood_migration_prep_inputs",
                db::TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_INPUTS,
            ),
            (
                "sapling_ironwood_migration_prep_outputs",
                db::TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_OUTPUTS,
            ),
            (
                "sapling_ironwood_migration_prep_direct_funding",
                db::TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING,
            ),
            (
                "sapling_ironwood_migration_transactions",
                db::TABLE_SAPLING_IRONWOOD_MIGRATION_TRANSACTIONS,
            ),
            (
                "sapling_ironwood_migration_transaction_deps",
                db::TABLE_SAPLING_IRONWOOD_MIGRATION_TRANSACTION_DEPS,
            ),
            (
                "sapling_ironwood_migration_spend_nullifiers",
                db::TABLE_SAPLING_IRONWOOD_MIGRATION_SPEND_NULLIFIERS,
            ),
            (
                "sapling_ironwood_migration_minted_outputs",
                db::TABLE_SAPLING_IRONWOOD_MIGRATION_MINTED_OUTPUTS,
            ),
            (
                "idx_sapling_ironwood_migration_tx_due",
                db::INDEX_SAPLING_IRONWOOD_MIGRATION_TX_DUE,
            ),
            (
                "idx_sapling_ironwood_migrations_account",
                db::INDEX_SAPLING_IRONWOOD_MIGRATIONS_ACCOUNT,
            ),
        ];

        let mut stmt = conn
            .prepare("SELECT sql FROM sqlite_master WHERE name = ? AND sql IS NOT NULL")
            .unwrap();
        for (name, expected) in expected {
            let actual: String = stmt
                .query_row([name], |row| row.get(0))
                .unwrap_or_else(|e| panic!("the canonical DDL creates {name}: {e}"));
            assert_eq!(normalize_sql(&actual), normalize_sql(expected));
        }
    }

    #[test]
    fn external_schema_prefix_unused() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let mut names_query = st
            .wallet()
            .db()
            .conn
            .prepare("SELECT tbl_name FROM sqlite_schema")
            .unwrap();
        let mut rows = names_query.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let name: String = row.get(0).unwrap();
            assert!(!name.starts_with("ext_"));
        }
    }

    #[test]
    fn init_migrate_from_0_3_0() {
        fn init_0_3_0<P: consensus::Parameters, CL: Clock + Clone, R: Rng + Clone>(
            wdb: &mut WalletDb<rusqlite::Connection, P, CL, R>,
            extfvk: &ExtendedFullViewingKey,
            account: AccountId,
        ) -> Result<(), rusqlite::Error> {
            wdb.conn.execute(
                "CREATE TABLE accounts (
                    account INTEGER PRIMARY KEY,
                    extfvk TEXT NOT NULL,
                    address TEXT NOT NULL
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE blocks (
                    height INTEGER PRIMARY KEY,
                    hash BLOB NOT NULL,
                    time INTEGER NOT NULL,
                    sapling_tree BLOB NOT NULL
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE transactions (
                    id_tx INTEGER PRIMARY KEY,
                    txid BLOB NOT NULL UNIQUE,
                    created TEXT,
                    block INTEGER,
                    tx_index INTEGER,
                    expiry_height INTEGER,
                    raw BLOB,
                    FOREIGN KEY (block) REFERENCES blocks(height)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE received_notes (
                    id_note INTEGER PRIMARY KEY,
                    tx INTEGER NOT NULL,
                    output_index INTEGER NOT NULL,
                    account INTEGER NOT NULL,
                    diversifier BLOB NOT NULL,
                    value INTEGER NOT NULL,
                    rcm BLOB NOT NULL,
                    nf BLOB NOT NULL UNIQUE,
                    is_change INTEGER NOT NULL,
                    memo BLOB,
                    spent INTEGER,
                    FOREIGN KEY (tx) REFERENCES transactions(id_tx),
                    FOREIGN KEY (account) REFERENCES accounts(account),
                    FOREIGN KEY (spent) REFERENCES transactions(id_tx),
                    CONSTRAINT tx_output UNIQUE (tx, output_index)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE sapling_witnesses (
                    id_witness INTEGER PRIMARY KEY,
                    note INTEGER NOT NULL,
                    block INTEGER NOT NULL,
                    witness BLOB NOT NULL,
                    FOREIGN KEY (note) REFERENCES received_notes(id_note),
                    FOREIGN KEY (block) REFERENCES blocks(height),
                    CONSTRAINT witness_height UNIQUE (note, block)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE sent_notes (
                    id_note INTEGER PRIMARY KEY,
                    tx INTEGER NOT NULL,
                    output_index INTEGER NOT NULL,
                    from_account INTEGER NOT NULL,
                    address TEXT NOT NULL,
                    value INTEGER NOT NULL,
                    memo BLOB,
                    FOREIGN KEY (tx) REFERENCES transactions(id_tx),
                    FOREIGN KEY (from_account) REFERENCES accounts(account),
                    CONSTRAINT tx_output UNIQUE (tx, output_index)
                )",
                [],
            )?;

            let address = encode_payment_address(
                zcash_address::constants::hrp_sapling_payment_address(wdb.params.network_type()),
                &extfvk.default_address().1,
            );
            let extfvk = encode_extended_full_viewing_key(
                zcash_keys::constants::hrp_sapling_extended_full_viewing_key(
                    wdb.params.network_type(),
                ),
                extfvk,
            );
            wdb.conn.execute(
                "INSERT INTO accounts (account, extfvk, address)
                VALUES (?, ?, ?)",
                [
                    u32::from(account).to_sql()?,
                    extfvk.to_sql()?,
                    address.to_sql()?,
                ],
            )?;

            Ok(())
        }

        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();

        let seed = [0xab; 32];
        let account = AccountId::ZERO;
        let secret_key = sapling::spending_key(&seed, db_data.params.coin_type(), account)
            .expect("the derivation path yields a valid key");
        #[allow(deprecated)]
        let extfvk = secret_key.to_extended_full_viewing_key();

        init_0_3_0(&mut db_data, &extfvk, account).unwrap();
        assert_matches!(
            init_wallet_db(&mut db_data, Some(Secret::new(seed.to_vec()))),
            Ok(_)
        );
    }

    #[test]
    fn init_migrate_from_autoshielding_poc() {
        fn init_autoshielding<P: consensus::Parameters, CL, R>(
            wdb: &mut WalletDb<rusqlite::Connection, P, CL, R>,
            extfvk: &ExtendedFullViewingKey,
            account: AccountId,
        ) -> Result<(), rusqlite::Error> {
            wdb.conn.execute(
                "CREATE TABLE accounts (
                    account INTEGER PRIMARY KEY,
                    extfvk TEXT NOT NULL,
                    address TEXT NOT NULL,
                    transparent_address TEXT NOT NULL
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE blocks (
                    height INTEGER PRIMARY KEY,
                    hash BLOB NOT NULL,
                    time INTEGER NOT NULL,
                    sapling_tree BLOB NOT NULL
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE transactions (
                    id_tx INTEGER PRIMARY KEY,
                    txid BLOB NOT NULL UNIQUE,
                    created TEXT,
                    block INTEGER,
                    tx_index INTEGER,
                    expiry_height INTEGER,
                    raw BLOB,
                    FOREIGN KEY (block) REFERENCES blocks(height)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE received_notes (
                    id_note INTEGER PRIMARY KEY,
                    tx INTEGER NOT NULL,
                    output_index INTEGER NOT NULL,
                    account INTEGER NOT NULL,
                    diversifier BLOB NOT NULL,
                    value INTEGER NOT NULL,
                    rcm BLOB NOT NULL,
                    nf BLOB NOT NULL UNIQUE,
                    is_change INTEGER NOT NULL,
                    memo BLOB,
                    spent INTEGER,
                    FOREIGN KEY (tx) REFERENCES transactions(id_tx),
                    FOREIGN KEY (account) REFERENCES accounts(account),
                    FOREIGN KEY (spent) REFERENCES transactions(id_tx),
                    CONSTRAINT tx_output UNIQUE (tx, output_index)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE sapling_witnesses (
                    id_witness INTEGER PRIMARY KEY,
                    note INTEGER NOT NULL,
                    block INTEGER NOT NULL,
                    witness BLOB NOT NULL,
                    FOREIGN KEY (note) REFERENCES received_notes(id_note),
                    FOREIGN KEY (block) REFERENCES blocks(height),
                    CONSTRAINT witness_height UNIQUE (note, block)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE sent_notes (
                    id_note INTEGER PRIMARY KEY,
                    tx INTEGER NOT NULL,
                    output_index INTEGER NOT NULL,
                    from_account INTEGER NOT NULL,
                    address TEXT NOT NULL,
                    value INTEGER NOT NULL,
                    memo BLOB,
                    FOREIGN KEY (tx) REFERENCES transactions(id_tx),
                    FOREIGN KEY (from_account) REFERENCES accounts(account),
                    CONSTRAINT tx_output UNIQUE (tx, output_index)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE utxos (
                    id_utxo INTEGER PRIMARY KEY,
                    address TEXT NOT NULL,
                    prevout_txid BLOB NOT NULL,
                    prevout_idx INTEGER NOT NULL,
                    script BLOB NOT NULL,
                    value_zat INTEGER NOT NULL,
                    height INTEGER NOT NULL,
                    spent_in_tx INTEGER,
                    FOREIGN KEY (spent_in_tx) REFERENCES transactions(id_tx),
                    CONSTRAINT tx_outpoint UNIQUE (prevout_txid, prevout_idx)
                )",
                [],
            )?;

            let address = encode_payment_address(
                zcash_address::constants::hrp_sapling_payment_address(wdb.params.network_type()),
                &extfvk.default_address().1,
            );
            let extfvk = encode_extended_full_viewing_key(
                zcash_keys::constants::hrp_sapling_extended_full_viewing_key(
                    wdb.params.network_type(),
                ),
                extfvk,
            );
            wdb.conn.execute(
                "INSERT INTO accounts (account, extfvk, address, transparent_address)
                VALUES (?, ?, ?, '')",
                [
                    u32::from(account).to_sql()?,
                    extfvk.to_sql()?,
                    address.to_sql()?,
                ],
            )?;

            // add a sapling sent note
            wdb.conn.execute(
                "INSERT INTO blocks (height, hash, time, sapling_tree) \
                 VALUES (0, x'0000000000000000000000000000000000000000000000000000000000000000', 0, x'000000')",
                [],
            )?;

            let tx = TransactionData::from_parts(
                TxVersion::V4,
                BranchId::Canopy,
                0,
                BlockHeight::from(0),
                None,
                None,
                None,
                None,
            )
            .unwrap()
            .freeze()
            .unwrap();

            let mut tx_bytes = vec![];
            tx.write(&mut tx_bytes).unwrap();
            wdb.conn.execute(
                "INSERT INTO transactions (block, id_tx, txid, raw) VALUES (0, 0, :txid, :tx_bytes)",
                named_params![
                    ":txid": tx.txid().as_ref(),
                    ":tx_bytes": &tx_bytes[..]
                ],
            )?;
            wdb.conn.execute(
                "INSERT INTO sent_notes (tx, output_index, from_account, address, value)
                VALUES (0, 0, ?, ?, 0)",
                [u32::from(account).to_sql()?, address.to_sql()?],
            )?;

            Ok(())
        }

        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();

        let seed = [0xab; 32];
        let account = AccountId::ZERO;
        let secret_key = sapling::spending_key(&seed, db_data.params.coin_type(), account)
            .expect("the derivation path yields a valid key");
        #[allow(deprecated)]
        let extfvk = secret_key.to_extended_full_viewing_key();

        init_autoshielding(&mut db_data, &extfvk, account).unwrap();
        assert_matches!(
            init_wallet_db(&mut db_data, Some(Secret::new(seed.to_vec()))),
            Ok(_)
        );
    }

    #[test]
    fn init_migrate_from_main_pre_migrations() {
        fn init_main<P: consensus::Parameters, CL, R>(
            wdb: &mut WalletDb<rusqlite::Connection, P, CL, R>,
            ufvk: &UnifiedFullViewingKey,
            account: AccountId,
        ) -> Result<(), rusqlite::Error> {
            wdb.conn.execute(
                "CREATE TABLE accounts (
                    account INTEGER PRIMARY KEY,
                    ufvk TEXT,
                    address TEXT,
                    transparent_address TEXT
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE blocks (
                    height INTEGER PRIMARY KEY,
                    hash BLOB NOT NULL,
                    time INTEGER NOT NULL,
                    sapling_tree BLOB NOT NULL
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE transactions (
                    id_tx INTEGER PRIMARY KEY,
                    txid BLOB NOT NULL UNIQUE,
                    created TEXT,
                    block INTEGER,
                    tx_index INTEGER,
                    expiry_height INTEGER,
                    raw BLOB,
                    FOREIGN KEY (block) REFERENCES blocks(height)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE received_notes (
                    id_note INTEGER PRIMARY KEY,
                    tx INTEGER NOT NULL,
                    output_index INTEGER NOT NULL,
                    account INTEGER NOT NULL,
                    diversifier BLOB NOT NULL,
                    value INTEGER NOT NULL,
                    rcm BLOB NOT NULL,
                    nf BLOB NOT NULL UNIQUE,
                    is_change INTEGER NOT NULL,
                    memo BLOB,
                    spent INTEGER,
                    FOREIGN KEY (tx) REFERENCES transactions(id_tx),
                    FOREIGN KEY (account) REFERENCES accounts(account),
                    FOREIGN KEY (spent) REFERENCES transactions(id_tx),
                    CONSTRAINT tx_output UNIQUE (tx, output_index)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE sapling_witnesses (
                    id_witness INTEGER PRIMARY KEY,
                    note INTEGER NOT NULL,
                    block INTEGER NOT NULL,
                    witness BLOB NOT NULL,
                    FOREIGN KEY (note) REFERENCES received_notes(id_note),
                    FOREIGN KEY (block) REFERENCES blocks(height),
                    CONSTRAINT witness_height UNIQUE (note, block)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE sent_notes (
                    id_note INTEGER PRIMARY KEY,
                    tx INTEGER NOT NULL,
                    output_pool INTEGER NOT NULL,
                    output_index INTEGER NOT NULL,
                    from_account INTEGER NOT NULL,
                    address TEXT NOT NULL,
                    value INTEGER NOT NULL,
                    memo BLOB,
                    FOREIGN KEY (tx) REFERENCES transactions(id_tx),
                    FOREIGN KEY (from_account) REFERENCES accounts(account),
                    CONSTRAINT tx_output UNIQUE (tx, output_pool, output_index)
                )",
                [],
            )?;
            wdb.conn.execute(
                "CREATE TABLE utxos (
                    id_utxo INTEGER PRIMARY KEY,
                    address TEXT NOT NULL,
                    prevout_txid BLOB NOT NULL,
                    prevout_idx INTEGER NOT NULL,
                    script BLOB NOT NULL,
                    value_zat INTEGER NOT NULL,
                    height INTEGER NOT NULL,
                    spent_in_tx INTEGER,
                    FOREIGN KEY (spent_in_tx) REFERENCES transactions(id_tx),
                    CONSTRAINT tx_outpoint UNIQUE (prevout_txid, prevout_idx)
                )",
                [],
            )?;

            let ufvk_str = ufvk.encode(&wdb.params).unwrap();

            // Unified addresses at the time of the addition of migrations did not contain an
            // Orchard component.
            let ua_request = UnifiedAddressRequest::unsafe_custom(Omit, Require, UA_TRANSPARENT);
            let address_str = Address::from(
                ufvk.default_address(ua_request)
                    .expect("A valid default address exists for the UFVK")
                    .0,
            )
            .encode(&wdb.params);
            wdb.conn.execute(
                "INSERT INTO accounts (account, ufvk, address, transparent_address)
                VALUES (?, ?, ?, '')",
                [
                    u32::from(account).to_sql()?,
                    ufvk_str.to_sql()?,
                    address_str.to_sql()?,
                ],
            )?;

            // add a transparent "sent note"
            #[cfg(feature = "transparent-inputs")]
            {
                let taddr = Address::Transparent(
                    *ufvk
                        .default_address(ua_request)
                        .expect("A valid default address exists for the UFVK")
                        .0
                        .transparent()
                        .and_then(TransparentReceiver::legacy)
                        .unwrap(),
                )
                .encode(&wdb.params);
                wdb.conn.execute(
                    "INSERT INTO blocks (height, hash, time, sapling_tree) \
                 VALUES (0, x'0000000000000000000000000000000000000000000000000000000000000000', 0, x'000000')",
                    [],
                )?;
                wdb.conn.execute(
                    "INSERT INTO transactions (block, id_tx, txid) VALUES (0, 0, '')",
                    [],
                )?;
                wdb.conn.execute(
                    "INSERT INTO sent_notes (tx, output_pool, output_index, from_account, address, value)
                    VALUES (0, ?, 0, ?, ?, 0)",
                    [pool_code(PoolType::LEGACY_TRANSPARENT).to_sql()?, u32::from(account).to_sql()?, taddr.to_sql()?])?;
            }

            Ok(())
        }

        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();

        let seed = [0xab; 32];
        let account = AccountId::ZERO;
        let secret_key = UnifiedSpendingKey::from_seed(&db_data.params, &seed, account).unwrap();

        init_main(
            &mut db_data,
            &secret_key.to_unified_full_viewing_key(),
            account,
        )
        .unwrap();
        assert_matches!(
            init_wallet_db(&mut db_data, Some(Secret::new(seed.to_vec()))),
            Ok(_)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn account_produces_expected_ua_sequence() {
        let network = Network::MainNetwork;
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data =
            WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();
        assert_matches!(init_wallet_db(&mut db_data, None), Ok(_));

        // Prior to adding any accounts, every seed phrase is relevant to the wallet.
        let seed = test_vectors::UNIFIED[0].root_seed;
        let other_seed = [7; 32];
        assert_matches!(
            init_wallet_db(&mut db_data, Some(Secret::new(seed.to_vec()))),
            Ok(())
        );
        assert_matches!(
            init_wallet_db(&mut db_data, Some(Secret::new(other_seed.to_vec()))),
            Ok(())
        );

        let birthday = AccountBirthday::from_sapling_activation(&network, BlockHash([0; 32]));
        let (account_id, _usk) = db_data
            .create_account("", &Secret::new(seed.to_vec()), &birthday, None)
            .unwrap();

        // We have to have the chain tip height in order to allocate new addresses, to record the
        // exposed-at height.
        db_data.update_chain_tip(birthday.height()).unwrap();

        assert_matches!(
            db_data.get_account(account_id),
            Ok(Some(account)) if matches!(
                &account.kind,
                AccountSource::Derived{derivation, ..} if derivation.account_index() == zip32::AccountId::ZERO,
            )
        );

        // After adding an account, only the real seed phrase is relevant to the wallet.
        assert_matches!(
            init_wallet_db(&mut db_data, Some(Secret::new(seed.to_vec()))),
            Ok(())
        );
        assert_matches!(
            init_wallet_db(&mut db_data, Some(Secret::new(other_seed.to_vec()))),
            Err(schemerz::MigratorError::Adapter(
                WalletMigrationError::SeedNotRelevant
            ))
        );

        for tv in &test_vectors::UNIFIED[..3] {
            if let Some(Address::Unified(tvua)) =
                Address::decode(&Network::MainNetwork, tv.unified_addr)
            {
                // hardcoded with knowledge of test vectors
                let ua_request = UnifiedAddressRequest::unsafe_custom(Omit, Require, Require);

                let (ua, di) = wallet::get_last_generated_address_matching(
                    &db_data.conn,
                    &db_data.params,
                    account_id,
                    if tv.diversifier_index == 0 {
                        UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252)
                    } else {
                        ua_request
                    },
                )
                .unwrap()
                .expect("create_account generated the first address");
                assert_eq!(DiversifierIndex::from(tv.diversifier_index), di);
                assert_eq!(tvua.transparent(), ua.transparent());
                assert_eq!(tvua.sapling(), ua.sapling());
                #[cfg(not(feature = "orchard"))]
                assert_eq!(ua.encode(&Network::MainNetwork), tv.unified_addr);

                db_data
                    .get_next_available_address(account_id, ua_request)
                    .unwrap()
                    .expect("get_next_available_address generated an address");
            } else {
                panic!(
                    "{} did not decode to a valid unified address",
                    tv.unified_addr
                );
            }
        }
    }

    /// Provisioning of the post-quantum receiver at key index 0 through [`WalletMigrator`].
    #[cfg(feature = "pq-transparent")]
    mod pq_provisioning {
        use rusqlite::named_params;
        use secrecy::{Secret, SecretVec};
        use tempfile::NamedTempFile;
        use transparent::bundle::pq::{Scheme, bonsai::KeyMode};
        use zcash_client_backend::data_api::{AccountBirthday, WalletWrite};
        use zcash_keys::keys::zip273::{self, PqKeyIndex, public_key_receiver};
        use zcash_primitives::block::BlockHash;
        use zcash_protocol::consensus::{Network, NetworkType};
        use zip32::Scope;

        use crate::{
            WalletDb,
            testing::db::{test_clock, test_rng},
            wallet::{
                encoding::KeyScope,
                init::{WalletMigrationError, WalletMigrator},
            },
        };

        const NETWORK: Network = Network::TestNetwork;
        const SEED: [u8; 32] = [0x11; 32];
        const OTHER_SEED: [u8; 32] = [0x22; 32];

        /// A post-quantum row of the `addresses` table: its key index, its receiver, its
        /// public key and its key mode.
        type PqRow = (u32, Vec<u8>, Option<Vec<u8>>, Option<u8>);

        /// A fully migrated wallet with one account that `SEED` derives at account index 0,
        /// and that stores no post-quantum receiver, like an account that an earlier version
        /// of the wallet created.
        fn wallet_with_account(
            data_file: &NamedTempFile,
        ) -> WalletDb<
            rusqlite::Connection,
            Network,
            crate::util::testing::FixedClock,
            rand_chacha::ChaChaRng,
        > {
            let mut db_data =
                WalletDb::for_path(data_file.path(), NETWORK, test_clock(), test_rng()).unwrap();
            WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();
            let birthday = AccountBirthday::from_sapling_activation(&NETWORK, BlockHash([0; 32]));
            db_data
                .create_account("", &Secret::new(SEED.to_vec()), &birthday, None)
                .unwrap();
            // `create_account` stores the receiver at key index 0; remove it.
            db_data
                .conn
                .execute(
                    "DELETE FROM addresses WHERE key_scope = :key_scope",
                    named_params![":key_scope": KeyScope::PqExternal.encode()],
                )
                .unwrap();
            db_data
        }

        fn pq_rows(conn: &rusqlite::Connection) -> Vec<PqRow> {
            let mut stmt = conn
                .prepare(
                    "SELECT pq_key_index, cached_pq_p2sh_receiver, pq_public_key, pq_key_mode
                     FROM addresses WHERE key_scope = :key_scope
                     ORDER BY pq_key_index",
                )
                .unwrap();
            stmt.query_map(
                named_params![":key_scope": KeyScope::PqExternal.encode()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        }

        /// The row for key index 0 of the account that `SEED` derives at account index 0.
        fn expected_row() -> PqRow {
            expected_row_at(0)
        }

        /// The row for `index` of the account that `SEED` derives at account index 0.
        fn expected_row_at(index: u32) -> PqRow {
            let signer = zip273::SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
            let origin = zip273::KeyOrigin::zip333(
                NetworkType::Test,
                zip32::AccountId::ZERO,
                Scope::External,
                PqKeyIndex::from_u32(index).unwrap(),
                Scheme::BONSAI,
                KeyMode::Regular,
            );
            let public_key = signer.public_key(&origin).unwrap();
            (
                index,
                public_key_receiver(&public_key).to_bytes().to_vec(),
                Some(public_key.as_bytes().to_vec()),
                Some(KeyMode::Regular.to_byte()),
            )
        }

        #[test]
        fn with_a_larger_window_the_seed_provisions_each_requested_key_index() {
            let data_file = NamedTempFile::new().unwrap();
            let mut db_data = wallet_with_account(&data_file).with_gap_limits(
                zcash_keys::keys::transparent::gap_limits::GapLimits::new(
                    core::num::NonZeroU32::new(10).unwrap(),
                    core::num::NonZeroU32::new(5).unwrap(),
                    core::num::NonZeroU32::new(5).unwrap(),
                    core::num::NonZeroU32::new(3).unwrap(),
                ),
            );

            WalletMigrator::new()
                .with_seed(Secret::new(SEED.to_vec()))
                .init_or_migrate(&mut db_data)
                .unwrap();
            assert_eq!(
                pq_rows(&db_data.conn),
                vec![expected_row_at(0), expected_row_at(1), expected_row_at(2)]
            );
        }

        #[test]
        fn a_wallet_migrated_without_the_seed_is_provisioned_on_a_later_call_with_it() {
            let data_file = NamedTempFile::new().unwrap();
            let mut db_data = wallet_with_account(&data_file);

            WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();
            assert_eq!(pq_rows(&db_data.conn), vec![]);

            WalletMigrator::new()
                .with_seed(Secret::new(SEED.to_vec()))
                .init_or_migrate(&mut db_data)
                .unwrap();
            assert_eq!(pq_rows(&db_data.conn), vec![expected_row()]);

            // A further call with the seed finds the receiver, and adds nothing.
            WalletMigrator::new()
                .with_seed(Secret::new(SEED.to_vec()))
                .init_or_migrate(&mut db_data)
                .unwrap();
            assert_eq!(pq_rows(&db_data.conn), vec![expected_row()]);
        }

        #[test]
        fn an_unrelated_seed_is_refused_and_the_right_seed_then_provisions_the_wallet() {
            let data_file = NamedTempFile::new().unwrap();
            let mut db_data = wallet_with_account(&data_file);

            assert!(matches!(
                WalletMigrator::new()
                    .with_seed(Secret::new(OTHER_SEED.to_vec()))
                    .init_or_migrate(&mut db_data),
                Err(schemerz::MigratorError::Adapter(
                    WalletMigrationError::SeedNotRelevant
                ))
            ));
            assert_eq!(pq_rows(&db_data.conn), vec![]);

            WalletMigrator::new()
                .with_seed(Secret::new(SEED.to_vec()))
                .init_or_migrate(&mut db_data)
                .unwrap();
            assert_eq!(pq_rows(&db_data.conn), vec![expected_row()]);
        }
    }
}
