//! An in-memory [`WalletDb`]-backed data store and [`DataStoreFactory`] for the
//! `zcash_client_backend` testing framework.

use ambassador::Delegate;
use rand::SeedableRng;
use rand_chacha::ChaChaRng;
use rusqlite::Connection;
use std::num::NonZeroU32;
use std::ops::Range;
use std::time::Duration;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, OnceLock},
    time::SystemTime,
};
use uuid::Uuid;

use tempfile::NamedTempFile;

use rusqlite::{self};
use secrecy::SecretVec;
use shardtree::{ShardTree, error::ShardTreeError};

use zcash_client_backend::{
    data_api::{
        TargetValue,
        anchor_retention::AnchorRetentionInterval,
        chain::{ChainState, CommitmentTreeRoot},
        error::{LockError, RewindError},
        scanning::{ScanPriority, ScanRange},
        spend_authority::SpendAuthority,
        testing::{DataStoreFactory, Reset, TestState},
        wallet::{ConfirmationsPolicy, SpendPurpose, TargetHeight, input_selection::LockFilter},
        *,
    },
    wallet::{LockOwner, Note, NoteId, OutputRef, ReceivedNote, WalletTransparentOutput},
};
use zcash_keys::{
    address::{Address, UnifiedAddress},
    keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey},
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{Transaction, TxId},
};
use zcash_protocol::{
    ShieldedPool, consensus, consensus::BlockHeight, local_consensus::LocalNetwork, memo::Memo,
    value::Zatoshis,
};
use zip32::DiversifierIndex;

use crate::{
    AccountUuid, WalletDb, error::SqliteClientError, util::testing::FixedClock,
    wallet::init::WalletMigrator,
};

#[cfg(feature = "transparent-inputs")]
use transparent::bundle::pq::bonsai;

#[cfg(feature = "transparent-inputs")]
use {
    crate::TransparentAddressMetadata,
    ::transparent::{address::TransparentAddress, bundle::OutPoint},
    zcash_address::unified::Zip273Receiver,
    zcash_client_backend::fees::StandardFeeRule,
    zcash_keys::{
        address::TransparentReceiver,
        keys::{
            transparent::{NonHardenedChildIndex, TransparentKeyScope, gap_limits::GapLimits},
            zip273::{self, PqKeyIndex, zip48::WalletPolicy},
        },
    },
};

#[cfg(feature = "transparent-key-import")]
use zcash_client_backend::data_api::spend_authority::SpendingKeyCustody;
#[cfg(feature = "zip-48")]
use zcash_keys::keys::transparent::zip48;

/// Tuesday, 25 February 2025 00:00:00Z (the day the clock code was added).
const TEST_EPOCH_SECONDS_OFFSET: Duration = Duration::from_secs(1740441600);

pub(crate) fn test_clock() -> FixedClock {
    FixedClock::new(SystemTime::UNIX_EPOCH + TEST_EPOCH_SECONDS_OFFSET)
}

pub(crate) fn test_rng() -> ChaChaRng {
    ChaChaRng::from_seed([0u8; 32])
}

/// A [`WalletDb`] wrapped as a testing-framework data store: it delegates the wallet traits to the
/// inner database and owns the temporary file backing it.
#[allow(clippy::duplicated_attributes, reason = "False positive")]
#[derive(Delegate)]
#[delegate(InputSource, target = "wallet_db")]
#[delegate(WalletRead, target = "wallet_db")]
#[delegate(WalletTest, target = "wallet_db")]
#[delegate(OutputLockStore, target = "wallet_db")]
#[delegate(WalletWrite, target = "wallet_db")]
#[delegate(WalletCommitmentTrees, target = "wallet_db")]
pub struct TestDb {
    wallet_db: WalletDb<Connection, LocalNetwork, FixedClock, ChaChaRng>,
    data_file: Option<NamedTempFile>,
}

impl TestDb {
    fn from_parts(
        wallet_db: WalletDb<Connection, LocalNetwork, FixedClock, ChaChaRng>,
        data_file: Option<NamedTempFile>,
    ) -> Self {
        Self {
            wallet_db,
            data_file,
        }
    }

    /// The wrapped wallet database.
    pub fn db(&self) -> &WalletDb<Connection, LocalNetwork, FixedClock, ChaChaRng> {
        &self.wallet_db
    }

    /// The wrapped wallet database, mutably.
    pub fn db_mut(&mut self) -> &mut WalletDb<Connection, LocalNetwork, FixedClock, ChaChaRng> {
        &mut self.wallet_db
    }

    /// The wallet database's own SQLite connection, over which a sibling store (a
    /// `pool_migration` store, say) is opened.
    pub fn conn(&self) -> &Connection {
        &self.wallet_db.conn
    }

    /// The wallet database's own SQLite connection, mutably. See [`Self::conn`].
    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.wallet_db.conn
    }

    pub(crate) fn take_data_file(self) -> Option<NamedTempFile> {
        self.data_file
    }

    #[allow(dead_code)]
    pub(crate) fn data_file_path(&self) -> &std::path::Path {
        self.data_file
            .as_ref()
            .expect("this test requires a file-backed TestDbFactory")
            .path()
    }

    /// Dump the schema and contents of the given database table, in
    /// sqlite3 ".dump" format. The name of the table must be a static
    /// string. This assumes that `sqlite3` is on your path and that it
    /// invokes a compatible version of sqlite3.
    ///
    /// # Panics
    ///
    /// Panics if `name` contains characters outside `[a-zA-Z_]`.
    #[allow(dead_code)]
    #[cfg(feature = "unstable")]
    pub(crate) fn dump_table(&self, name: &'static str) {
        assert!(name.chars().all(|c| c.is_ascii_alphabetic() || c == '_'));
        unsafe {
            run_sqlite3(self.data_file_path(), &format!(r#".dump "{name}""#));
        }
    }

    /// Print the results of an arbitrary sqlite3 command (with "-safe"
    /// and "-readonly" flags) to stderr. This is completely insecure and
    /// should not be exposed in production. Use of the "-safe" and
    /// "-readonly" flags is intended only to limit *accidental* misuse.
    /// The output is unfiltered, and control codes could mess up your
    /// terminal. This assumes that `sqlite3` is on your path and that it
    /// invokes a compatible version of sqlite3.
    #[allow(dead_code)]
    #[cfg(feature = "unstable")]
    pub(crate) unsafe fn run_sqlite3(&self, command: &str) {
        unsafe { run_sqlite3(self.data_file_path(), command) }
    }
}

#[cfg(feature = "unstable")]
use std::{ffi::OsStr, process::Command};

// See the doc comment for `TestState::run_sqlite3` above.
//
// - `db_path` is the path to the database file.
// - `command` may contain newlines.
#[allow(dead_code)]
#[cfg(feature = "unstable")]
unsafe fn run_sqlite3<S: AsRef<OsStr>>(db_path: S, command: &str) {
    let output = Command::new("sqlite3")
        .arg(db_path)
        .arg("-safe")
        .arg("-readonly")
        .arg(command)
        .output()
        .expect("failed to execute sqlite3 process");

    eprintln!(
        "{}\n------\n{}",
        command,
        String::from_utf8_lossy(&output.stdout)
    );
    if !output.stderr.is_empty() {
        eprintln!(
            "------ stderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    eprintln!("------");
}

/// A [`DataStoreFactory`] that builds fresh in-memory [`TestDb`] wallets, optionally migrated only
/// to a given set of migrations rather than all of them.
///
/// A wallet with every migration applied is a copy of a database that the factory migrates once
/// for each network in the test process, because a full migration costs far more than a copy.
///
/// Tests that exercise reopening or multiple independent connections can opt into file-backed
/// storage with [`Self::file_backed`].
#[derive(Default)]
pub struct TestDbFactory {
    target_migrations: Option<Vec<Uuid>>,
    file_backed: bool,
}

impl TestDbFactory {
    /// Constructs a factory that applies only the given migration targets and their dependencies.
    #[cfg(all(test, feature = "transparent-inputs"))]
    pub(crate) fn for_migrations(target_migrations: Vec<Uuid>) -> Self {
        Self {
            target_migrations: Some(target_migrations),
            ..Self::default()
        }
    }

    /// Constructs a factory for tests that require a database file.
    pub fn file_backed() -> Self {
        Self {
            target_migrations: None,
            file_backed: true,
        }
    }

    /// Applies the migrations of this factory to `db_data`: the target migrations and their
    /// dependencies when the factory has targets, and otherwise every migration.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `db_data`: the wallet database to migrate.
    ///
    /// Outputs: None. A migration failure panics, because it makes the test setup invalid.
    ///
    /// Side effects: writes the schema and the migration records to the database of `db_data`.
    fn migrate(&self, db_data: &mut WalletDb<Connection, LocalNetwork, FixedClock, ChaChaRng>) {
        let migrator = WalletMigrator::new();
        if let Some(migrations) = &self.target_migrations {
            migrator
                .init_or_migrate_to(db_data, migrations)
                .expect("wallet migration succeeds for test setup with target migrations");
        } else {
            migrator
                .init_or_migrate(db_data)
                .expect("wallet migration succeeds for test setup with default migrations");
        }
    }
}

/// Opens an empty in-memory database connection with the `rarray` table-valued function that the
/// wallet queries use.
fn in_memory_connection() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    rusqlite::vtab::array::load_module(&conn).unwrap();
    conn
}

/// Returns the serialized image of an empty wallet database with every migration applied.
///
/// Preconditions: None.
///
/// Inputs:
/// - `network`: the network for the migrations. Some migrations write the activation heights of
///   the network into view definitions, so each network has its own image.
///
/// Outputs: the image of the `main` schema of the migrated database.
///
/// Side effects: the first call for each network migrates a database and keeps its image for the
/// life of the test process. Two concurrent first calls can both migrate; the image of the first
/// call to finish is kept.
fn migrated_image(network: LocalNetwork) -> Arc<[u8]> {
    static IMAGES: OnceLock<Mutex<HashMap<LocalNetwork, Arc<[u8]>>>> = OnceLock::new();
    let images = IMAGES.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(image) = images.lock().unwrap().get(&network) {
        return Arc::clone(image);
    }
    let mut db_data =
        WalletDb::from_connection(in_memory_connection(), network, test_clock(), test_rng());
    WalletMigrator::new()
        .init_or_migrate(&mut db_data)
        .expect("wallet migration succeeds for the template database");
    let serialized = db_data.conn.serialize(rusqlite::MAIN_DB).unwrap();
    let image = Arc::<[u8]>::from(&serialized[..]);
    Arc::clone(images.lock().unwrap().entry(network).or_insert(image))
}

/// Opens an in-memory connection to a copy of the empty wallet database with every migration
/// applied for `network`.
///
/// Preconditions: None.
///
/// Inputs:
/// - `network`: the network for the migrations.
///
/// Outputs: the connection, with foreign key enforcement on, as a migration leaves it.
///
/// Side effects: the same as for [`migrated_image`].
fn migrated_connection(network: LocalNetwork) -> Connection {
    let image = migrated_image(network);
    let mut conn = in_memory_connection();
    conn.deserialize_read_exact(rusqlite::MAIN_DB, &image[..], image.len(), false)
        .unwrap();
    // The image holds the schema and the rows, but not this per-connection setting.
    conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
    conn
}

impl DataStoreFactory for TestDbFactory {
    type Error = ();
    type AccountId = AccountUuid;
    type Account = crate::wallet::Account;
    type DsError = SqliteClientError;
    type DataStore = TestDb;

    fn new_data_store(
        &self,
        network: LocalNetwork,
        anchor_retention_interval: Option<AnchorRetentionInterval>,
        #[cfg(feature = "transparent-inputs")] gap_limits: Option<GapLimits>,
    ) -> Result<Self::DataStore, Self::Error> {
        let (mut db_data, data_file) = if self.file_backed {
            let data_file = NamedTempFile::new().unwrap();
            let mut db_data =
                WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();
            self.migrate(&mut db_data);
            (db_data, Some(data_file))
        } else if self.target_migrations.is_some() {
            let mut db_data = WalletDb::from_connection(
                in_memory_connection(),
                network,
                test_clock(),
                test_rng(),
            );
            self.migrate(&mut db_data);
            (db_data, None)
        } else {
            let conn = migrated_connection(network);
            (
                WalletDb::from_connection(conn, network, test_clock(), test_rng()),
                None,
            )
        };
        if let Some(interval) = anchor_retention_interval {
            db_data = db_data.with_anchor_retention_interval(interval);
        }
        #[cfg(feature = "transparent-inputs")]
        if let Some(gap_limits) = gap_limits {
            db_data = db_data.with_gap_limits(gap_limits);
        }
        Ok(TestDb::from_parts(db_data, data_file))
    }
}

impl Reset for TestDb {
    type Handle = Option<NamedTempFile>;

    fn reset<C>(st: &mut TestState<C, Self, LocalNetwork>) -> Self::Handle {
        let network = *st.network();
        let anchor_retention_interval = st.wallet().db().anchor_retention_interval;
        #[cfg(feature = "transparent-inputs")]
        let gap_limits = st.wallet().db().gap_limits;
        let old_db = std::mem::replace(
            st.wallet_mut(),
            TestDbFactory::default()
                .new_data_store(
                    network,
                    Some(anchor_retention_interval),
                    #[cfg(feature = "transparent-inputs")]
                    Some(gap_limits),
                )
                .unwrap(),
        );
        old_db.take_data_file()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rusqlite::{Connection, types::Value};
    use zcash_protocol::local_consensus::testing::arb_local_network;

    use super::{in_memory_connection, migrated_connection, test_clock, test_rng};
    use crate::{WalletDb, wallet::init::WalletMigrator};

    /// The number of networks for which the copy test compares databases. Each case runs two
    /// full migrations: one for the copied image, and one for the expected database.
    const COPY_CASES: u32 = 4;

    /// The database settings that the copy test compares.
    const COMPARED_PRAGMAS: [&str; 3] = ["user_version", "application_id", "foreign_keys"];

    /// Returns the contents of the database of `conn` as text in a fixed order: each schema
    /// entry, the rows of each table in sorted order, and the values of [`COMPARED_PRAGMAS`].
    fn database_contents(conn: &Connection) -> Vec<String> {
        let mut schema = conn
            .prepare("SELECT type, name, sql FROM sqlite_schema ORDER BY type, name")
            .unwrap();
        let entries = schema
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut contents = vec![];
        for (kind, name, sql) in &entries {
            contents.push(format!("{kind} {name}: {sql:?}"));
            if kind == "table" {
                let query = format!("SELECT * FROM \"{name}\"");
                let mut select = conn.prepare(&query).unwrap();
                let column_count = select.column_count();
                let mut rows = select
                    .query_map([], |row| {
                        (0..column_count)
                            .map(|column| row.get::<_, Value>(column))
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .unwrap()
                    .map(|row| format!("{name} row: {:?}", row.unwrap()))
                    .collect::<Vec<_>>();
                rows.sort();
                contents.extend(rows);
            }
        }
        for pragma in COMPARED_PRAGMAS {
            let query = format!("PRAGMA {pragma}");
            let value = conn
                .query_row(&query, [], |row| row.get::<_, i64>(0))
                .unwrap();
            contents.push(format!("{pragma} = {value}"));
        }
        contents
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(COPY_CASES))]

        #[test]
        fn a_copied_wallet_database_matches_a_freshly_migrated_database(
            network in arb_local_network(),
        ) {
            let mut exp_db = WalletDb::from_connection(
                in_memory_connection(),
                network,
                test_clock(),
                test_rng(),
            );
            WalletMigrator::new().init_or_migrate(&mut exp_db).unwrap();
            let exp_contents = database_contents(&exp_db.conn);

            let contents = database_contents(&migrated_connection(network));

            prop_assert_eq!(contents, exp_contents);
        }
    }
}
