//! Lets `orchard_ironwood_migration_transactions` hold a `planned` transaction, one committed but
//! not yet built: `pczt` becomes nullable, `NULL` exactly while the row is `planned`, and a
//! planned row carries no `txid`. Every row this migration finds is built, so each is copied
//! across unchanged.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::orchard_ironwood_migration_transfer_change;
use crate::wallet::init::WalletMigrationError;

/// Identifies this migration in the wallet's schema-migration DAG.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x7128004a_cd8c_4e5f_8d3d_6643ba24063d);

/// `orchard_ironwood_migration_transfer_change` last changed the table this rebuilds.
pub(super) const DEPENDENCIES: &[Uuid] = &[orchard_ironwood_migration_transfer_change::MIGRATION_ID];

/// The transactions table as this migration rebuilds it: the store's DDL as of this migration,
/// frozen because what a migration does to a database must not follow an evolving definition.
/// `verify_schema` pins the shape the migration path converges on.
const CREATE_TRANSACTIONS_SQL: &str = "CREATE TABLE orchard_ironwood_migration_transactions (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    transfer_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    kind_layer INTEGER,
    kind_index INTEGER,
    kind_crossing INTEGER,
    pczt BLOB,
    scheduled_height INTEGER NOT NULL,
    expiry_height INTEGER NOT NULL,
    anchor_boundary INTEGER,
    state TEXT NOT NULL,
    txid BLOB,
    mined_height INTEGER,
    lock_owner BLOB,
    unsatisfiable_at INTEGER,
    unsatisfiable_kind TEXT,
    broadcast_failure_at INTEGER,
    orchard_change INTEGER,
    PRIMARY KEY (migration_id, transfer_id),
    CHECK ((state = 'planned') = (pczt IS NULL)),
    CHECK (state <> 'planned' OR txid IS NULL)
)";

/// Every column of the table, in declaration order; the rebuild copies them all unchanged.
const COLUMNS: &str = "migration_id, transfer_id, kind, kind_layer, kind_index, kind_crossing,
    pczt, scheduled_height, expiry_height, anchor_boundary, state, txid, mined_height,
    lock_owner, unsatisfiable_at, unsatisfiable_kind, broadcast_failure_at, orchard_change";

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Allows pool-migration transactions to be stored before they are built."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // SQLite cannot drop a column's `NOT NULL` or add a `CHECK`, so the table is rebuilt:
        // rename aside, create the current shape, copy every row, drop the old table, and
        // recreate the index it carried. The rename runs under `legacy_alter_table` so the child
        // tables' foreign-key clauses and the views that select from the table keep naming
        // `orchard_ironwood_migration_transactions` (the replacement) rather than being rewritten
        // to follow the doomed `_old` table.
        transaction.execute_batch(&format!(
            "PRAGMA legacy_alter_table = ON;
             ALTER TABLE orchard_ironwood_migration_transactions
                RENAME TO orchard_ironwood_migration_transactions_old;
             PRAGMA legacy_alter_table = OFF;
             {CREATE_TRANSACTIONS_SQL};
             INSERT INTO orchard_ironwood_migration_transactions ({COLUMNS})
                SELECT {COLUMNS} FROM orchard_ironwood_migration_transactions_old;
             DROP TABLE orchard_ironwood_migration_transactions_old;
             {};",
            crate::pool_migration::orchard_ironwood::tx_due_index_sql(),
        ))?;
        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, named_params};
    use secrecy::Secret;
    use tempfile::NamedTempFile;
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_protocol::consensus::Network;

    use super::*;
    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::init::{WalletMigrator, migrations::tests::test_migrate},
    };

    /// The fixture transfer's stored PCZT bytes.
    const PCZT: &[u8] = &[0x02, 0x03];
    /// The fixture transfer's stored transaction id.
    const TXID: [u8; 32] = [0xA1; 32];
    /// The fixture transfer's Orchard change.
    const ORCHARD_CHANGE: i64 = 12_000;

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    /// Insert a transaction of the fixture migration in the given state, with the given PCZT and
    /// txid columns.
    fn insert(
        conn: &Connection,
        transfer_id: u32,
        state: &str,
        pczt: Option<&[u8]>,
        txid: Option<&[u8]>,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO orchard_ironwood_migration_transactions
                (migration_id, transfer_id, kind, kind_crossing, pczt, scheduled_height,
                 expiry_height, state, txid, orchard_change)
             VALUES (10, :transfer_id, 'transfer', 0, :pczt, 1100, 40000, :state, :txid,
                     :orchard_change)",
            named_params![
                ":transfer_id": transfer_id,
                ":pczt": pczt,
                ":state": state,
                ":txid": txid,
                ":orchard_change": ORCHARD_CHANGE,
            ],
        )
    }

    /// A built row stored before the migration survives it byte for byte, and still reaches the
    /// view that selects from the table; afterwards a planned row is stored only without a PCZT
    /// and without a txid, and a built row only with a PCZT.
    #[test]
    fn rebuild_preserves_rows_and_admits_planned_ones() {
        let network = Network::TestNetwork;
        let seed = [0xab; 32];
        let data_file = NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .with_seed(Secret::new(seed.to_vec()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, DEPENDENCIES)
            .unwrap();
        // The migrator checks every account's keys against the network, so the UIVK is a real one.
        let uivk = UnifiedSpendingKey::from_seed(&network, &seed, zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
            .to_unified_incoming_viewing_key().unwrap()
            .encode(&network)
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO accounts (id, uuid, account_kind, uivk, birthday_height)
                 VALUES (1, X'11', 1, :uivk, 0)",
                named_params![":uivk": uivk],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO orchard_ironwood_migrations
                    (id, account_id, status, note_split_fee_buffer, note_split_change,
                     note_split_prep_fees, note_split_total_input, note_split_total_migratable,
                     uuid)
                 VALUES (10, 1, 'in_progress', 15000, NULL, 30000, 500000, 400000, X'AA')",
                [],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO orchard_ironwood_migration_crossing_values
                    (migration_id, ordinal, value) VALUES (10, 0, 100000)",
                [],
            )
            .unwrap();
        insert(&db.conn, 0, "signed", Some(PCZT), Some(&TXID)).unwrap();

        WalletMigrator::new()
            .with_seed(Secret::new(seed.to_vec()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, &[MIGRATION_ID])
            .unwrap();

        let row: (Vec<u8>, String, [u8; 32], i64) = db
            .conn
            .query_row(
                "SELECT pczt, state, txid, orchard_change
                   FROM orchard_ironwood_migration_transactions WHERE transfer_id = 0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(row, (PCZT.to_vec(), "signed".to_owned(), TXID, ORCHARD_CHANGE));
        let in_view: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM v_migration_transactions", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(in_view, 1);

        insert(&db.conn, 1, "planned", None, None).unwrap();
        assert!(insert(&db.conn, 2, "planned", Some(PCZT), None).is_err());
        assert!(insert(&db.conn, 3, "planned", None, Some(&TXID)).is_err());
        assert!(insert(&db.conn, 4, "signed", None, Some(&TXID)).is_err());
    }
}
