//! Adds columns to the `zip48_account_descriptors` table that record which key of a ZIP 48
//! account the wallet holds.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

use super::zip48_account_descriptors;

/// Adds columns to the `zip48_account_descriptors` table that record which key of a ZIP 48
/// account the wallet holds.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x29fc1603_f7c7_438f_bd89_6616b19ecc79);

pub(super) const DEPENDENCIES: &[Uuid] = &[zip48_account_descriptors::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Records which key of each ZIP 48 account the wallet holds."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // Which key the wallet holds is unknown for the accounts that are already stored, so
        // both columns are NULL for them.
        transaction.execute_batch(
            "ALTER TABLE zip48_account_descriptors ADD COLUMN cosigner_index INTEGER
             CHECK (cosigner_index >= 0);
             ALTER TABLE zip48_account_descriptors ADD COLUMN cosigner_seed_fingerprint BLOB
             CHECK ((cosigner_seed_fingerprint IS NULL) = (cosigner_index IS NULL)
                 AND (cosigner_seed_fingerprint IS NULL OR (
                     typeof(cosigner_seed_fingerprint) = 'blob'
                     AND length(cosigner_seed_fingerprint) = 32
                 )));",
        )?;
        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use schemerz_rusqlite::RusqliteMigration;

    use super::{MIGRATION_ID, Migration};
    use crate::wallet::init::migrations::tests::test_migrate;

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    #[test]
    fn cosigner_columns_are_set_together() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE zip48_account_descriptors (
                account_id INTEGER NOT NULL PRIMARY KEY,
                multipath_descriptor TEXT NOT NULL
            );
            INSERT INTO zip48_account_descriptors VALUES (1, 'descriptor');",
        )
        .unwrap();
        let transaction = conn.transaction().unwrap();
        Migration.up(&transaction).unwrap();
        transaction.commit().unwrap();

        // An account stored before the migration has no recorded cosigner.
        let existing: (Option<u32>, Option<Vec<u8>>) = conn
            .query_row(
                "SELECT cosigner_index, cosigner_seed_fingerprint
                 FROM zip48_account_descriptors",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(existing, (None, None));

        let set_cosigner = |assignments: &str| {
            conn.execute_batch(&format!(
                "UPDATE zip48_account_descriptors SET {assignments};"
            ))
        };
        for rejected in [
            "cosigner_index = 0",
            "cosigner_seed_fingerprint = zeroblob(32)",
            "cosigner_index = 0, cosigner_seed_fingerprint = zeroblob(31)",
            "cosigner_index = -1, cosigner_seed_fingerprint = zeroblob(32)",
        ] {
            assert!(set_cosigner(rejected).is_err(), "accepted {rejected}");
        }
        set_cosigner("cosigner_index = 0, cosigner_seed_fingerprint = zeroblob(32)").unwrap();
    }
}
