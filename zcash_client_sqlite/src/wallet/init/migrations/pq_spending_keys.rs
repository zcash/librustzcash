//! Stores the public spending data of provisioned ZIP 333 receivers.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use transparent::bundle::pq::bonsai::{KeyMode, PUBLIC_KEY_BYTES};
use uuid::Uuid;

use super::pq_address_history;
use crate::wallet::init::WalletMigrationError;

/// Adds public keys and key derivation modes for PQ receivers.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x74d84978_c62b_42cc_b9d2_56e494c444af);

pub(super) const DEPENDENCIES: &[Uuid] = &[pq_address_history::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Stores public spending data for ZIP 333 receivers."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        transaction.execute_batch(&format!(
            "ALTER TABLE addresses ADD COLUMN pq_public_key BLOB
             CHECK (pq_public_key IS NULL OR (
                 pq_key_index IS NOT NULL AND typeof(pq_public_key) = 'blob'
                 AND length(pq_public_key) = {PUBLIC_KEY_BYTES}
             ));
             ALTER TABLE addresses ADD COLUMN pq_key_mode INTEGER
             CHECK ((pq_key_mode IS NULL) = (pq_public_key IS NULL)
                 AND (pq_key_mode IS NULL OR pq_key_mode IN ({regular}, {high_volume})));",
            regular = KeyMode::Regular.to_byte(),
            high_volume = KeyMode::HighVolume.to_byte(),
        ))?;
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
    fn failed_migration_rolls_back_public_key_column() {
        let mut conn = Connection::open_in_memory().unwrap();
        // The duplicate mode column rejects the second ALTER TABLE.
        conn.execute_batch("CREATE TABLE addresses (pq_key_index INTEGER, pq_key_mode INTEGER);")
            .unwrap();
        let result = (|| {
            let transaction = conn.transaction()?;
            Migration.up(&transaction)?;
            transaction.commit()?;
            Ok::<_, super::WalletMigrationError>(())
        })();
        assert!(result.is_err());

        let exp_public_key_columns = 0;
        let public_key_columns: u32 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('addresses') WHERE name = 'pq_public_key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(public_key_columns, exp_public_key_columns);
    }
}
