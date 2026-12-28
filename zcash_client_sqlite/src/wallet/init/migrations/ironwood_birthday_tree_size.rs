//! Adds the size of the Ironwood note commitment tree at the birthday of each account.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

use super::ivk_item_cache;

/// Adds the `birthday_ironwood_tree_size` column to the `accounts` table.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xb125b7c3_34a4_425e_ba6a_d0b7a4b14ed8);

pub(super) const DEPENDENCIES: &[Uuid] = &[ivk_item_cache::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Adds the size of the Ironwood note commitment tree at the birthday of each account."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // The size stays `NULL` for each account that exists at the time of the migration. For
        // such an account, the wallet estimates the size when it computes scan progress.
        transaction.execute_batch(
            "ALTER TABLE accounts ADD COLUMN birthday_ironwood_tree_size INTEGER;",
        )?;
        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::named_params;
    use tempfile::NamedTempFile;
    use zcash_protocol::consensus::Network;

    use super::MIGRATION_ID;
    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::init::{WalletMigrator, migrations::tests::test_migrate},
    };

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    /// Other migrations depend on this one. A wallet from an earlier release has already applied
    /// those migrations.
    #[test]
    fn a_wallet_that_has_applied_the_dependent_migrations_gains_the_column() {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();
        WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();
        db_data
            .conn
            .execute_batch("ALTER TABLE accounts DROP COLUMN birthday_ironwood_tree_size")
            .unwrap();
        let removed = db_data
            .conn
            .execute(
                "DELETE FROM schemer_migrations WHERE id = :id",
                named_params! {":id": MIGRATION_ID.as_bytes()},
            )
            .unwrap();
        assert_eq!(removed, 1);

        WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();

        let has_column = db_data
            .conn
            .prepare(
                "SELECT 1 FROM pragma_table_info('accounts')
                 WHERE name = 'birthday_ironwood_tree_size'",
            )
            .unwrap()
            .exists([])
            .unwrap();
        assert!(has_column);
    }
}
