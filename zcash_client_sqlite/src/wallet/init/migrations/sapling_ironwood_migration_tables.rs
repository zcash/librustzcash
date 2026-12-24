//! Creates the tables of the Sapling -> Ironwood pool migration, and recreates
//! `v_migration_transactions` so that it also reports the scheduled transactions of these
//! migrations. `v_transactions_with_pending_migrations` selects from that view by name, so it is not
//! recreated.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::orchard_ironwood_migration_source_change;
use crate::{
    pool_migration::{migration_tx_view_sql, sapling_ironwood},
    wallet::init::WalletMigrationError,
};

/// Identifies this migration in the wallet's schema-migration DAG.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x009fb072_b44f_4107_9056_9e1e60bafc3b);

pub(super) const DEPENDENCIES: &[Uuid] = &[orchard_ironwood_migration_source_change::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Adds the tables of the Sapling -> Ironwood pool migration."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    // This migration is unreleased, so it uses the current DDL. Before it is released, freeze both
    // statements here: what a released migration does to a database must not change.
    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        sapling_ironwood::init_migration_tables(transaction)?;
        let create_view = migration_tx_view_sql();
        transaction.execute_batch(&format!(
            "DROP VIEW v_migration_transactions;
             {create_view};"
        ))?;
        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use super::MIGRATION_ID;
    use crate::wallet::init::migrations::tests::test_migrate;

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }
}
