//! Adds `orchard_ironwood_migration_minted_outputs`, recording where each built preparation
//! transaction placed the notes it mints for later transactions of the migration. No existing
//! transaction records any, which is what a transaction committed before the table existed reads
//! as.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::{pq_address_history, v_transactions_pq};
use crate::wallet::init::WalletMigrationError;

/// Identifies this migration in the wallet's schema-migration DAG.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x443c3cf9_be6c_4caa_9b95_ef956854b624);

pub(super) const DEPENDENCIES: &[Uuid] = &[
    v_transactions_pq::MIGRATION_ID,
    pq_address_history::MIGRATION_ID,
];

/// The table as this migration creates it, frozen because what a migration does to a database
/// must not follow an evolving definition. `verify_schema` pins the shape the migration path
/// converges on.
const CREATE_MINTED_OUTPUTS_SQL: &str = "CREATE TABLE orchard_ironwood_migration_minted_outputs (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES orchard_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Records where pool-migration preparation transactions place the notes they mint."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        transaction.execute_batch(CREATE_MINTED_OUTPUTS_SQL)?;
        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::init::migrations::tests::test_migrate;

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }
}
