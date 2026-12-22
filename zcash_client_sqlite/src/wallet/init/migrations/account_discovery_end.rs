//! Adds an optional inclusive end height for shielded discovery.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::repair_funding_attribution;
use crate::wallet::init::WalletMigrationError;

/// Adds the optional last block to search for receipts on an imported account.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xb9668fcc_2a4e_408d_8909_07e0a25db6ba);

pub(super) const DEPENDENCIES: &[Uuid] = &[repair_funding_attribution::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Adds an optional inclusive discovery end height to accounts."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        transaction.execute_batch(
            "ALTER TABLE accounts ADD COLUMN discovery_end_height INTEGER
             CHECK (discovery_end_height >= birthday_height);",
        )?;
        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}
