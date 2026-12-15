//! Tracks the end of the contiguous range covered by each PQ receiver's history requests.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

use super::pq_transparent_coins;

/// Adds PQ receiver history progress to the `addresses` table.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xd913ee06_9776_4a2b_a462_6a607691de0d);

pub(super) const DEPENDENCIES: &[Uuid] = &[pq_transparent_coins::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Tracks address history requests completed for each post-quantum receiver."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // Progress describes a prefix from the account birthday. If the birthday moves back,
        // the prefix no longer covers its first blocks.
        transaction.execute_batch(
            "ALTER TABLE addresses ADD COLUMN pq_history_end INTEGER
             CHECK (pq_history_end IS NULL OR pq_key_index IS NOT NULL);

             CREATE TRIGGER reset_pq_history_on_birthday_change
             AFTER UPDATE OF birthday_height ON accounts
             WHEN NEW.birthday_height < OLD.birthday_height
             BEGIN
                 UPDATE addresses SET pq_history_end = NULL
                 WHERE account_id = NEW.id AND pq_history_end IS NOT NULL;
             END;",
        )?;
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
