//! Adds the tables that store the policy of a policy account: the account that stores the
//! `WalletPolicy` of a threshold wallet of the draft Revision 1 of ZIP 48.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use transparent::bundle::pq::bonsai::{KeyMode, PUBLIC_KEY_BYTES};
use uuid::Uuid;

use super::pq_spending_keys;
use crate::wallet::init::WalletMigrationError;

/// Adds the `threshold_policy_accounts`, `threshold_policy_cosigners` and `threshold_policy_keys`
/// tables.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xea0ecea0_300f_43e4_b7ab_88fccdbd1afd);

pub(super) const DEPENDENCIES: &[Uuid] = &[pq_spending_keys::MIGRATION_ID];

/// The length of a ZIP 32 seed fingerprint, in bytes.
const SEED_FINGERPRINT_BYTES: usize = 32;

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Adds the tables that store the policy of a ZIP 48 post-quantum threshold wallet."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        transaction.execute_batch(&format!(
            "CREATE TABLE threshold_policy_accounts (
                account_id INTEGER NOT NULL PRIMARY KEY
                    REFERENCES accounts(id) ON DELETE CASCADE,
                required INTEGER NOT NULL
            );
            CREATE TABLE threshold_policy_cosigners (
                account_id INTEGER NOT NULL
                    REFERENCES threshold_policy_accounts(account_id) ON DELETE CASCADE,
                position INTEGER NOT NULL,
                seed_fingerprint BLOB NOT NULL CHECK (
                    typeof(seed_fingerprint) = 'blob'
                    AND length(seed_fingerprint) = {SEED_FINGERPRINT_BYTES}
                ),
                hd_account_index INTEGER NOT NULL,
                key_mode INTEGER NOT NULL CHECK (key_mode IN ({regular}, {high_volume})),
                PRIMARY KEY (account_id, position)
            );
            CREATE TABLE threshold_policy_keys (
                account_id INTEGER NOT NULL,
                position INTEGER NOT NULL,
                key_index INTEGER NOT NULL,
                public_key BLOB NOT NULL CHECK (
                    typeof(public_key) = 'blob'
                    AND length(public_key) = {PUBLIC_KEY_BYTES}
                ),
                PRIMARY KEY (account_id, position, key_index),
                FOREIGN KEY (account_id, position)
                    REFERENCES threshold_policy_cosigners(account_id, position) ON DELETE CASCADE
            );",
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
    use super::MIGRATION_ID;
    use crate::wallet::init::migrations::tests::test_migrate;

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }
}
