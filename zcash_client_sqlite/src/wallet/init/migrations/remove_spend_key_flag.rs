//! Replaces the `has_spend_key` column of the `accounts` table with a record, on each standalone
//! transparent public key, of whether the application holds its spending key.
//!
//! The wallet no longer records whether the application holds spending keys for an account.
//! Callers state their spend authority per query instead. Each standalone public key records
//! the spending key custody that its account's `has_spend_key` flag implied.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::{
    encoding::{SPENDING_KEY_CUSTODY_HELD, SPENDING_KEY_CUSTODY_WATCH_ONLY},
    init::WalletMigrationError,
};

use super::expose_default_addresses;

/// The migration that replaces the `has_spend_key` column of the `accounts` table with the
/// spending key custody of each standalone public key.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xded77015_af01_474e_b6e8_77baf12513c6);

/// The leaf of the migration graph at the time that this migration was written. Every migration
/// that uses `accounts.has_spend_key` therefore runs before this one.
pub(super) const DEPENDENCIES: &[Uuid] = &[expose_default_addresses::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Replaces the has_spend_key column of the accounts table with the spending key custody of each standalone public key."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        transaction.execute_batch(&format!(
            "ALTER TABLE addresses ADD COLUMN imported_transparent_receiver_pubkey_custody
                INTEGER NOT NULL DEFAULT {SPENDING_KEY_CUSTODY_WATCH_ONLY}
                CHECK (imported_transparent_receiver_pubkey_custody IN (
                    {SPENDING_KEY_CUSTODY_HELD}, {SPENDING_KEY_CUSTODY_WATCH_ONLY}
                ));
             UPDATE addresses
             SET imported_transparent_receiver_pubkey_custody = {SPENDING_KEY_CUSTODY_HELD}
             WHERE imported_transparent_receiver_pubkey IS NOT NULL
             AND account_id IN (SELECT id FROM accounts WHERE has_spend_key);
             ALTER TABLE accounts DROP COLUMN has_spend_key;"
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
    use schemerz_rusqlite::RusqliteMigration;
    use secrecy::Secret;
    use tempfile::NamedTempFile;
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_protocol::consensus::Network;

    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::{
            encoding::{SPENDING_KEY_CUSTODY_HELD, SPENDING_KEY_CUSTODY_WATCH_ONLY},
            init::{WalletMigrationError, WalletMigrator, migrations::tests::test_migrate},
        },
    };

    use super::{DEPENDENCIES, MIGRATION_ID, Migration};

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    #[test]
    fn failed_migration_rolls_back_custody_column() {
        let mut conn = Connection::open_in_memory().unwrap();
        // The accounts table has no `has_spend_key` column, so the migration fails after it adds
        // the custody column.
        conn.execute_batch(
            "CREATE TABLE accounts (id INTEGER PRIMARY KEY);
             CREATE TABLE addresses (
                 account_id INTEGER, imported_transparent_receiver_pubkey BLOB
             );",
        )
        .unwrap();
        let result = (|| {
            let transaction = conn.transaction()?;
            Migration.up(&transaction)?;
            transaction.commit()?;
            Ok::<_, WalletMigrationError>(())
        })();
        assert!(result.is_err());

        let exp_custody_columns = 0;
        let custody_columns: u32 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('addresses')
                 WHERE name = 'imported_transparent_receiver_pubkey_custody'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(custody_columns, exp_custody_columns);
    }

    #[test]
    fn standalone_pubkeys_take_custody_from_their_account() {
        let network = Network::TestNetwork;
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data =
            WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();
        let seed_bytes = vec![0xab; 32];

        WalletMigrator::new()
            .with_seed(Secret::new(seed_bytes.clone()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, DEPENDENCIES)
            .unwrap();

        // One account for which the application held spending keys, and one for which it held
        // only viewing keys, each with a standalone public key.
        for (account_index, has_spend_key, pubkey_byte) in [(0u32, true, 1u8), (1, false, 2)] {
            let usk = UnifiedSpendingKey::from_seed(
                &network,
                &seed_bytes[..],
                zip32::AccountId::try_from(account_index).unwrap(),
            )
            .unwrap();
            let ufvk = usk.to_unified_full_viewing_key();
            let account_id: i64 = db_data
                .conn
                .query_row(
                    "INSERT INTO accounts (uuid, account_kind, ufvk, uivk, has_spend_key,
                     birthday_height)
                     VALUES (:uuid, 1, :ufvk, :uivk, :has_spend_key, 1)
                     RETURNING id",
                    named_params![
                        ":uuid": uuid::Uuid::from_u128(u128::from(pubkey_byte)).as_bytes().to_vec(),
                        ":ufvk": ufvk.encode(&network).unwrap(),
                        ":uivk": ufvk.to_unified_incoming_viewing_key().unwrap().encode(&network).unwrap(),
                        ":has_spend_key": has_spend_key,
                    ],
                    |row| row.get(0),
                )
                .unwrap();
            let mut pubkey = [0u8; 33];
            pubkey[32] = pubkey_byte;
            db_data
                .conn
                .execute(
                    "INSERT INTO addresses (account_id, key_scope, address,
                     cached_transparent_receiver_address, receiver_flags,
                     imported_transparent_receiver_pubkey)
                     VALUES (:account_id, -1, :address, :address, 1, :pubkey)",
                    named_params![
                        ":account_id": account_id,
                        ":address": format!("t_standalone_{pubkey_byte}"),
                        ":pubkey": pubkey.to_vec(),
                    ],
                )
                .unwrap();
        }

        WalletMigrator::new()
            .with_seed(Secret::new(seed_bytes))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, &[MIGRATION_ID])
            .unwrap();

        let custody_of = |address: &str| -> i64 {
            db_data
                .conn
                .query_row(
                    "SELECT imported_transparent_receiver_pubkey_custody FROM addresses
                     WHERE cached_transparent_receiver_address = :address",
                    named_params![":address": address],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(custody_of("t_standalone_1"), SPENDING_KEY_CUSTODY_HELD);
        assert_eq!(custody_of("t_standalone_2"), SPENDING_KEY_CUSTODY_WATCH_ONLY);
    }
}
