//! This migration adds `addresses.reservation_expiry_height`, which records the expiry height
//! of the transaction that reserved an internal or ephemeral address.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

use super::transparent_utxo_queue_backfill;

/// This migration adds `addresses.reservation_expiry_height`.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x298116f2_50f0_444f_8dca_2f06f0ab6036);

/// The leaves of the migration graph before this migration, so that no later rebuild of the
/// `addresses` table can precede this migration.
pub(super) const DEPENDENCIES: &[Uuid] = &[transparent_utxo_queue_backfill::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Adds a column that records the expiry height of the transaction that reserved each internal or ephemeral address."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // Every existing row keeps a NULL expiry height, so the wallet never releases a
        // reservation made before this migration. The wallet did not record how an address came
        // to be exposed. A caller may have passed an internal or ephemeral address to
        // `mark_transparent_addresses_exposed`, and the wallet must never release such an
        // address.
        transaction.execute_batch(
            "ALTER TABLE addresses ADD COLUMN
                reservation_expiry_height INTEGER CHECK (reservation_expiry_height > 0);",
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
    use secrecy::Secret;
    use tempfile::NamedTempFile;
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_protocol::consensus::Network;

    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::{
            encoding::KeyScope,
            init::{WalletMigrator, migrations::tests::test_migrate},
        },
    };

    use self::Pool::{Sapling, Transparent};
    use super::{DEPENDENCIES, MIGRATION_ID};

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    /// The migration leaves every address without a reservation expiry height, whatever its
    /// scope, its exposure and the stored transactions that pay it. Row 1 is an internal
    /// address that a caller may have exposed explicitly, with one expiring payment.
    #[test]
    fn migration_leaves_every_reservation_without_an_expiry_height() {
        let network = Network::TestNetwork;
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data =
            WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();
        let seed = vec![0xab; 32];

        WalletMigrator::new()
            .with_seed(Secret::new(seed.clone()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, DEPENDENCIES)
            .unwrap();

        let ufvk = UnifiedSpendingKey::from_seed(&network, &seed, zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        db_data
            .conn
            .execute(
                "INSERT INTO accounts (id, uuid, account_kind, ufvk, uivk, has_spend_key,
                 birthday_height)
                 VALUES (1, X'0000000000000000000000000000AAAA', 1, :ufvk, :uivk, 0, 1)",
                named_params![
                    ":ufvk": ufvk.encode(&network).unwrap(),
                    ":uivk": ufvk.to_unified_incoming_viewing_key().encode(&network).unwrap(),
                ],
            )
            .unwrap();

        // Each address row: its id, its key scope, whether the wallet exposed it, and the expiry
        // heights of the stored transactions that pay it, with the pool of each payment.
        let rows: [AddressCase; 9] = [
            (1, KeyScope::INTERNAL, true, &[(500, Transparent)]),
            (2, KeyScope::INTERNAL, true, &[(0, Transparent)]),
            (3, KeyScope::INTERNAL, true, &[]),
            (4, KeyScope::Ephemeral, true, &[(400, Transparent), (600, Transparent)]),
            (5, KeyScope::Ephemeral, true, &[(600, Transparent), (0, Transparent)]),
            (6, KeyScope::EXTERNAL, true, &[(500, Transparent)]),
            (7, KeyScope::INTERNAL, false, &[(500, Transparent)]),
            (8, KeyScope::INTERNAL, true, &[(300, Transparent), (700, Sapling)]),
            (9, KeyScope::INTERNAL, true, &[(300, Transparent), (0, Sapling)]),
        ];
        let mut next_tx_id = 1;
        for (id, key_scope, exposed, expiry_heights) in rows {
            let child_index = u32::try_from(id).unwrap();
            let mut di_be = [0u8; 11];
            di_be[7..].copy_from_slice(&child_index.to_be_bytes());
            let address = format!("t_{id}");
            db_data
                .conn
                .execute(
                    "INSERT INTO addresses (id, account_id, key_scope, diversifier_index_be,
                     address, transparent_child_index, cached_transparent_receiver_address,
                     exposed_at_height, receiver_flags)
                     VALUES (:id, 1, :key_scope, :di_be, :address, :child_index, :address,
                     :exposed_at_height, 1)",
                    named_params![
                        ":id": id,
                        ":key_scope": key_scope.encode(),
                        ":di_be": &di_be[..],
                        ":address": address,
                        ":child_index": child_index,
                        ":exposed_at_height": exposed.then_some(1),
                    ],
                )
                .unwrap();
            for (expiry_height, pool) in expiry_heights {
                let tx_id: i64 = next_tx_id;
                next_tx_id += 1;
                let txid = [u8::try_from(tx_id).unwrap(); 32];
                db_data
                    .conn
                    .execute(
                        "INSERT INTO transactions (id_tx, txid, expiry_height, min_observed_height)
                         VALUES (:id_tx, :txid, :expiry_height, 1)",
                        named_params![
                            ":id_tx": tx_id,
                            ":txid": &txid[..],
                            ":expiry_height": expiry_height,
                        ],
                    )
                    .unwrap();
                match pool {
                    Transparent => db_data
                        .conn
                        .execute(
                            "INSERT INTO transparent_received_outputs
                             (transaction_id, output_index, account_id, address, script,
                              value_zat, address_id)
                             VALUES (:tx_id, 0, 1, :address, X'00', 1000, :address_id)",
                            named_params![
                                ":tx_id": tx_id,
                                ":address": address,
                                ":address_id": id,
                            ],
                        )
                        .unwrap(),
                    Sapling => db_data
                        .conn
                        .execute(
                            "INSERT INTO sapling_received_notes
                             (transaction_id, output_index, account_id, diversifier, value, rcm,
                              is_change, address_id)
                             VALUES (:tx_id, 0, 1, X'00', 1000, X'00', 1, :address_id)",
                            named_params![":tx_id": tx_id, ":address_id": id],
                        )
                        .unwrap(),
                };
            }
        }

        WalletMigrator::new()
            .with_seed(Secret::new(seed))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, &[MIGRATION_ID])
            .unwrap();

        let mut stmt = db_data
            .conn
            .prepare("SELECT reservation_expiry_height FROM addresses ORDER BY id")
            .unwrap();
        let recorded = stmt
            .query_map([], |row| row.get::<_, Option<u32>>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recorded, [None; 9]);
    }

    /// An address row of the migration test: its id, its key scope, whether the wallet exposed
    /// it, and the expiry heights of the stored transactions that pay it, with the pool of each
    /// payment.
    type AddressCase = (i64, KeyScope, bool, &'static [(u32, Pool)]);

    /// The pool of the output that pays an address.
    #[derive(Clone, Copy)]
    enum Pool {
        Transparent,
        Sapling,
    }
}
