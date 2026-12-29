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
    use proptest::{
        array::uniform32, collection::vec, option, prelude::*, strategy::ValueTree,
        test_runner::TestRunner,
    };
    use rusqlite::named_params;
    use schemerz_rusqlite::RusqliteMigration;
    use secrecy::Secret;
    use tempfile::NamedTempFile;
    use zcash_client_backend::data_api::testing::arb_expiry_height_field;
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_protocol::{
        TxId,
        consensus::{BlockHeight, H0, Network},
        testing::arb_txid,
        value::{Zatoshis, testing::arb_zatoshis},
    };

    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::{
            encoding::KeyScope,
            init::{WalletMigrator, migrations::tests::test_migrate},
        },
    };

    use super::{DEPENDENCIES, MIGRATION_ID, Migration};

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    /// The largest number of address rows, and of payments to one address, that
    /// [`migration_leaves_every_reservation_without_an_expiry_height`] generates.
    const MAX_ROWS: usize = 8;

    /// The pool of the output that pays an address.
    #[derive(Clone, Copy, Debug)]
    enum Pool {
        Transparent,
        Sapling,
    }

    /// A stored transaction that pays an address: its txid, its expiry height field, which may
    /// be NULL, and the pool and value of the output.
    #[derive(Clone, Debug)]
    struct Payment {
        txid: TxId,
        expiry_height: Option<BlockHeight>,
        pool: Pool,
        value: Zatoshis,
    }

    /// An address row before the migration: its key scope, whether the wallet exposed it, and
    /// the stored transactions that pay it.
    #[derive(Clone, Debug)]
    struct AddressCase {
        key_scope: KeyScope,
        exposed: bool,
        payments: Vec<Payment>,
    }

    fn arb_payment() -> impl Strategy<Value = Payment> {
        (
            arb_txid(),
            option::of(arb_expiry_height_field()),
            prop_oneof![Just(Pool::Transparent), Just(Pool::Sapling)],
            arb_zatoshis(),
        )
            .prop_map(|(txid, expiry_height, pool, value)| Payment {
                txid,
                expiry_height,
                pool,
                value,
            })
    }

    fn arb_address_case() -> impl Strategy<Value = AddressCase> {
        (
            prop_oneof![
                Just(KeyScope::EXTERNAL),
                Just(KeyScope::INTERNAL),
                Just(KeyScope::Ephemeral),
            ],
            any::<bool>(),
            vec(arb_payment(), 0..=MAX_ROWS),
        )
            .prop_map(|(key_scope, exposed, payments)| AddressCase {
                key_scope,
                exposed,
                payments,
            })
    }

    /// Creates a wallet database at the migrations that precede this one, with one account
    /// derived from `seed`.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `data_file`: the file that holds the database.
    /// - `seed`: the seed of the account.
    ///
    /// Outputs: the database and the row id of the account.
    ///
    /// Side effects: writes the database to `data_file`. Panics on a database error.
    fn wallet_before_migration(
        data_file: &NamedTempFile,
        seed: &[u8],
    ) -> (WalletDb<rusqlite::Connection, Network, impl Sized, impl Sized>, i64) {
        let network = Network::TestNetwork;
        let mut db_data =
            WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();

        WalletMigrator::new()
            .with_seed(Secret::new(seed.to_vec()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, DEPENDENCIES)
            .unwrap();

        let ufvk = UnifiedSpendingKey::from_seed(&network, seed, zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let account_id: i64 = db_data
            .conn
            .query_row(
                "INSERT INTO accounts (uuid, account_kind, ufvk, uivk, has_spend_key,
                 birthday_height)
                 VALUES (:uuid, 1, :ufvk, :uivk, 0, :birthday_height)
                 RETURNING id",
                named_params![
                    ":uuid": uuid::Uuid::new_v4().as_bytes(),
                    ":ufvk": ufvk.encode(&network).unwrap(),
                    ":uivk": ufvk.to_unified_incoming_viewing_key().unwrap().encode(&network).unwrap(),
                    ":birthday_height": u32::from(H0),
                ],
                |row| row.get(0),
            )
            .unwrap();

        (db_data, account_id)
    }

    /// Stores the address rows of `cases` and their payments, runs the migration, and reads
    /// back the reservation expiry height of each row.
    ///
    /// Preconditions: `tx` is a transaction on a database that
    /// [`wallet_before_migration`] created, and `account_id` is the account row it returned.
    ///
    /// Inputs:
    /// - `tx`: the transaction in which to store the rows and run the migration.
    /// - `account_id`: the account that owns every address row.
    /// - `cases`: the address rows to store, in child-index order from index 0.
    ///
    /// Outputs: the `reservation_expiry_height` of each row after the migration, in the order
    /// of `cases`.
    ///
    /// Side effects: writes the rows and the schema change into `tx`. Panics on a database
    /// error.
    fn migrate_cases(
        tx: &rusqlite::Transaction,
        account_id: i64,
        cases: &[AddressCase],
    ) -> Vec<Option<u32>> {
        let mut address_ids = vec![];
        for (position, case) in cases.iter().enumerate() {
            let child_index = u32::try_from(position).unwrap();
            let mut di_be = [0u8; 11];
            di_be[7..].copy_from_slice(&child_index.to_be_bytes());
            let address = format!("t_{position}");
            let address_id: i64 = tx
                .query_row(
                    "INSERT INTO addresses (account_id, key_scope, diversifier_index_be,
                     address, transparent_child_index, cached_transparent_receiver_address,
                     exposed_at_height, receiver_flags)
                     VALUES (:account_id, :key_scope, :di_be, :address, :child_index,
                     :address, :exposed_at_height, 1)
                     RETURNING id",
                    named_params![
                        ":account_id": account_id,
                        ":key_scope": case.key_scope.encode(),
                        ":di_be": &di_be[..],
                        ":address": address,
                        ":child_index": child_index,
                        ":exposed_at_height": case.exposed.then_some(u32::from(H0)),
                    ],
                    |row| row.get(0),
                )
                .unwrap();
            address_ids.push(address_id);
            for payment in &case.payments {
                let tx_id: i64 = tx
                    .query_row(
                        "INSERT INTO transactions (txid, expiry_height, min_observed_height)
                         VALUES (:txid, :expiry_height, :min_observed_height)
                         RETURNING id_tx",
                        named_params![
                            ":txid": payment.txid.as_ref(),
                            ":expiry_height": payment.expiry_height.map(u32::from),
                            ":min_observed_height": u32::from(H0),
                        ],
                        |row| row.get(0),
                    )
                    .unwrap();
                let value = u64::from(payment.value);
                match payment.pool {
                    Pool::Transparent => tx.execute(
                        "INSERT INTO transparent_received_outputs
                         (transaction_id, output_index, account_id, address, script,
                          value_zat, address_id)
                         VALUES (:tx_id, 0, :account_id, :address, X'00', :value,
                          :address_id)",
                        named_params![
                            ":tx_id": tx_id,
                            ":account_id": account_id,
                            ":address": address,
                            ":value": value,
                            ":address_id": address_id,
                        ],
                    ),
                    Pool::Sapling => tx.execute(
                        "INSERT INTO sapling_received_notes
                         (transaction_id, output_index, account_id, diversifier, value,
                          rcm, is_change, address_id)
                         VALUES (:tx_id, 0, :account_id, X'00', :value, X'00', 1,
                          :address_id)",
                        named_params![
                            ":tx_id": tx_id,
                            ":account_id": account_id,
                            ":value": value,
                            ":address_id": address_id,
                        ],
                    ),
                }
                .unwrap();
            }
        }

        Migration.up(tx).unwrap();

        address_ids
            .iter()
            .map(|address_id| {
                tx.query_row(
                    "SELECT reservation_expiry_height FROM addresses WHERE id = :id",
                    named_params![":id": address_id],
                    |row| row.get::<_, Option<u32>>(0),
                )
                .unwrap()
            })
            .collect()
    }

    /// The migration leaves every address without a reservation expiry height, whatever its
    /// scope, its exposure and the stored transactions that pay it.
    #[test]
    fn migration_leaves_every_reservation_without_an_expiry_height() {
        let data_file = NamedTempFile::new().unwrap();
        let mut runner = TestRunner::default();
        let seed = uniform32(any::<u8>())
            .new_tree(&mut runner)
            .unwrap()
            .current();
        let (db_data, account_id) = wallet_before_migration(&data_file, &seed);

        runner
            .run(&vec(arb_address_case(), 0..=MAX_ROWS), |cases| {
                // Each case runs in a transaction that is dropped, and so rolled back, together
                // with the schema change of the migration.
                let tx = db_data.conn.unchecked_transaction().unwrap();
                let recorded = migrate_cases(&tx, account_id, &cases);
                prop_assert_eq!(recorded, vec![None; cases.len()]);
                Ok(())
            })
            .unwrap();
    }

    /// An internal address that a caller exposed explicitly gets no reservation expiry height,
    /// even where its only stored payment is unmined and has a non-zero expiry height. The
    /// wallet therefore never releases the address.
    #[test]
    fn explicitly_exposed_internal_address_with_an_expiring_payment_gets_no_expiry_height() {
        let data_file = NamedTempFile::new().unwrap();
        let (db_data, account_id) = wallet_before_migration(&data_file, &[0u8; 32]);
        let expiring_payment = Payment {
            txid: TxId::from_bytes([1u8; 32]),
            expiry_height: Some(H0 + 10),
            pool: Pool::Transparent,
            value: Zatoshis::const_from_u64(10_000),
        };

        let tx = db_data.conn.unchecked_transaction().unwrap();
        let recorded = migrate_cases(
            &tx,
            account_id,
            &[AddressCase {
                key_scope: KeyScope::INTERNAL,
                exposed: true,
                payments: vec![expiring_payment],
            }],
        );
        assert_eq!(recorded, vec![None]);
    }
}
