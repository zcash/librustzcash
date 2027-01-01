//! Records the default address and the transparent addresses of each account whose viewing key
//! gained an item after the wallet created the account.
//!
//! The wallet recorded these addresses when it created the account. An earlier version of this
//! crate did not update them when an import added an item to the viewing key:
//! - A new Sapling item can change the diversifier index of the default address. The wallet did not
//!   record the address at the new index.
//! - A new transparent item adds a transparent receiver at each index. The wallet did not watch
//!   those receivers.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;
use zcash_keys::keys::UnifiedAddressRequest;
use zcash_protocol::{
    consensus,
    zip315::{self, Epoch},
};

use crate::{
    AccountRef,
    error::SqliteClientError,
    wallet::{self, init::WalletMigrationError},
};

#[cfg(feature = "transparent-inputs")]
use crate::{GapLimits, wallet::transparent};

use super::{
    pq_transparent_pool_code, sapling_ironwood_migration_tables, threshold_policy_accounts,
    zip48_cosigners,
};

/// Records the default address and the transparent addresses of each account whose viewing key
/// gained an item after the wallet created the account.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xa1a88df5_4c70_427d_bae2_620114950544);

// This migration runs the wallet's own code to write to the `addresses` table, so it depends on
// every migration that changes the table.
pub(super) const DEPENDENCIES: &[Uuid] = &[
    pq_transparent_pool_code::MIGRATION_ID,
    sapling_ironwood_migration_tables::MIGRATION_ID,
    threshold_policy_accounts::MIGRATION_ID,
    zip48_cosigners::MIGRATION_ID,
];

pub(super) struct Migration<P> {
    pub(super) params: P,
    #[cfg(feature = "transparent-inputs")]
    pub(super) gap_limits: GapLimits,
}

impl<P> schemerz::Migration<Uuid> for Migration<P> {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Records the addresses of each account whose viewing key gained an item."
    }
}

impl<P: consensus::Parameters + zip315::Parameters> RusqliteMigration for Migration<P> {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        let account_ids = transaction
            .prepare("SELECT id FROM accounts ORDER BY id")?
            .query_map([], |row| row.get(0).map(AccountRef))?
            .collect::<Result<Vec<_>, _>>()?;

        for account_id in account_ids {
            let account = wallet::get_account_internal(transaction, &self.params, account_id)?
                .ok_or(SqliteClientError::AccountUnknown)?;

            // The wallet has nothing to record for a key that has no default address.
            if account
                .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                .is_err()
            {
                continue;
            }

            wallet::record_default_address(
                transaction,
                &self.params,
                #[cfg(feature = "transparent-inputs")]
                &self.gap_limits,
                &account,
            )?;
        }

        // A stored transaction can involve an address that this migration added.
        #[cfg(feature = "transparent-inputs")]
        transparent::reconcile_and_extend_gaps(
            transaction,
            &self.params,
            &self.gap_limits,
            transparent::observations::ReconcileScope::AllAddresses,
        )?;

        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, named_params};
    use tempfile::NamedTempFile;
    use uuid::Uuid;
    use zcash_keys::{
        address::UnifiedAddress,
        keys::{UnifiedAddressRequest, UnifiedIncomingViewingKey, UnifiedSpendingKey},
    };
    use zcash_protocol::{
        consensus::{BlockHeight, NetworkUpgrade},
        local_consensus::LocalNetwork,
        zip315::Epoch,
    };
    use zip32::DiversifierIndex;

    use super::{DEPENDENCIES, MIGRATION_ID};
    use crate::{
        AccountRef, WalletDb,
        testing::db::{test_clock, test_rng},
        util::testing::FixedClock,
        wallet::{
            self,
            encoding::{KeyScope, encode_diversifier_index_be},
            init::{
                WalletMigrator,
                migrations::tests::{insert_uivk_only_account, test_migrate},
            },
        },
    };

    /// The height at which NU5 activates on the test networks.
    const NU5: BlockHeight = BlockHeight::from_u32(100);
    /// The height at which NU8 activates on the test networks.
    const NU8: BlockHeight = BlockHeight::from_u32(200);

    type TestWallet = WalletDb<Connection, LocalNetwork, FixedClock, rand_chacha::ChaChaRng>;

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    fn network() -> LocalNetwork {
        LocalNetwork::new(&[
            (NetworkUpgrade::Overwinter, BlockHeight::from_u32(1)),
            (NetworkUpgrade::Sapling, BlockHeight::from_u32(1)),
            (NetworkUpgrade::Nu5, NU5),
            (NetworkUpgrade::Nu8, NU8),
        ])
        .expect("the network upgrades activate in order")
    }

    fn uivk_from_seed(seed: &[u8]) -> UnifiedIncomingViewingKey {
        UnifiedSpendingKey::from_seed(&network(), seed, zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
            .to_unified_incoming_viewing_key()
            .unwrap()
    }

    fn default_address(
        uivk: &UnifiedIncomingViewingKey,
        epoch: Epoch,
    ) -> (UnifiedAddress, DiversifierIndex) {
        uivk.default_address(UnifiedAddressRequest::AllAvailableKeys(epoch))
            .unwrap()
    }

    /// Returns a key whose default diversifier index is not 0.
    fn key_with_nonzero_default_index() -> UnifiedIncomingViewingKey {
        (0..=u8::MAX)
            .map(|seed_byte| uivk_from_seed(&[seed_byte; 32]))
            .find(|uivk| default_address(uivk, Epoch::Zip252).1 != DiversifierIndex::new())
            .expect("about half of all Sapling keys have an invalid diversifier at index 0")
    }

    /// Returns a key that [`key_with_nonzero_default_index`] does not return, because that function
    /// uses seeds of 32 bytes only.
    fn other_key() -> UnifiedIncomingViewingKey {
        uivk_from_seed(&[0; 64])
    }

    /// Returns a wallet in the state before the migration.
    fn wallet_before_migration(data_file: &NamedTempFile) -> TestWallet {
        let mut db_data =
            WalletDb::for_path(data_file.path(), network(), test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db_data, DEPENDENCIES)
            .unwrap();
        db_data
    }

    fn insert_account(
        db_data: &TestWallet,
        uivk: &UnifiedIncomingViewingKey,
        birthday: BlockHeight,
    ) -> AccountRef {
        AccountRef(insert_uivk_only_account(
            &db_data.conn,
            *Uuid::new_v4().as_bytes(),
            uivk,
            &network(),
            birthday,
        ))
    }

    /// Returns the address, the exposure height, and the transparent receiver in the external row
    /// of an account at a diversifier index.
    fn row_at(
        db_data: &TestWallet,
        account_id: AccountRef,
        index: DiversifierIndex,
    ) -> (String, Option<u32>, Option<String>) {
        db_data
            .conn
            .query_row(
                "SELECT address, exposed_at_height, cached_transparent_receiver_address
                 FROM addresses
                 WHERE account_id = :account_id
                 AND key_scope = :key_scope
                 AND diversifier_index_be = :diversifier_index_be",
                named_params![
                    ":account_id": account_id.0,
                    ":key_scope": KeyScope::EXTERNAL.encode(),
                    ":diversifier_index_be": encode_diversifier_index_be(index),
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    }

    #[test]
    fn an_account_whose_default_address_is_not_exposed_gets_it_with_the_receivers_of_its_birthday() {
        let uivk = key_with_nonzero_default_index();
        let (all_receivers, index) = default_address(&uivk, Epoch::Zip252);

        for (birthday, exp_epoch) in [
            // Unified Addresses did not exist at the birthday.
            (NU5 - 1, Epoch::Zip252),
            (NU5, Epoch::Zip252),
            (NU8, Epoch::Zip219),
        ] {
            let (exp_address, _) = default_address(&uivk, exp_epoch);
            let later = birthday + 1;
            // Before the migration, the wallet has no row at the default index, or it has a row
            // that it has not exposed, or it has exposed the address at a later height.
            for (stored, exp_address, exp_height) in [
                (None, &exp_address, birthday),
                (Some(None), &exp_address, birthday),
                (Some(Some(later)), &all_receivers, later),
            ] {
                let data_file = NamedTempFile::new().unwrap();
                let mut db_data = wallet_before_migration(&data_file);
                let account_id = insert_account(&db_data, &uivk, birthday);
                if let Some(exposed_at_height) = stored {
                    wallet::upsert_address(
                        &db_data.conn,
                        &network(),
                        account_id,
                        index,
                        &all_receivers,
                        exposed_at_height,
                        true,
                    )
                    .unwrap();
                }

                WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();

                let (address, exposed_at_height, _) = row_at(&db_data, account_id, index);
                assert_eq!(address, UnifiedAddress::encode(exp_address, &network()));
                assert_eq!(exposed_at_height, Some(u32::from(exp_height)));
            }
        }
    }

    /// The wallet moves a stored payment and the row of a standalone import to the account that
    /// derives the receiver, whether or not that account has a row at the default index.
    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn an_account_whose_key_gained_a_transparent_item_gets_the_payments_to_its_default_address() {
        use ::transparent::bundle::OutPoint;
        use zcash_keys::encoding::AddressCodec as _;

        use crate::wallet::{
            encoding::ReceiverFlags,
            transparent::observations::tests::{paying_tx, received_outputs, store_tx},
        };

        const VALUE: u64 = 50_000;

        let uivk = key_with_nonzero_default_index();
        let (exp_default, index) = default_address(&uivk, Epoch::Zip252);
        let receiver = *exp_default.transparent().and_then(|r| r.legacy()).unwrap();
        let encoded_receiver = receiver.encode(&network());
        let (shielded, _) = uivk
            .find_address(
                index,
                UnifiedAddressRequest::unsafe_custom(
                    zcash_keys::keys::ReceiverRequirement::Allow,
                    zcash_keys::keys::ReceiverRequirement::Allow,
                    zcash_keys::keys::ReceiverRequirement::Omit,
                ),
            )
            .unwrap();
        let imported_at = NU5 + 5;

        for (has_row, is_imported) in [(true, false), (false, true), (true, true)] {
            let data_file = NamedTempFile::new().unwrap();
            let mut db_data = wallet_before_migration(&data_file);
            let account_id = insert_account(&db_data, &uivk, NU5);
            let other_id = insert_account(&db_data, &other_key(), NU5);
            if has_row {
                wallet::upsert_address(
                    &db_data.conn,
                    &network(),
                    account_id,
                    index,
                    &shielded,
                    Some(NU5),
                    true,
                )
                .unwrap();
            }
            if is_imported {
                db_data
                    .conn
                    .execute(
                        "INSERT INTO addresses (
                             account_id, key_scope, address,
                             cached_transparent_receiver_address, exposed_at_height,
                             receiver_flags
                         )
                         VALUES (:account_id, :key_scope, :address, :address, :height, :flags)",
                        named_params![
                            ":account_id": other_id.0,
                            ":key_scope": KeyScope::Foreign.encode(),
                            ":address": &encoded_receiver,
                            ":height": u32::from(imported_at),
                            ":flags": ReceiverFlags::P2PKH.bits(),
                        ],
                    )
                    .unwrap();
            }
            {
                let conn = db_data.conn.unchecked_transaction().unwrap();
                let tx = paying_tx(receiver, VALUE, OutPoint::new([1; 32], 0));
                store_tx(&conn, &network(), &tx, Some(u32::from(imported_at)));
                conn.commit().unwrap();
            }

            WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();

            let (address, exposed_at_height, cached) = row_at(&db_data, account_id, index);
            let (exp_address, exp_height) = if has_row {
                (&shielded, NU5)
            } else {
                (&exp_default, imported_at)
            };
            assert_eq!(address, UnifiedAddress::encode(exp_address, &network()));
            assert_eq!(exposed_at_height, Some(u32::from(exp_height)));
            assert_eq!(cached.as_ref(), Some(&encoded_receiver));
            assert_eq!(received_outputs(&db_data.conn).len(), 1);
            let output_account: i64 = db_data
                .conn
                .query_row(
                    "SELECT tro.account_id FROM transparent_received_outputs tro
                     JOIN addresses a ON a.id = tro.address_id
                                     AND a.account_id = tro.account_id",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(output_account, account_id.0);
        }
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn a_wallet_with_a_larger_gap_limit_finds_a_payment_beyond_the_default_gap_limit() {
        use ::transparent::bundle::OutPoint;
        use zcash_keys::keys::transparent::{IncomingViewingKey as _, NonHardenedChildIndex};

        use crate::{
            GapLimits,
            wallet::transparent::observations::tests::{paying_tx, received_outputs, store_tx},
        };

        const VALUE: u64 = 50_000;

        let default_limits = GapLimits::default();
        let default_limit = default_limits.external();
        let limits = GapLimits::new(
            default_limit.saturating_mul(default_limit),
            default_limits.internal(),
            default_limits.ephemeral(),
            default_limits.pq_external(),
        );
        // The wallet has used no address, so the default gap limit covers the indices below it.
        let paid_index = NonHardenedChildIndex::from_index(default_limit.get()).unwrap();
        let uivk = uivk_from_seed(&[0; 32]);
        let receiver = uivk
            .p2pkh()
            .as_ref()
            .unwrap()
            .derive_address(paid_index)
            .unwrap();
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = wallet_before_migration(&data_file).with_gap_limits(limits);
        insert_account(&db_data, &uivk, NU5);
        {
            let conn = db_data.conn.unchecked_transaction().unwrap();
            let tx = paying_tx(receiver, VALUE, OutPoint::new([1; 32], 0));
            store_tx(&conn, &network(), &tx, Some(u32::from(NU5)));
            conn.commit().unwrap();
        }

        WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();

        assert_eq!(received_outputs(&db_data.conn).len(), 1);
    }

    #[test]
    fn when_the_wallet_cannot_record_one_default_address_the_migration_records_none() {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = wallet_before_migration(&data_file);
        insert_account(&db_data, &key_with_nonzero_default_index(), NU5);
        let second = insert_account(&db_data, &other_key(), NU5);
        db_data
            .conn
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER reject_second BEFORE INSERT ON addresses
                 WHEN NEW.account_id = {}
                 BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
                second.0
            ))
            .unwrap();

        let result = WalletMigrator::new().init_or_migrate(&mut db_data);

        assert!(result.is_err());
        let recorded: u32 = db_data
            .conn
            .query_row("SELECT COUNT(*) FROM addresses", [], |row| row.get(0))
            .unwrap();
        assert_eq!(recorded, 0);
    }
}
