//! Stores the post-quantum P2SH receiver at key index 0 of each account that the wallet seed
//! derives.
//!
//! Under the initial restrictions of [ZIP 333], a wallet uses the post-quantum P2SH receiver at
//! key index 0 of the external scope of each account. With the `pq-transparent` feature, and
//! when the caller passes the seed to the migrator, this migration derives that receiver for
//! each account whose seed fingerprint is the fingerprint of the seed. It also records the
//! public key of the receiver, which the wallet needs to spend from it. Without the feature or
//! without a seed, the migration changes nothing.
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use std::collections::HashSet;
use std::rc::Rc;

use schemerz_rusqlite::RusqliteMigration;
use secrecy::SecretVec;
use uuid::Uuid;
use zcash_protocol::consensus;

use super::pq_spending_keys;
use crate::wallet::init::WalletMigrationError;

/// Stores the post-quantum P2SH receiver at key index 0 of each account that the seed derives.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x318271bd_278c_49f4_8d5f_3649671727e9);

pub(super) const DEPENDENCIES: &[Uuid] = &[pq_spending_keys::MIGRATION_ID];

pub(super) struct Migration<P> {
    pub(super) params: P,
    pub(super) seed: Option<Rc<SecretVec<u8>>>,
}

impl<P> schemerz::Migration<Uuid> for Migration<P> {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Stores the post-quantum P2SH receiver at key index 0 of each account that the seed derives."
    }
}

impl<P: consensus::Parameters> RusqliteMigration for Migration<P> {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        #[cfg(feature = "pq-transparent")]
        if let Some(seed) = &self.seed {
            provision::store_receivers_at_index_zero(transaction, &self.params, seed)?;
        }
        #[cfg(not(feature = "pq-transparent"))]
        let _ = (&self.params, &self.seed, transaction);
        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(feature = "pq-transparent")]
mod provision {
    use rusqlite::{OptionalExtension, named_params};
    use secrecy::{ExposeSecret, SecretVec};
    use transparent::bundle::pq::{Scheme, bonsai::KeyMode};
    use zcash_keys::{
        address::UnifiedAddress,
        keys::transparent::pq::{PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver},
    };
    use zcash_protocol::consensus;
    use zip32::{DiversifierIndex, Scope};

    use crate::wallet::{
        encoding::{KeyScope, ReceiverFlags, encode_diversifier_index_be},
        init::WalletMigrationError,
    };

    /// Stores the post-quantum P2SH receiver at key index 0 of each account that `seed`
    /// derives, and records the public key of that receiver.
    ///
    /// - Preconditions: the `addresses` table has the columns that the `pq_spending_keys`
    ///   migration adds.
    /// - Inputs: `conn` holds the migration's database transaction. `params` names the
    ///   network. `seed` is the seed that the caller passed to the migrator.
    /// - Outputs: `Ok(())`, or [`WalletMigrationError::CorruptedData`] if an account's ZIP 32
    ///   account index or recorded key mode is not valid, if the derivation fails, or if
    ///   another account already stores the derived receiver; or
    ///   [`WalletMigrationError::DbError`] if a statement fails.
    /// - Side effects: for each account whose `hd_seed_fingerprint` is the fingerprint of
    ///   `seed`, that is not a zcashd legacy account, and that stores no receiver at key
    ///   index 0, inserts one unexposed `KeyScope::PqExternal` row at key index 0 with the
    ///   receiver, its public key and its key mode. A seed that is not a ZIP 32 seed derives
    ///   no account, and changes nothing.
    pub(super) fn store_receivers_at_index_zero<P: consensus::Parameters>(
        conn: &rusqlite::Transaction,
        params: &P,
        seed: &SecretVec<u8>,
    ) -> Result<(), WalletMigrationError> {
        let Ok(signer) = SeedPqSigner::new(SecretVec::new(seed.expose_secret().clone())) else {
            return Ok(());
        };
        let fingerprint = signer.seed_fingerprint();

        // A zcashd legacy account has a `zcashd_legacy_address_index` other than -1. Several
        // such accounts can share one ZIP 32 account index, and so one ZIP 333 key.
        let mut stmt_accounts = conn.prepare(
            "SELECT id, hd_account_index FROM accounts
             WHERE hd_seed_fingerprint = :fingerprint
             AND hd_account_index IS NOT NULL
             AND zcashd_legacy_address_index = -1
             AND NOT EXISTS (
                 SELECT 1 FROM addresses
                 WHERE addresses.account_id = accounts.id
                 AND addresses.key_scope = :key_scope
                 AND addresses.pq_key_index = 0
             )",
        )?;
        let accounts = stmt_accounts
            .query_map(
                named_params![
                    ":fingerprint": fingerprint.to_bytes(),
                    ":key_scope": KeyScope::PqExternal.encode(),
                ],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, u32>(1)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;

        for (account_id, account_index) in accounts {
            let account = zip32::AccountId::try_from(account_index).map_err(|_| {
                WalletMigrationError::CorruptedData(format!(
                    "Account {account_id} has an invalid ZIP 32 account index {account_index}"
                ))
            })?;
            let mode = recorded_key_mode(conn, account_id)?.unwrap_or_default();
            let origin = PqKeyOrigin::zip333(
                params.network_type(),
                account,
                Scope::External,
                PqKeyIndex::ZERO,
                Scheme::BONSAI,
                mode,
            );
            let public_key = signer.public_key(&origin).map_err(|e| {
                WalletMigrationError::CorruptedData(format!(
                    "Cannot derive the post-quantum key at key index 0 of account {account_id}: {e:?}"
                ))
            })?;
            let receiver = pq_receiver(&public_key);
            let receiver_bytes = receiver.to_bytes();

            let conflict = conn
                .query_row(
                    "SELECT account_id FROM addresses WHERE cached_pq_p2sh_receiver = :receiver",
                    named_params![":receiver": &receiver_bytes[..]],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            if let Some(other) = conflict {
                return Err(WalletMigrationError::CorruptedData(format!(
                    "Account {other} already stores the post-quantum receiver at key index 0 of account {account_id}"
                )));
            }

            let address = UnifiedAddress::from_pq_p2sh_receiver(
                #[cfg(feature = "orchard")]
                None,
                receiver,
                None,
                None,
            );
            conn.execute(
                "INSERT INTO addresses (
                    account_id, key_scope, diversifier_index_be, address, receiver_flags,
                    pq_key_index, cached_pq_p2sh_receiver, pq_public_key, pq_key_mode
                 ) VALUES (
                    :account_id, :key_scope, :diversifier_index_be, :address, :receiver_flags,
                    0, :receiver, :public_key, :mode
                 )",
                named_params![
                    ":account_id": account_id,
                    ":key_scope": KeyScope::PqExternal.encode(),
                    ":diversifier_index_be": encode_diversifier_index_be(DiversifierIndex::from(0u32)),
                    ":address": address.encode(params),
                    ":receiver_flags": ReceiverFlags::from(&address).bits(),
                    ":receiver": &receiver_bytes[..],
                    ":public_key": public_key.as_bytes().as_slice(),
                    ":mode": mode.to_byte(),
                ],
            )?;
        }
        Ok(())
    }

    /// Returns the key mode that the post-quantum rows of `account_id` record, if any.
    ///
    /// - Preconditions: None.
    /// - Inputs: `conn` holds the migration's database transaction; `account_id` is the row
    ///   ID of an account.
    /// - Outputs: the recorded key mode, `None` if no row of the account records one, or
    ///   [`WalletMigrationError::CorruptedData`] if the recorded byte is not a key mode.
    /// - Side effects: None.
    fn recorded_key_mode(
        conn: &rusqlite::Transaction,
        account_id: i64,
    ) -> Result<Option<KeyMode>, WalletMigrationError> {
        conn.query_row(
            "SELECT pq_key_mode FROM addresses
             WHERE account_id = :account_id AND pq_key_mode IS NOT NULL
             LIMIT 1",
            named_params![":account_id": account_id],
            |row| row.get::<_, u8>(0),
        )
        .optional()?
        .map(|byte| {
            KeyMode::from_byte(byte).ok_or_else(|| {
                WalletMigrationError::CorruptedData(format!(
                    "Account {account_id} records the invalid post-quantum key mode {byte}"
                ))
            })
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use crate::wallet::init::migrations::tests::test_migrate;

    #[test]
    fn migrate() {
        test_migrate(&[super::MIGRATION_ID]);
    }

    #[cfg(feature = "pq-transparent")]
    mod provisioning {
        use std::rc::Rc;

        use rusqlite::named_params;
        use schemerz_rusqlite::RusqliteMigration;
        use secrecy::{Secret, SecretVec};
        use tempfile::NamedTempFile;
        use transparent::bundle::pq::{Scheme, bonsai::KeyMode};
        use zcash_keys::keys::{
            UnifiedSpendingKey,
            transparent::pq::{PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver},
        };
        use zcash_protocol::consensus::{H0, Network, NetworkType};
        use zip32::{Scope, fingerprint::SeedFingerprint};

        use super::super::{DEPENDENCIES, Migration};
        use crate::{
            WalletDb,
            testing::db::{test_clock, test_rng},
            wallet::{encoding::KeyScope, init::WalletMigrator},
        };

        const NETWORK: Network = Network::TestNetwork;
        const SEED: [u8; 32] = [0x11; 32];
        const OTHER_SEED: [u8; 32] = [0x22; 32];

        /// A post-quantum row of the `addresses` table: its key index, its receiver, its
        /// public key and its key mode.
        type PqRow = (u32, Vec<u8>, Option<Vec<u8>>, Option<u8>);

        fn wallet_before_migration(
            data_file: &NamedTempFile,
        ) -> WalletDb<rusqlite::Connection, Network, impl Sized, impl Sized> {
            let mut db_data =
                WalletDb::for_path(data_file.path(), NETWORK, test_clock(), test_rng()).unwrap();
            WalletMigrator::new()
                .with_seed(Secret::new(SEED.to_vec()))
                .ignore_seed_relevance()
                .init_or_migrate_to(&mut db_data, DEPENDENCIES)
                .unwrap();
            db_data
        }

        /// Inserts an account that `seed` derives at `account_index`, and returns its row ID.
        fn insert_account(
            conn: &rusqlite::Connection,
            seed: &[u8; 32],
            account_index: u32,
            zcashd_legacy_address_index: i64,
        ) -> i64 {
            let account = zip32::AccountId::try_from(account_index).unwrap();
            let ufvk = UnifiedSpendingKey::from_seed(&NETWORK, seed, account)
                .unwrap()
                .to_unified_full_viewing_key();
            conn.query_row(
                "INSERT INTO accounts (
                    uuid, account_kind, hd_seed_fingerprint, hd_account_index, ufvk, uivk,
                    birthday_height, zcashd_legacy_address_index
                 ) VALUES (
                    :uuid, 0, :fingerprint, :account_index, :ufvk, :uivk,
                    :birthday_height, :zcashd_legacy_address_index
                 )
                 RETURNING id",
                named_params![
                    ":uuid": uuid::Uuid::new_v4().as_bytes(),
                    ":fingerprint": SeedFingerprint::from_seed(seed).unwrap().to_bytes(),
                    ":account_index": account_index,
                    ":ufvk": ufvk.encode(&NETWORK).unwrap(),
                    ":uivk": ufvk.to_unified_incoming_viewing_key().encode(&NETWORK).unwrap(),
                    ":birthday_height": u32::from(H0),
                    ":zcashd_legacy_address_index": zcashd_legacy_address_index,
                ],
                |row| row.get(0),
            )
            .unwrap()
        }

        fn pq_rows(conn: &rusqlite::Connection, account_id: i64) -> Vec<PqRow> {
            let mut stmt = conn
                .prepare(
                    "SELECT pq_key_index, cached_pq_p2sh_receiver, pq_public_key, pq_key_mode
                     FROM addresses
                     WHERE account_id = :account_id AND key_scope = :key_scope
                     ORDER BY pq_key_index",
                )
                .unwrap();
            stmt.query_map(
                named_params![
                    ":account_id": account_id,
                    ":key_scope": KeyScope::PqExternal.encode(),
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        }

        /// The row that the migration stores for the account that `SEED` derives at
        /// `account_index`, in the regular key mode.
        fn expected_row(account_index: u32) -> PqRow {
            let signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
            let origin = PqKeyOrigin::zip333(
                NetworkType::Test,
                zip32::AccountId::try_from(account_index).unwrap(),
                Scope::External,
                PqKeyIndex::ZERO,
                Scheme::BONSAI,
                KeyMode::Regular,
            );
            let public_key = signer.public_key(&origin).unwrap();
            (
                0,
                pq_receiver(&public_key).to_bytes().to_vec(),
                Some(public_key.as_bytes().to_vec()),
                Some(KeyMode::Regular.to_byte()),
            )
        }

        fn migration(seed: Option<&[u8; 32]>) -> Migration<Network> {
            Migration {
                params: NETWORK,
                seed: seed.map(|seed| Rc::new(SecretVec::new(seed.to_vec()))),
            }
        }

        #[test]
        fn the_seed_provisions_key_index_zero_of_each_account_that_it_derives() {
            let data_file = NamedTempFile::new().unwrap();
            let db_data = wallet_before_migration(&data_file);
            let tx = db_data.conn.unchecked_transaction().unwrap();
            let first = insert_account(&tx, &SEED, 0, -1);
            let second = insert_account(&tx, &SEED, 1, -1);
            let other = insert_account(&tx, &OTHER_SEED, 0, -1);

            migration(Some(&SEED)).up(&tx).unwrap();
            assert_eq!(pq_rows(&tx, first), vec![expected_row(0)]);
            assert_eq!(pq_rows(&tx, second), vec![expected_row(1)]);
            assert_eq!(pq_rows(&tx, other), vec![]);

            // A second run finds a receiver at key index 0 of each account, and adds nothing.
            migration(Some(&SEED)).up(&tx).unwrap();
            assert_eq!(pq_rows(&tx, first), vec![expected_row(0)]);
            assert_eq!(pq_rows(&tx, second), vec![expected_row(1)]);
        }

        #[test]
        fn without_a_seed_the_migration_changes_nothing() {
            let data_file = NamedTempFile::new().unwrap();
            let db_data = wallet_before_migration(&data_file);
            let tx = db_data.conn.unchecked_transaction().unwrap();
            let account = insert_account(&tx, &SEED, 0, -1);

            migration(None).up(&tx).unwrap();
            assert_eq!(pq_rows(&tx, account), vec![]);
        }

        #[test]
        fn an_account_that_stores_a_receiver_at_key_index_zero_is_unchanged() {
            let data_file = NamedTempFile::new().unwrap();
            let db_data = wallet_before_migration(&data_file);
            let tx = db_data.conn.unchecked_transaction().unwrap();
            let account = insert_account(&tx, &SEED, 0, -1);
            migration(Some(&SEED)).up(&tx).unwrap();
            // The application stored the receiver without its public key.
            tx.execute(
                "UPDATE addresses SET pq_public_key = NULL, pq_key_mode = NULL
                 WHERE account_id = :account_id",
                named_params![":account_id": account],
            )
            .unwrap();
            let stored = pq_rows(&tx, account);

            migration(Some(&SEED)).up(&tx).unwrap();
            assert_eq!(pq_rows(&tx, account), stored);
        }

        #[test]
        fn a_zcashd_legacy_account_is_skipped() {
            let data_file = NamedTempFile::new().unwrap();
            let db_data = wallet_before_migration(&data_file);
            let tx = db_data.conn.unchecked_transaction().unwrap();
            let legacy = insert_account(&tx, &SEED, 0, 3);

            migration(Some(&SEED)).up(&tx).unwrap();
            assert_eq!(pq_rows(&tx, legacy), vec![]);
        }
    }
}
