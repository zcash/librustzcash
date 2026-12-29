//! Adds the `zip48_account_descriptors` table, and populates the `p2sh_ivk_item_cache` column
//! of the `accounts` table.

use std::{collections::HashSet, io::Cursor};

use rusqlite::named_params;
use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;
use zcash_address::unified::{Container as _, Encoding as _, Fvk, Ivk, Ufvk, Uitem, Uivk};
use zcash_encoding::CompactSize;

use crate::{AccountUuid, wallet::init::WalletMigrationError};

use super::repair_funding_attribution;

/// Adds the `zip48_account_descriptors` table, and populates the `p2sh_ivk_item_cache` column
/// of the `accounts` table.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xb292c538_2680_4d09_ac66_71fd2add3c55);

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
        "Adds the zip48_account_descriptors table, and populates the P2SH IVK item cache."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        transaction.execute_batch(
            "CREATE TABLE zip48_account_descriptors (
                account_id INTEGER NOT NULL PRIMARY KEY
                    REFERENCES accounts(id) ON DELETE CASCADE,
                multipath_descriptor TEXT NOT NULL
            );",
        )?;

        // The `p2sh_ivk_item_cache` column has not been written until now, so an account whose
        // UIVK carries a P2SH viewing key item is missing its cache entry. The entry is the item
        // with its keys in the canonical order of ZIP 316, which earlier versions of this crate
        // did not always produce. This works on the raw item encoding, so it does not depend on
        // the features this crate is built with.
        //
        // Earlier versions of this crate also did not prevent two accounts from carrying the
        // same item, possibly with their keys in different orders. Such accounts cannot all be
        // cached under the unique index, and failing here would leave the wallet unable to
        // open, so the entry goes to the account that was added first. The other accounts keep
        // their viewing keys, and a lookup of the item does not find them.
        //
        // Earlier versions also accepted an item that holds the same public key more than
        // once, in either viewing key. This version cannot decode such a viewing key, so the
        // migration fails with an error that names the account, instead of leaving an account
        // that fails on each read. The two items are checked separately, because a full
        // viewing key item that repeats a public key under distinct chain codes derives an
        // incoming viewing key item whose public keys are distinct.
        let mut p2sh_items = vec![];
        let mut stmt =
            transaction.prepare("SELECT id, uuid, ufvk, uivk FROM accounts ORDER BY id")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let account_id: i64 = row.get("id")?;
            let account_uuid = AccountUuid::from_uuid(row.get("uuid")?);
            let ufvk: Option<String> = row.get("ufvk")?;
            if let Some(ufvk) = ufvk {
                let (_, _, ufvk) = Ufvk::decode(&ufvk)
                    .map_err(|e| WalletMigrationError::UnparsableViewingKey(account_uuid, e))?;
                for item in ufvk.items_as_parsed() {
                    if let Uitem::Data(Fvk::P2sh(data)) = item
                        && has_repeated_public_key(data)
                    {
                        return Err(WalletMigrationError::RepeatedP2shPublicKey(account_uuid));
                    }
                }
            }
            let uivk: String = row.get("uivk")?;
            let (_, _, uivk) = Uivk::decode(&uivk)
                .map_err(|e| WalletMigrationError::UnparsableViewingKey(account_uuid, e))?;
            for item in uivk.items_as_parsed() {
                if let Uitem::Data(Ivk::P2sh(data)) = item {
                    // This version of the crate cannot decode an item that repeats a public
                    // key, so the account would fail on every read after this migration.
                    if has_repeated_public_key(data) {
                        return Err(WalletMigrationError::RepeatedP2shPublicKey(account_uuid));
                    }
                    let canonical = canonical_p2sh_item(data).unwrap_or_else(|| data.clone());
                    p2sh_items.push((account_id, canonical));
                }
            }
        }
        drop(rows);
        drop(stmt);

        let mut cached = HashSet::new();
        for (account_id, p2sh_item) in p2sh_items {
            if cached.insert(p2sh_item.clone()) {
                transaction.execute(
                    "UPDATE accounts SET p2sh_ivk_item_cache = :p2sh_ivk WHERE id = :account_id",
                    named_params![":p2sh_ivk": p2sh_item, ":account_id": account_id],
                )?;
            }
        }

        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

/// The length of one key information vector entry in a P2SH viewing key item: a 32-byte
/// chain code followed by a 33-byte compressed public key.
const P2SH_KEY_ENCODING_LEN: usize = 65;

/// The offset of the compressed public key in a key information vector entry, after the
/// chain code.
const P2SH_KEY_PUBKEY_OFFSET: usize = 32;

/// Returns the offset at which the key information vector of the P2SH viewing key item
/// `item` starts, or `None` if the item is not well formed.
fn p2sh_item_keys_start(item: &[u8]) -> Option<usize> {
    let mut cursor = Cursor::new(item);
    let template_len = usize::try_from(CompactSize::read(&mut cursor).ok()?).ok()?;
    cursor.set_position(cursor.position().checked_add(u64::try_from(template_len).ok()?)?);
    let n_keys = usize::try_from(CompactSize::read(&mut cursor).ok()?).ok()?;
    let keys_start = usize::try_from(cursor.position()).ok()?;
    if n_keys
        .checked_mul(P2SH_KEY_ENCODING_LEN)
        .and_then(|len| keys_start.checked_add(len))
        != Some(item.len())
    {
        return None;
    }
    Some(keys_start)
}

/// Returns whether the key information vector of the P2SH viewing key item `item`, of either a
/// full or an incoming viewing key, holds the same public key more than once. Returns `false`
/// if the item is not well formed.
fn has_repeated_public_key(item: &[u8]) -> bool {
    p2sh_item_keys_start(item).is_some_and(|keys_start| {
        let mut pubkeys = HashSet::new();
        item[keys_start..]
            .as_chunks::<P2SH_KEY_ENCODING_LEN>()
            .0
            .iter()
            .any(|key| !pubkeys.insert(&key[P2SH_KEY_PUBKEY_OFFSET..]))
    })
}

/// Returns the encoding of the P2SH viewing key item `item` with its key information vector
/// sorted into the canonical order of [ZIP 316], or `None` if the item is already canonical
/// or is not well formed.
///
/// The standard ZIP 48 descriptor template sorts the keys of each derived script, so the
/// order of the key information vector does not change any derived address.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316
fn canonical_p2sh_item(item: &[u8]) -> Option<Vec<u8>> {
    let keys_start = p2sh_item_keys_start(item)?;
    let mut keys = item[keys_start..]
        .as_chunks::<P2SH_KEY_ENCODING_LEN>()
        .0
        .to_vec();
    if keys.is_sorted() {
        return None;
    }
    keys.sort_unstable();
    Some([&item[..keys_start], keys.as_flattened()].concat())
}

#[cfg(test)]
mod tests {
    use crate::wallet::init::migrations::tests::test_migrate;

    use super::MIGRATION_ID;

    #[cfg(feature = "zip-48")]
    use {
        super::{
            DEPENDENCIES, P2SH_KEY_ENCODING_LEN, P2SH_KEY_PUBKEY_OFFSET, has_repeated_public_key,
        },
        crate::{
            AccountRef, GapLimits, WalletDb,
            testing::db::{test_clock, test_rng},
            wallet::{
                init::{WalletMigrationError, WalletMigrator},
                transparent::generate_gap_addresses,
                zip48::tests::testnet_2_of_3_fvk,
            },
        },
        assert_matches::assert_matches,
        rusqlite::named_params,
        schemerz::MigratorError,
        secrecy::Secret,
        tempfile::NamedTempFile,
        uuid::Uuid,
        zcash_address::unified::{Container as _, Encoding as _, Fvk, Ivk, MetadataItem, Ufvk, Uitem, Uivk},
        zcash_keys::keys::{
            UnifiedAddressRequest, UnifiedFullViewingKey,
            transparent::{NonHardenedChildIndex, TransparentKeyScope, zip48::P2shKey},
        },
        zcash_protocol::consensus::{Network, NetworkType},
    };

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    #[cfg(feature = "zip-48")]
    #[test]
    fn migrate_populates_p2sh_ivk_cache() {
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

        // An account imported from a P2SH-only UFVK before this migration, without a cache
        // entry.
        let ufvk =
            UnifiedFullViewingKey::from_p2sh(testnet_2_of_3_fvk().to_p2sh_full_viewing_key())
                .unwrap();
        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
        db_data
            .conn
            .execute(
                "INSERT INTO accounts (uuid, account_kind, ufvk, uivk, has_spend_key,
                 birthday_height)
                 VALUES (X'0000000000000000000000000000AAAA', 1, :ufvk, :uivk, 0, 1)",
                named_params![
                    ":ufvk": ufvk.encode(&network).unwrap(),
                    ":uivk": uivk.encode(&network).unwrap()
                ],
            )
            .unwrap();

        WalletMigrator::new()
            .with_seed(Secret::new(seed))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, &[MIGRATION_ID])
            .unwrap();

        let p2sh_ivk_cached: Option<Vec<u8>> = db_data
            .conn
            .query_row(
                "SELECT p2sh_ivk_item_cache FROM accounts
                 WHERE uuid = X'0000000000000000000000000000AAAA'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(p2sh_ivk_cached, Some(uivk.p2sh().unwrap().to_bytes()));
    }

    /// An account row inserted into the `accounts` table before the migration runs.
    #[cfg(feature = "zip-48")]
    struct AccountRow {
        uuid: Uuid,
        ufvk: Option<String>,
        uivk: String,
    }

    /// Creates a database at the migration's dependencies, inserts `accounts`, and applies
    /// the migration. Returns the database file and the result of the migration.
    #[cfg(feature = "zip-48")]
    fn migrate_with_accounts(
        accounts: &[AccountRow],
    ) -> (NamedTempFile, Result<(), MigratorError<Uuid, WalletMigrationError>>) {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data =
            WalletDb::for_path(data_file.path(), Network::TestNetwork, test_clock(), test_rng())
                .unwrap();
        let seed = vec![0xab; 32];

        WalletMigrator::new()
            .with_seed(Secret::new(seed.clone()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, DEPENDENCIES)
            .unwrap();

        for account in accounts {
            db_data
                .conn
                .execute(
                    "INSERT INTO accounts (uuid, account_kind, ufvk, uivk, has_spend_key,
                     birthday_height)
                     VALUES (:uuid, 1, :ufvk, :uivk, 0, 1)",
                    named_params![
                        ":uuid": account.uuid,
                        ":ufvk": account.ufvk,
                        ":uivk": account.uivk,
                    ],
                )
                .unwrap();
        }

        let result = WalletMigrator::new()
            .with_seed(Secret::new(seed))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, &[MIGRATION_ID]);
        (data_file, result)
    }

    /// Returns `item` with the entries of its key information vector, of which there are
    /// `n_keys`, in reverse order.
    #[cfg(feature = "zip-48")]
    fn reverse_p2sh_keys(item: &[u8], n_keys: usize) -> Vec<u8> {
        let keys_start = item.len() - n_keys * P2SH_KEY_ENCODING_LEN;
        let mut keys = item[keys_start..]
            .as_chunks::<P2SH_KEY_ENCODING_LEN>()
            .0
            .to_vec();
        keys.reverse();
        [&item[..keys_start], keys.as_flattened()].concat()
    }

    /// Returns the encodings of `ufvk` and its UIVK with the keys of each P2SH item in
    /// reverse order.
    #[cfg(feature = "zip-48")]
    fn non_canonical_encodings(ufvk: &UnifiedFullViewingKey) -> (String, String) {
        let network = Network::TestNetwork;
        let n_keys = ufvk.p2sh().unwrap().key_info().len();

        let (_, revision, raw_ufvk) = Ufvk::decode(&ufvk.encode(&network).unwrap()).unwrap();
        let raw_ufvk = Ufvk::try_from_items(
            revision,
            raw_ufvk
                .items_as_parsed()
                .iter()
                .map(|item| match item {
                    Uitem::Data(Fvk::P2sh(data)) => {
                        Uitem::Data(Fvk::P2sh(reverse_p2sh_keys(data, n_keys)))
                    }
                    item => item.clone(),
                })
                .collect(),
        )
        .unwrap();

        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
        let (_, revision, raw_uivk) = Uivk::decode(&uivk.encode(&network).unwrap()).unwrap();
        let raw_uivk = Uivk::try_from_items(
            revision,
            raw_uivk
                .items_as_parsed()
                .iter()
                .map(|item| match item {
                    Uitem::Data(Ivk::P2sh(data)) => {
                        Uitem::Data(Ivk::P2sh(reverse_p2sh_keys(data, n_keys)))
                    }
                    item => item.clone(),
                })
                .collect(),
        )
        .unwrap();

        (
            raw_ufvk.encode(&NetworkType::Test),
            raw_uivk.encode(&NetworkType::Test),
        )
    }

    #[cfg(feature = "zip-48")]
    fn p2sh_only_ufvk() -> UnifiedFullViewingKey {
        UnifiedFullViewingKey::from_p2sh(testnet_2_of_3_fvk().to_p2sh_full_viewing_key()).unwrap()
    }

    #[cfg(feature = "zip-48")]
    #[test]
    fn migrate_caches_the_canonical_p2sh_item() {
        let network = Network::TestNetwork;
        let ufvk = p2sh_only_ufvk();
        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
        let (non_canonical_ufvk, non_canonical_uivk) = non_canonical_encodings(&ufvk);
        assert_ne!(non_canonical_uivk, uivk.encode(&network).unwrap());

        let account_uuid = Uuid::from_u128(0xAAAA);
        let (data_file, result) = migrate_with_accounts(&[AccountRow {
            uuid: account_uuid,
            ufvk: Some(non_canonical_ufvk),
            uivk: non_canonical_uivk,
        }]);
        result.unwrap();

        assert_eq!(
            cached_p2sh_item(&data_file, account_uuid),
            Some(uivk.p2sh().unwrap().to_bytes())
        );
    }

    /// Returns the P2SH viewing key item cache entry of the account `uuid`.
    #[cfg(feature = "zip-48")]
    fn cached_p2sh_item(data_file: &NamedTempFile, uuid: Uuid) -> Option<Vec<u8>> {
        rusqlite::Connection::open(data_file.path())
            .unwrap()
            .query_row(
                "SELECT p2sh_ivk_item_cache FROM accounts WHERE uuid = :uuid",
                named_params![":uuid": uuid],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[cfg(feature = "zip-48")]
    #[test]
    fn migrate_caches_a_shared_p2sh_item_for_the_first_account() {
        let network = Network::TestNetwork;
        let ufvk = p2sh_only_ufvk();
        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
        let (_, revision, raw_uivk) = Uivk::decode(&uivk.encode(&network).unwrap()).unwrap();

        // A second UIVK carrying the same P2SH item, made distinct by an additional item.
        const SHARED_ITEM_EXPIRY_HEIGHT: u32 = 1_000_000;
        let mut items = raw_uivk.items_as_parsed().to_vec();
        items.push(Uitem::Metadata(
            MetadataItem::ExpiryHeight(SHARED_ITEM_EXPIRY_HEIGHT),
        ));
        let other_uivk = Uivk::try_from_items(revision, items).unwrap();

        let first = Uuid::from_u128(0xAAAA);
        let second = Uuid::from_u128(0xBBBB);
        let (data_file, result) = migrate_with_accounts(&[
            AccountRow {
                uuid: first,
                ufvk: None,
                uivk: uivk.encode(&network).unwrap(),
            },
            AccountRow {
                uuid: second,
                ufvk: None,
                uivk: other_uivk.encode(&NetworkType::Test),
            },
        ]);
        assert_matches!(result, Ok(()));
        assert_eq!(
            cached_p2sh_item(&data_file, first),
            Some(uivk.p2sh().unwrap().to_bytes())
        );
        assert_eq!(cached_p2sh_item(&data_file, second), None);
    }

    #[cfg(feature = "zip-48")]
    #[test]
    fn migrate_caches_a_shared_p2sh_item_for_the_first_account_after_canonicalization() {
        let network = Network::TestNetwork;
        let ufvk = p2sh_only_ufvk();
        let (non_canonical_ufvk, non_canonical_uivk) = non_canonical_encodings(&ufvk);

        let first = Uuid::from_u128(0xAAAA);
        let second = Uuid::from_u128(0xBBBB);
        let (data_file, result) = migrate_with_accounts(&[
            AccountRow {
                uuid: first,
                ufvk: Some(ufvk.encode(&network).unwrap()),
                uivk: ufvk.to_unified_incoming_viewing_key().unwrap().encode(&network).unwrap(),
            },
            AccountRow {
                uuid: second,
                ufvk: Some(non_canonical_ufvk),
                uivk: non_canonical_uivk,
            },
        ]);
        assert_matches!(result, Ok(()));
        assert_eq!(
            cached_p2sh_item(&data_file, first),
            Some(ufvk.to_unified_incoming_viewing_key().unwrap().p2sh().unwrap().to_bytes())
        );
        assert_eq!(cached_p2sh_item(&data_file, second), None);

        // The wallet stores each transparent address once, so only the first account derives
        // the addresses of the shared item, and address generation succeeds for both.
        let mut db_data =
            WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();
        let tx = db_data.conn.transaction().unwrap();
        let address_count = |uuid: Uuid| -> usize {
            let account_id: i64 = tx
                .query_row(
                    "SELECT id FROM accounts WHERE uuid = :uuid",
                    named_params![":uuid": uuid],
                    |row| row.get(0),
                )
                .unwrap();
            for key_scope in [TransparentKeyScope::EXTERNAL, TransparentKeyScope::INTERNAL] {
                generate_gap_addresses(
                    &tx,
                    &network,
                    &GapLimits::default(),
                    AccountRef(account_id),
                    key_scope,
                    UnifiedAddressRequest::ALLOW_ALL,
                    false,
                )
                .unwrap();
            }
            tx.query_row(
                "SELECT COUNT(*) FROM addresses
                 WHERE account_id = :account_id AND cached_transparent_receiver_address IS NOT NULL",
                named_params![":account_id": account_id],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert!(address_count(first) > 0);
        assert_eq!(address_count(second), 0);
    }

    /// Returns `item` with the public key of the first entry of its key information vector,
    /// of which there are `n_keys`, copied into the second entry. The second entry keeps its
    /// chain code.
    #[cfg(feature = "zip-48")]
    fn repeat_first_public_key(item: &[u8], n_keys: usize) -> Vec<u8> {
        let mut item = item.to_vec();
        let first = item.len() - n_keys * P2SH_KEY_ENCODING_LEN;
        let second = first + P2SH_KEY_ENCODING_LEN;
        let pubkey = item[first + P2SH_KEY_PUBKEY_OFFSET..second].to_vec();
        item[second + P2SH_KEY_PUBKEY_OFFSET..second + P2SH_KEY_ENCODING_LEN]
            .copy_from_slice(&pubkey);
        item
    }

    #[cfg(feature = "zip-48")]
    #[test]
    fn migrate_rejects_a_p2sh_item_with_a_repeated_public_key() {
        let network = Network::TestNetwork;
        let ufvk = p2sh_only_ufvk();
        let n_keys = ufvk.p2sh().unwrap().key_info().len();
        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();

        let (_, revision, raw_uivk) = Uivk::decode(&uivk.encode(&network).unwrap()).unwrap();
        let raw_uivk = Uivk::try_from_items(
            revision,
            raw_uivk
                .items_as_parsed()
                .iter()
                .map(|item| match item {
                    Uitem::Data(Ivk::P2sh(data)) => {
                        Uitem::Data(Ivk::P2sh(repeat_first_public_key(data, n_keys)))
                    }
                    item => item.clone(),
                })
                .collect(),
        )
        .unwrap();

        let account_uuid = Uuid::from_u128(0xAAAA);
        let (_, result) = migrate_with_accounts(&[AccountRow {
            uuid: account_uuid,
            ufvk: None,
            uivk: raw_uivk.encode(&NetworkType::Test),
        }]);
        assert_matches!(
            result,
            Err(MigratorError::Migration {
                error: WalletMigrationError::RepeatedP2shPublicKey(uuid),
                ..
            }) if uuid.expose_uuid() == account_uuid
        );
    }

    #[cfg(feature = "zip-48")]
    #[test]
    fn migrate_rejects_a_full_viewing_key_p2sh_item_with_a_repeated_public_key() {
        let network = Network::TestNetwork;
        let ufvk = p2sh_only_ufvk();
        let n_keys = ufvk.p2sh().unwrap().key_info().len();

        let (_, revision, raw_ufvk) = Ufvk::decode(&ufvk.encode(&network).unwrap()).unwrap();
        let mut fvk_item = None;
        let raw_ufvk = Ufvk::try_from_items(
            revision,
            raw_ufvk
                .items_as_parsed()
                .iter()
                .map(|item| match item {
                    Uitem::Data(Fvk::P2sh(data)) => {
                        let data = repeat_first_public_key(data, n_keys);
                        fvk_item = Some(data.clone());
                        Uitem::Data(Fvk::P2sh(data))
                    }
                    item => item.clone(),
                })
                .collect(),
        )
        .unwrap();
        let fvk_item = fvk_item.unwrap();

        // The UIVK that an earlier version derived from this UFVK: the item holds the external
        // child of each entry, in canonical order. The two entries that share a public key
        // have distinct chain codes, so their children are distinct.
        let fvk_keys_start = fvk_item.len() - n_keys * P2SH_KEY_ENCODING_LEN;
        let mut ivk_keys = fvk_item[fvk_keys_start..]
            .as_chunks::<P2SH_KEY_ENCODING_LEN>()
            .0
            .iter()
            .map(|entry| {
                P2shKey::from_bytes(entry)
                    .unwrap()
                    .derive_child(NonHardenedChildIndex::ZERO)
                    .unwrap()
                    .to_bytes()
            })
            .collect::<Vec<_>>();
        ivk_keys.sort_unstable();
        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
        let (_, revision, raw_uivk) = Uivk::decode(&uivk.encode(&network).unwrap()).unwrap();
        let raw_uivk = Uivk::try_from_items(
            revision,
            raw_uivk
                .items_as_parsed()
                .iter()
                .map(|item| match item {
                    Uitem::Data(Ivk::P2sh(data)) => {
                        let ivk_keys_start = data.len() - n_keys * P2SH_KEY_ENCODING_LEN;
                        Uitem::Data(Ivk::P2sh(
                            [&data[..ivk_keys_start], ivk_keys.as_flattened()].concat(),
                        ))
                    }
                    item => item.clone(),
                })
                .collect(),
        )
        .unwrap();
        let ivk_item = raw_uivk
            .items_as_parsed()
            .iter()
            .find_map(|item| match item {
                Uitem::Data(Ivk::P2sh(data)) => Some(data.clone()),
                _ => None,
            })
            .unwrap();
        assert!(!has_repeated_public_key(&ivk_item));

        let account_uuid = Uuid::from_u128(0xAAAA);
        let (_, result) = migrate_with_accounts(&[AccountRow {
            uuid: account_uuid,
            ufvk: Some(raw_ufvk.encode(&NetworkType::Test)),
            uivk: raw_uivk.encode(&NetworkType::Test),
        }]);
        assert_matches!(
            result,
            Err(MigratorError::Migration {
                error: WalletMigrationError::RepeatedP2shPublicKey(uuid),
                ..
            }) if uuid.expose_uuid() == account_uuid
        );
    }
}
