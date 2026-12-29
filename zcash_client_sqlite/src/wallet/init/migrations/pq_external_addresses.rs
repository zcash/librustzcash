//! This migration admits rows of the external post-quantum key scope in the addresses table,
//! and adds the post-quantum key index to the address-use views.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

use super::address_reservation_expiry;

/// This migration admits post-quantum P2SH receivers in the addresses table.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x8fde267c_bc44_4d68_ad70_ff727073bb0d);

pub(super) const DEPENDENCIES: &[Uuid] = &[address_reservation_expiry::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Admits post-quantum P2SH receivers in the addresses table."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // Recreate the addresses table with the `pq_key_index` and `cached_pq_p2sh_receiver`
        // columns and the constraints on them. Every existing column and constraint is kept
        // unchanged. The two address-use views gain the `pq_key_index` column.
        transaction.execute_batch(
            r#"
            DROP VIEW v_address_first_use;
            DROP VIEW v_address_uses;

            CREATE TABLE addresses_new (
                id INTEGER NOT NULL PRIMARY KEY,
                account_id INTEGER NOT NULL
                    REFERENCES accounts(id) ON DELETE CASCADE,
                key_scope INTEGER NOT NULL,
                diversifier_index_be BLOB,
                address TEXT NOT NULL,
                transparent_child_index INTEGER,
                cached_transparent_receiver_address TEXT,
                exposed_at_height INTEGER,
                receiver_flags INTEGER NOT NULL,
                transparent_receiver_next_check_time INTEGER,
                imported_transparent_receiver_pubkey BLOB,
                imported_transparent_receiver_script BLOB,
                reservation_expiry_height INTEGER CHECK (reservation_expiry_height > 0),
                pq_key_index INTEGER,
                cached_pq_p2sh_receiver BLOB,
                UNIQUE (account_id, key_scope, diversifier_index_be),
                UNIQUE (imported_transparent_receiver_pubkey),
                UNIQUE (imported_transparent_receiver_script),
                UNIQUE (cached_pq_p2sh_receiver),
                CONSTRAINT ck_addr_transparent_index_consistency CHECK (
                    (transparent_child_index IS NULL OR diversifier_index_be < x'0000000F00000000000000')
                    AND (
                        -- no transparent receiver: all transparent columns are absent
                        (
                            cached_transparent_receiver_address IS NULL
                            AND transparent_child_index IS NULL
                            AND imported_transparent_receiver_pubkey IS NULL
                            AND imported_transparent_receiver_script IS NULL
                        )
                        OR (
                            cached_transparent_receiver_address IS NOT NULL
                            -- a transparent receiver has a child index iff it was derived
                            AND ((transparent_child_index IS NULL) == (key_scope = -1))
                            -- at most one kind of imported key material
                            AND NOT (
                                imported_transparent_receiver_pubkey IS NOT NULL
                                AND imported_transparent_receiver_script IS NOT NULL
                            )
                            -- imported key material appears only on imported (key_scope = -1) rows
                            AND (
                                key_scope = -1 OR (
                                    imported_transparent_receiver_pubkey IS NULL
                                    AND imported_transparent_receiver_script IS NULL
                                )
                            )
                        )
                    )
                ),
                CONSTRAINT ck_addr_foreign_or_diversified CHECK (
                    (diversifier_index_be IS NULL) == (key_scope = -1)
                ),
                CONSTRAINT ck_addr_pq_consistency CHECK (
                    (
                        -- a post-quantum (key_scope = -2) row has an integer key index below 2^31
                        -- that equals its diversifier index, a 33-byte receiver, and no
                        -- transparent receiver
                        key_scope = -2
                        AND typeof(pq_key_index) = 'integer'
                        AND pq_key_index >= 0 AND pq_key_index < 2147483648
                        AND typeof(diversifier_index_be) = 'blob'
                        AND hex(diversifier_index_be) = printf('%022X', pq_key_index)
                        AND typeof(cached_pq_p2sh_receiver) = 'blob'
                        AND length(cached_pq_p2sh_receiver) = 33
                        AND transparent_child_index IS NULL
                        AND cached_transparent_receiver_address IS NULL
                    )
                    OR (
                        -- no other row has either post-quantum column
                        key_scope != -2
                        AND pq_key_index IS NULL
                        AND cached_pq_p2sh_receiver IS NULL
                    )
                )
            );

            INSERT INTO addresses_new (
                id, account_id, key_scope, diversifier_index_be, address,
                transparent_child_index, cached_transparent_receiver_address,
                exposed_at_height, receiver_flags, transparent_receiver_next_check_time,
                imported_transparent_receiver_pubkey, imported_transparent_receiver_script,
                reservation_expiry_height
            )
            SELECT
                id, account_id, key_scope, diversifier_index_be, address,
                transparent_child_index, cached_transparent_receiver_address,
                exposed_at_height, receiver_flags, transparent_receiver_next_check_time,
                imported_transparent_receiver_pubkey, imported_transparent_receiver_script,
                reservation_expiry_height
            FROM addresses;

            PRAGMA legacy_alter_table = ON;

            DROP TABLE addresses;
            ALTER TABLE addresses_new RENAME TO addresses;

            PRAGMA legacy_alter_table = OFF;

            -- Recreate the existing indices, and index the post-quantum key index.
            CREATE INDEX idx_addresses_accounts ON addresses (
                account_id ASC
            );
            CREATE UNIQUE INDEX idx_addresses_cached_transparent_receiver_address ON addresses (
                cached_transparent_receiver_address ASC
            );
            CREATE INDEX idx_addresses_indices ON addresses (
                diversifier_index_be ASC
            );
            CREATE INDEX idx_addresses_pubkeys ON addresses (
                imported_transparent_receiver_pubkey ASC
            );
            CREATE INDEX idx_addresses_t_indices ON addresses (
                transparent_child_index ASC
            );
            CREATE INDEX idx_addresses_pq_indices ON addresses (
                pq_key_index ASC
            );

            CREATE VIEW v_address_uses AS
                SELECT orn.address_id, orn.account_id, orn.transaction_id, t.mined_height,
                       a.key_scope, a.diversifier_index_be, a.transparent_child_index,
                       a.pq_key_index
                FROM orchard_received_notes orn
                JOIN addresses a ON a.id = orn.address_id
                JOIN transactions t ON t.id_tx = orn.transaction_id
            UNION
                SELECT irn.address_id, irn.account_id, irn.transaction_id, t.mined_height,
                       a.key_scope, a.diversifier_index_be, a.transparent_child_index,
                       a.pq_key_index
                FROM ironwood_received_notes irn
                JOIN addresses a ON a.id = irn.address_id
                JOIN transactions t ON t.id_tx = irn.transaction_id
            UNION
                SELECT srn.address_id, srn.account_id, srn.transaction_id, t.mined_height,
                       a.key_scope, a.diversifier_index_be, a.transparent_child_index,
                       a.pq_key_index
                FROM sapling_received_notes srn
                JOIN addresses a ON a.id = srn.address_id
                JOIN transactions t ON t.id_tx = srn.transaction_id
            UNION
                SELECT tro.address_id, tro.account_id, tro.transaction_id, t.mined_height,
                       a.key_scope, a.diversifier_index_be, a.transparent_child_index,
                       a.pq_key_index
                FROM transparent_received_outputs tro
                JOIN addresses a ON a.id = tro.address_id
                JOIN transactions t ON t.id_tx = tro.transaction_id;

            CREATE VIEW v_address_first_use AS
                SELECT
                    address_id,
                    account_id,
                    key_scope,
                    diversifier_index_be,
                    transparent_child_index,
                    pq_key_index,
                    MIN(mined_height) AS first_use_height
                FROM v_address_uses
                GROUP BY
                    address_id, account_id, key_scope,
                    diversifier_index_be, transparent_child_index, pq_key_index;
            "#,
        )?;

        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::{named_params, types::Value};
    use secrecy::Secret;
    use tempfile::NamedTempFile;
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_protocol::consensus::Network;

    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::init::{WalletMigrator, migrations::tests::test_migrate},
    };

    use super::{DEPENDENCIES, MIGRATION_ID};

    /// The name of the constraint that keeps post-quantum rows apart from legacy rows.
    const PQ_CONSTRAINT: &str = "ck_addr_pq_consistency";

    /// The values of an `addresses` row that the constraint tests vary.
    struct AddressRow<'a> {
        key_scope: i64,
        di_be: Value,
        address: &'a str,
        transparent_child_index: Option<i64>,
        cached_transparent_receiver_address: Option<&'a str>,
        pq_key_index: Value,
        receiver: Value,
    }

    /// Asserts that `result` is the failure of the constraint whose SQLite error message
    /// contains `constraint`.
    fn assert_violates(result: rusqlite::Result<usize>, constraint: &str) {
        match result {
            Err(rusqlite::Error::SqliteFailure(e, Some(msg))) => {
                assert_eq!(e.code, rusqlite::ErrorCode::ConstraintViolation);
                assert!(
                    msg.contains(constraint),
                    "expected a violation of {constraint}, got {msg}"
                );
            }
            other => panic!("expected a violation of {constraint}, got {other:?}"),
        }
    }

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    /// The migration keeps every legacy row shape, and the rebuilt table admits a well-formed
    /// post-quantum row while rejecting post-quantum columns on any other shape.
    #[test]
    fn migrate_preserves_rows_and_constrains_pq_rows() {
        let network = Network::TestNetwork;
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data =
            WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();

        let seed_bytes = vec![0xab; 32];

        // Migrate to the database state just prior to this migration.
        WalletMigrator::new()
            .with_seed(Secret::new(seed_bytes.clone()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, DEPENDENCIES)
            .unwrap();

        let usk = UnifiedSpendingKey::from_seed(&network, &seed_bytes[..], zip32::AccountId::ZERO)
            .unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        db_data
            .conn
            .execute(
                "INSERT INTO accounts (id, uuid, account_kind, hd_seed_fingerprint,
                 hd_account_index, ufvk, uivk, has_spend_key, birthday_height)
                 VALUES (1, X'0000000000000000000000000000AAAA', 0,
                 X'00000000000000000000000000000000000000000000000000000000000000AB',
                 0, :ufvk, :uivk, 1, 1)",
                named_params![
                    ":ufvk": ufvk.encode(&network).unwrap(),
                    ":uivk": ufvk.to_unified_incoming_viewing_key().unwrap().encode(&network).unwrap(),
                ],
            )
            .unwrap();

        // The legacy row shapes that exist in production databases.
        let legacy_rows = [
            // A derived transparent address, reserved until the given expiry height.
            "INSERT INTO addresses (account_id, key_scope, diversifier_index_be, address,
             transparent_child_index, cached_transparent_receiver_address, receiver_flags,
             exposed_at_height, reservation_expiry_height)
             VALUES (1, 1, X'0000000000000000000000', 't_derived', 0, 't_derived', 1, 5, 40)",
            // A shielded-only address, with every transparent column absent.
            "INSERT INTO addresses (id, account_id, key_scope, diversifier_index_be, address,
              receiver_flags)
              VALUES (103, 1, 0, X'0000000000000000000001', 'u_shielded', 4)",
            // A standalone P2PKH address.
            "INSERT INTO addresses (account_id, key_scope, address,
             cached_transparent_receiver_address, receiver_flags,
             imported_transparent_receiver_pubkey)
             VALUES (1, -1, 't_p2pkh', 't_p2pkh', 1,
             X'000000000000000000000000000000000000000000000000000000000000000001')",
            // A standalone P2SH address.
            "INSERT INTO addresses (account_id, key_scope, address,
             cached_transparent_receiver_address, receiver_flags,
             imported_transparent_receiver_script)
             VALUES (1, -1, 't_p2sh', 't_p2sh', 2, X'0102030405')",
        ];
        for sql in legacy_rows {
            db_data.conn.execute(sql, []).unwrap();
        }
        db_data
            .conn
            .execute(
                "INSERT INTO transactions (id_tx, txid, mined_height, min_observed_height)
             VALUES (2, :txid, 8, 1)",
                named_params![":txid": &[0x22u8; 32][..]],
            )
            .unwrap();
        db_data.conn.execute(
            "INSERT INTO sapling_received_notes
             (transaction_id, output_index, account_id, diversifier, value, rcm, is_change, address_id)
             VALUES (2, 0, 1, X'00', 1000, X'00', 0, 103)",
            []
        ).unwrap();

        WalletMigrator::new()
            .with_seed(Secret::new(seed_bytes))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, &[MIGRATION_ID])
            .unwrap();

        let count: i64 = db_data
            .conn
            .query_row("SELECT COUNT(*) FROM addresses", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 4);
        let preserved: (i64, Option<u32>) = db_data
            .conn
            .query_row(
                "SELECT a.id, v.first_use_height FROM addresses a
             JOIN v_address_first_use v ON v.address_id = a.id
             WHERE a.address = 'u_shielded'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(preserved, (103, Some(8)));
        let reservation_expiry_height: Option<u32> = db_data
            .conn
            .query_row(
                "SELECT reservation_expiry_height FROM addresses WHERE address = 't_derived'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reservation_expiry_height, Some(40));

        // Each legacy row keeps its key material and exposure height.
        let legacy_values = |address: &str| {
            db_data
                .conn
                .query_row(
                    "SELECT imported_transparent_receiver_pubkey,
                            imported_transparent_receiver_script, exposed_at_height
                     FROM addresses WHERE address = :address",
                    named_params![":address": address],
                    |row| {
                        Ok((
                            row.get::<_, Option<Vec<u8>>>(0)?,
                            row.get::<_, Option<Vec<u8>>>(1)?,
                            row.get::<_, Option<u32>>(2)?,
                        ))
                    },
                )
                .unwrap()
        };
        let mut p2pkh_pubkey = vec![0u8; 33];
        p2pkh_pubkey[32] = 1;
        assert_eq!(legacy_values("t_derived"), (None, None, Some(5)));
        assert_eq!(legacy_values("u_shielded"), (None, None, None));
        assert_eq!(legacy_values("t_p2pkh"), (Some(p2pkh_pubkey), None, None));
        assert_eq!(
            legacy_values("t_p2sh"),
            (None, Some(vec![0x01, 0x02, 0x03, 0x04, 0x05]), None)
        );

        let receiver = |first_commitment_byte: u8| {
            let mut receiver = vec![0x01];
            receiver.extend([first_commitment_byte; 32]);
            Value::Blob(receiver)
        };
        let di_be = |index: u64| {
            let mut di_be = [0u8; 11];
            di_be[3..].copy_from_slice(&index.to_be_bytes());
            Value::Blob(di_be.to_vec())
        };
        let insert_row = |row: AddressRow<'_>| {
            db_data.conn.execute(
                "INSERT INTO addresses (account_id, key_scope, diversifier_index_be, address,
                 transparent_child_index, cached_transparent_receiver_address, receiver_flags,
                 pq_key_index, cached_pq_p2sh_receiver)
                 VALUES (1, :key_scope, :di_be, :address, :t_child_index, :t_receiver, 16,
                 :pq_key_index, :receiver)",
                named_params![
                    ":key_scope": row.key_scope,
                    ":di_be": row.di_be,
                    ":address": row.address,
                    ":t_child_index": row.transparent_child_index,
                    ":t_receiver": row.cached_transparent_receiver_address,
                    ":pq_key_index": row.pq_key_index,
                    ":receiver": row.receiver,
                ],
            )
        };
        // A well-formed post-quantum row at the given key index.
        let pq_row = |index: u32, first_commitment_byte: u8, address: &'static str| AddressRow {
            key_scope: -2,
            di_be: di_be(index.into()),
            address,
            transparent_child_index: None,
            cached_transparent_receiver_address: None,
            pq_key_index: Value::Integer(index.into()),
            receiver: receiver(first_commitment_byte),
        };

        // A well-formed post-quantum row inserts.
        insert_row(pq_row(0, 0xA0, "u_pq_0")).unwrap();

        // A post-quantum row with a transparent receiver, which the legacy constraint admits, is
        // rejected.
        assert_violates(
            insert_row(AddressRow {
                transparent_child_index: Some(1),
                cached_transparent_receiver_address: Some("t_pq"),
                ..pq_row(1, 0xA1, "u_pq_t")
            }),
            PQ_CONSTRAINT,
        );

        // A post-quantum row with a 32-byte receiver is rejected.
        assert_violates(
            insert_row(AddressRow {
                receiver: Value::Blob(vec![0x01; 32]),
                ..pq_row(1, 0, "u_pq_short")
            }),
            PQ_CONSTRAINT,
        );

        // A post-quantum row with a 33-character text receiver is rejected.
        assert_violates(
            insert_row(AddressRow {
                receiver: Value::Text("A".repeat(33)),
                ..pq_row(1, 0, "u_pq_text_receiver")
            }),
            PQ_CONSTRAINT,
        );

        // A post-quantum row without a receiver is rejected.
        assert_violates(
            insert_row(AddressRow {
                receiver: Value::Null,
                ..pq_row(1, 0, "u_pq_none")
            }),
            PQ_CONSTRAINT,
        );

        // A post-quantum row whose key index differs from its diversifier index is rejected.
        assert_violates(
            insert_row(AddressRow {
                pq_key_index: Value::Integer(3),
                ..pq_row(2, 0xA2, "u_pq_mismatch")
            }),
            PQ_CONSTRAINT,
        );

        // A post-quantum row without a key index is rejected.
        assert_violates(
            insert_row(AddressRow {
                pq_key_index: Value::Null,
                ..pq_row(1, 0xA3, "u_pq_noidx")
            }),
            PQ_CONSTRAINT,
        );

        // A post-quantum row with a key index of 2^31, at the equal diversifier index, is
        // rejected.
        assert_violates(
            insert_row(pq_row(1 << 31, 0xA5, "u_pq_too_large")),
            PQ_CONSTRAINT,
        );

        // A post-quantum row with a negative key index, at the diversifier index whose hex
        // encoding equals that of the key index, is rejected.
        assert_violates(
            insert_row(AddressRow {
                di_be: Value::Blob(
                    [0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF].to_vec(),
                ),
                pq_key_index: Value::Integer(-1),
                ..pq_row(1, 0xA6, "u_pq_negative")
            }),
            PQ_CONSTRAINT,
        );

        // A post-quantum row with a non-integer key index is rejected.
        assert_violates(
            insert_row(AddressRow {
                pq_key_index: Value::Real(5.5),
                ..pq_row(5, 0xA7, "u_pq_real")
            }),
            PQ_CONSTRAINT,
        );

        // A post-quantum row with a text diversifier index is rejected.
        assert_violates(
            insert_row(AddressRow {
                di_be: Value::Text("0000000000000000000006".to_owned()),
                ..pq_row(6, 0xA8, "u_pq_text_di")
            }),
            PQ_CONSTRAINT,
        );

        // An external-scope row with a post-quantum key index is rejected.
        assert_violates(
            insert_row(AddressRow {
                key_scope: 0,
                receiver: Value::Null,
                ..pq_row(7, 0, "u_ext_pq_idx")
            }),
            PQ_CONSTRAINT,
        );

        // An external-scope row with a post-quantum receiver alone is rejected.
        assert_violates(
            insert_row(AddressRow {
                key_scope: 0,
                pq_key_index: Value::Null,
                ..pq_row(8, 0xA9, "u_ext_pq_receiver")
            }),
            PQ_CONSTRAINT,
        );

        // A second row with the same post-quantum receiver is rejected.
        assert_violates(
            insert_row(pq_row(9, 0xA0, "u_pq_dup")),
            "UNIQUE constraint failed: addresses.cached_pq_p2sh_receiver",
        );

        // A second well-formed post-quantum row inserts.
        insert_row(pq_row(1, 0xA4, "u_pq_1")).unwrap();
        let pq_rows: i64 = db_data
            .conn
            .query_row(
                "SELECT COUNT(*) FROM addresses WHERE key_scope = -2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pq_rows, 2);

        // A mined note received at the second post-quantum row is reported by
        // `v_address_first_use` with that row's key index.
        let pq_address_id: i64 = db_data
            .conn
            .query_row(
                "SELECT id FROM addresses WHERE address = 'u_pq_1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        db_data
            .conn
            .execute(
                "INSERT INTO transactions (id_tx, txid, mined_height, min_observed_height)
                 VALUES (1, :txid, 10, 1)",
                named_params![":txid": &[0x11u8; 32][..]],
            )
            .unwrap();
        db_data
            .conn
            .execute(
                "INSERT INTO sapling_received_notes
                 (transaction_id, output_index, account_id, diversifier, value, rcm, is_change,
                  address_id)
                 VALUES (1, 0, 1, X'00', 1000, X'00', 0, :address_id)",
                named_params![":address_id": pq_address_id],
            )
            .unwrap();
        let first_use: (Option<i64>, Option<u32>) = db_data
            .conn
            .query_row(
                "SELECT pq_key_index, first_use_height FROM v_address_first_use
                 WHERE address_id = :address_id",
                named_params![":address_id": pq_address_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(first_use, (Some(1), Some(10)));
    }
}
