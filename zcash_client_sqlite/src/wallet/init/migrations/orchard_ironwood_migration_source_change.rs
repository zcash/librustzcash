//! Renames the `orchard_change` column of `orchard_ironwood_migration_transactions` to
//! `source_change`, the name the store shared by every pool migration gives the value a
//! transaction returns to its source pool as change. Every row keeps its value.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::orchard_ironwood_migration_minted_outputs;
use crate::wallet::init::WalletMigrationError;

/// Identifies this migration in the wallet's schema-migration DAG.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xe403096e_07ba_448a_b078_66933077f350);

pub(super) const DEPENDENCIES: &[Uuid] = &[orchard_ironwood_migration_minted_outputs::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Names the change of pool-migration transactions independently of the source pool."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // SQLite also renames the column in `v_migration_transactions`, which reads it.
        transaction.execute_batch(
            "ALTER TABLE orchard_ironwood_migration_transactions
                RENAME COLUMN orchard_change TO source_change",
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
    use secrecy::Secret;
    use tempfile::NamedTempFile;
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_protocol::consensus::Network;

    use super::*;
    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::init::{WalletMigrator, migrations::tests::test_migrate},
    };

    /// The per-note fee buffer of the fixture migration.
    const FEE_BUFFER: i64 = 15_000;
    /// The fees of the preparation transactions of the fixture migration.
    const PREP_FEES: i64 = 30_000;
    /// The value of the notes that the fixture migration spends.
    const TOTAL_INPUT: i64 = 500_000;
    /// The value that the fixture migration moves to Ironwood.
    const TOTAL_MIGRATABLE: i64 = 400_000;
    /// The crossing value of the fixture transfers.
    const CROSSING: i64 = 100_000;
    /// The change of the fixture transfer that has some.
    const CHANGE: i64 = 12_000;

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    /// Every column of the transactions table, by position, with the values rendered as text.
    fn rows(conn: &Connection) -> Vec<Vec<String>> {
        let mut stmt = conn
            .prepare("SELECT * FROM orchard_ironwood_migration_transactions ORDER BY transfer_id")
            .unwrap();
        let columns = stmt.column_count();
        stmt.query_map([], |r| {
            (0..columns)
                .map(|i| r.get_ref(i).map(|value| format!("{value:?}")))
                .collect()
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    /// The value received, the fee and the change flag that the view reports for each transfer.
    fn view_rows(conn: &Connection) -> Vec<(i64, i64, bool)> {
        conn.prepare(
            "SELECT value_received, fee, has_change
               FROM v_migration_transactions ORDER BY scheduled_height",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    /// Transfers stored before the migration, with and without change, keep every column, and the
    /// view reports the same values for them.
    #[test]
    fn rename_preserves_rows() {
        // Setup: a wallet at the previous schema, with one transfer of each kind.
        let network = Network::TestNetwork;
        let seed = [0xab; 32];
        let data_file = NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .with_seed(Secret::new(seed.to_vec()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, DEPENDENCIES)
            .unwrap();
        // The migrator checks every account's keys against the network, so the UIVK is a real one.
        let uivk = UnifiedSpendingKey::from_seed(&network, &seed, zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
            .to_unified_incoming_viewing_key().unwrap()
            .encode(&network)
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO accounts (id, uuid, account_kind, uivk, birthday_height)
                 VALUES (1, X'11', 1, :uivk, 0)",
                named_params![":uivk": uivk],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO orchard_ironwood_migrations
                    (id, account_id, status, note_split_fee_buffer, note_split_change,
                     note_split_prep_fees, note_split_total_input, note_split_total_migratable,
                     uuid)
                 VALUES (10, 1, 'in_progress', :fee_buffer, NULL, :prep_fees, :total_input,
                         :total_migratable, X'AA')",
                named_params![
                    ":fee_buffer": FEE_BUFFER,
                    ":prep_fees": PREP_FEES,
                    ":total_input": TOTAL_INPUT,
                    ":total_migratable": TOTAL_MIGRATABLE,
                ],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO orchard_ironwood_migration_crossing_values
                    (migration_id, ordinal, value) VALUES (10, 0, :crossing)",
                named_params![":crossing": CROSSING],
            )
            .unwrap();
        for (transfer_id, change) in [(0u32, None), (1, Some(CHANGE))] {
            db.conn
                .execute(
                    "INSERT INTO orchard_ironwood_migration_transactions
                        (migration_id, transfer_id, kind, kind_crossing, pczt, scheduled_height,
                         expiry_height, state, txid, orchard_change)
                     VALUES (10, :transfer_id, 'transfer', 0, X'0203', 1100 + :transfer_id, 40000,
                             'signed', :txid, :change)",
                    named_params![
                        ":transfer_id": transfer_id,
                        ":txid": [transfer_id as u8; 32],
                        ":change": change,
                    ],
                )
                .unwrap();
        }
        let exp_rows = rows(&db.conn);
        let exp_view_rows = vec![
            (CROSSING, FEE_BUFFER, false),
            (CROSSING + CHANGE, FEE_BUFFER - CHANGE, true),
        ];
        assert_eq!(view_rows(&db.conn), exp_view_rows);

        // Computation.
        WalletMigrator::new()
            .with_seed(Secret::new(seed.to_vec()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, &[MIGRATION_ID])
            .unwrap();

        // Check.
        let changes: Vec<Option<i64>> = db
            .conn
            .prepare(
                "SELECT source_change
                   FROM orchard_ironwood_migration_transactions ORDER BY transfer_id",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(changes, vec![None, Some(CHANGE)]);
        assert_eq!(rows(&db.conn), exp_rows);
        assert_eq!(view_rows(&db.conn), exp_view_rows);
    }
}
