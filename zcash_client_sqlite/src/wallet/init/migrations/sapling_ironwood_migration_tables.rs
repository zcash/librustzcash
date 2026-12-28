//! Creates the tables of the Sapling -> Ironwood pool migration, and recreates
//! `v_migration_transactions` so that it also reports the scheduled transactions of these
//! migrations, with a `crossing` column that names the crossing of each row. `v_transactions_with_pending_migrations` selects from that view by name, so it is not
//! recreated.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::orchard_ironwood_migration_source_change;
use crate::wallet::init::WalletMigrationError;

/// Identifies this migration in the wallet's schema-migration DAG.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x009fb072_b44f_4107_9056_9e1e60bafc3b);

pub(super) const DEPENDENCIES: &[Uuid] = &[orchard_ironwood_migration_source_change::MIGRATION_ID];

/// The tables and the indexes as this migration creates them, frozen because what a migration does
/// to a database must not follow an evolving definition. `verify_schema` pins the shape the
/// migration path converges on.
const CREATE_TABLES_SQL: &str = r#"CREATE TABLE sapling_ironwood_migrations (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    note_split_fee_buffer INTEGER NOT NULL,
    note_split_change INTEGER,
    note_split_prep_fees INTEGER NOT NULL,
    note_split_total_input INTEGER NOT NULL,
    note_split_total_migratable INTEGER NOT NULL,
    anchor_bucket_interval INTEGER NOT NULL DEFAULT 144,
    replan_threshold INTEGER NOT NULL DEFAULT 20,
    uuid BLOB NOT NULL DEFAULT X'',
    committed_height INTEGER
);
CREATE TABLE sapling_ironwood_migration_crossing_values (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
);
CREATE TABLE sapling_ironwood_migration_prep_inputs (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    source TEXT NOT NULL,
    wallet_index INTEGER,
    prior_layer INTEGER,
    prior_transaction INTEGER,
    prior_output INTEGER,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
);
CREATE TABLE sapling_ironwood_migration_prep_outputs (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    role TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
);
CREATE TABLE sapling_ironwood_migration_prep_direct_funding (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    wallet_index INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
);
CREATE TABLE sapling_ironwood_migration_transactions (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    transfer_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    kind_layer INTEGER,
    kind_index INTEGER,
    kind_crossing INTEGER,
    pczt BLOB,
    scheduled_height INTEGER NOT NULL,
    expiry_height INTEGER NOT NULL,
    anchor_boundary INTEGER,
    state TEXT NOT NULL,
    txid BLOB,
    mined_height INTEGER,
    lock_owner BLOB,
    unsatisfiable_at INTEGER,
    unsatisfiable_kind TEXT,
    broadcast_failure_at INTEGER,
    source_change INTEGER,
    PRIMARY KEY (migration_id, transfer_id),
    CHECK ((state = 'planned') = (pczt IS NULL)),
    CHECK (state <> 'planned' OR txid IS NULL)
);
CREATE TABLE sapling_ironwood_migration_transaction_deps (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    depends_on_transfer_id INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES sapling_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
);
CREATE TABLE sapling_ironwood_migration_spend_nullifiers (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    nullifier BLOB NOT NULL CHECK (length(nullifier) = 32),
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES sapling_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
);
CREATE TABLE sapling_ironwood_migration_minted_outputs (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES sapling_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
);
CREATE INDEX idx_sapling_ironwood_migration_tx_due ON sapling_ironwood_migration_transactions (state, scheduled_height);
CREATE UNIQUE INDEX idx_sapling_ironwood_migrations_account ON sapling_ironwood_migrations (account_id)
WHERE status NOT IN ('complete', 'failed', 'superseded', 'cancelled');"#;

/// `v_migration_transactions` as this migration recreates it, frozen for the same reason.
const CREATE_VIEW_SQL: &str = r#"CREATE VIEW v_migration_transactions AS
SELECT accounts.uuid AS account_uuid,
       m.uuid AS migration_uuid,
       'orchard_ironwood' AS crossing,
       mt.txid AS txid,
       mt.kind AS kind,
       mt.state AS state,
       mt.scheduled_height AS scheduled_height,
       mt.expiry_height AS expiry_height,
       CASE mt.kind WHEN 'transfer' THEN cv.value + m.note_split_fee_buffer
            ELSE pin.value_in END AS value_spent,
       CASE mt.kind WHEN 'transfer' THEN cv.value + COALESCE(mt.source_change, 0)
            ELSE pout.value_out END AS value_received,
       CASE mt.kind WHEN 'transfer' THEN m.note_split_fee_buffer - COALESCE(mt.source_change, 0)
            ELSE pin.value_in - pout.value_out END AS fee,
       CASE mt.kind WHEN 'transfer' THEN cv.value END AS pool_crossing_value,
       CASE mt.kind WHEN 'transfer' THEN 1 ELSE pin.input_count END AS spent_note_count,
       CASE mt.kind WHEN 'transfer' THEN 1
            ELSE pout.output_count - pout.change_count END AS received_note_count,
       CASE mt.kind WHEN 'transfer' THEN mt.source_change IS NOT NULL
            ELSE pout.change_count > 0 END AS has_change,
       CASE mt.kind WHEN 'transfer' THEN 3
            ELSE 2 END AS zip318_kind
FROM orchard_ironwood_migration_transactions mt
JOIN orchard_ironwood_migrations m ON m.id = mt.migration_id
JOIN accounts ON accounts.id = m.account_id
LEFT JOIN orchard_ironwood_migration_crossing_values cv
       ON cv.migration_id = mt.migration_id AND cv.ordinal = mt.kind_crossing
LEFT JOIN (SELECT migration_id, layer, tx_index,
                  SUM(value) AS value_in, COUNT(*) AS input_count
             FROM orchard_ironwood_migration_prep_inputs GROUP BY migration_id, layer, tx_index) pin
       ON pin.migration_id = mt.migration_id
      AND pin.layer = mt.kind_layer AND pin.tx_index = mt.kind_index
LEFT JOIN (SELECT migration_id, layer, tx_index,
                  SUM(value) AS value_out, COUNT(*) AS output_count,
                  SUM(role = 'change') AS change_count
             FROM orchard_ironwood_migration_prep_outputs GROUP BY migration_id, layer, tx_index) pout
       ON pout.migration_id = mt.migration_id
      AND pout.layer = mt.kind_layer AND pout.tx_index = mt.kind_index
WHERE m.status NOT IN ('complete', 'failed', 'superseded', 'cancelled')
  AND mt.state IN ('awaiting_signature', 'signed', 'proved')
  AND NOT EXISTS (SELECT 1 FROM transactions tt WHERE tt.txid = mt.txid)
UNION ALL
SELECT accounts.uuid AS account_uuid,
       m.uuid AS migration_uuid,
       'sapling_ironwood' AS crossing,
       mt.txid AS txid,
       mt.kind AS kind,
       mt.state AS state,
       mt.scheduled_height AS scheduled_height,
       mt.expiry_height AS expiry_height,
       CASE mt.kind WHEN 'transfer' THEN cv.value + m.note_split_fee_buffer
            ELSE pin.value_in END AS value_spent,
       CASE mt.kind WHEN 'transfer' THEN cv.value + COALESCE(mt.source_change, 0)
            ELSE pout.value_out END AS value_received,
       CASE mt.kind WHEN 'transfer' THEN m.note_split_fee_buffer - COALESCE(mt.source_change, 0)
            ELSE pin.value_in - pout.value_out END AS fee,
       CASE mt.kind WHEN 'transfer' THEN cv.value END AS pool_crossing_value,
       CASE mt.kind WHEN 'transfer' THEN 1 ELSE pin.input_count END AS spent_note_count,
       CASE mt.kind WHEN 'transfer' THEN 1
            ELSE pout.output_count - pout.change_count END AS received_note_count,
       CASE mt.kind WHEN 'transfer' THEN mt.source_change IS NOT NULL
            ELSE pout.change_count > 0 END AS has_change,
       CASE mt.kind WHEN 'transfer' THEN 1
            ELSE 1 END AS zip318_kind
FROM sapling_ironwood_migration_transactions mt
JOIN sapling_ironwood_migrations m ON m.id = mt.migration_id
JOIN accounts ON accounts.id = m.account_id
LEFT JOIN sapling_ironwood_migration_crossing_values cv
       ON cv.migration_id = mt.migration_id AND cv.ordinal = mt.kind_crossing
LEFT JOIN (SELECT migration_id, layer, tx_index,
                  SUM(value) AS value_in, COUNT(*) AS input_count
             FROM sapling_ironwood_migration_prep_inputs GROUP BY migration_id, layer, tx_index) pin
       ON pin.migration_id = mt.migration_id
      AND pin.layer = mt.kind_layer AND pin.tx_index = mt.kind_index
LEFT JOIN (SELECT migration_id, layer, tx_index,
                  SUM(value) AS value_out, COUNT(*) AS output_count,
                  SUM(role = 'change') AS change_count
             FROM sapling_ironwood_migration_prep_outputs GROUP BY migration_id, layer, tx_index) pout
       ON pout.migration_id = mt.migration_id
      AND pout.layer = mt.kind_layer AND pout.tx_index = mt.kind_index
WHERE m.status NOT IN ('complete', 'failed', 'superseded', 'cancelled')
  AND mt.state IN ('awaiting_signature', 'signed', 'proved')
  AND NOT EXISTS (SELECT 1 FROM transactions tt WHERE tt.txid = mt.txid)"#;

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Adds the tables of the Sapling -> Ironwood pool migration."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        transaction.execute_batch(CREATE_TABLES_SQL)?;
        transaction.execute_batch(&format!(
            "DROP VIEW v_migration_transactions;
             {CREATE_VIEW_SQL};"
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
