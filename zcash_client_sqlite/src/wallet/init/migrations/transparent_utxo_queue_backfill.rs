//! Queues missing transaction enhancement and spend detection for stored transparent outputs.

use std::collections::HashSet;

use rusqlite::named_params;
use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::repair_funding_attribution;
use crate::wallet::{TxQueryType, init::WalletMigrationError};

/// Backfills retrieval queues for transparent outputs already held by the wallet.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x1a51764f_00a6_4c34_bbc5_6e231b896360);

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
        "Queues missing enhancement and spend detection for stored transparent outputs."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // Queue repair depends only on stored data, so it also runs when transparent spending
        // support is disabled. Otherwise opening the wallet with that build would consume the
        // migration without repairing its transparent history.
        conn.execute(
            "INSERT INTO tx_retrieval_queue (txid, query_type, dependent_transaction_id)
             SELECT t.txid, :enhancement_type, NULL
             FROM transactions t
             WHERE t.raw IS NULL
             AND EXISTS (
                 SELECT 1 FROM transparent_received_outputs tro
                 WHERE tro.transaction_id = t.id_tx
             )
             ON CONFLICT (txid, query_type) DO NOTHING",
            named_params![":enhancement_type": TxQueryType::Enhancement.code()],
        )?;

        conn.execute(
            "INSERT INTO transparent_spend_search_queue (address, transaction_id, output_index)
             SELECT tro.address, tro.transaction_id, tro.output_index
             FROM transparent_received_outputs tro
             WHERE NOT EXISTS (
                 SELECT 1 FROM transparent_received_output_spends tros
                 WHERE tros.transparent_received_output_id = tro.id
             )
             ON CONFLICT (transaction_id, output_index) DO NOTHING",
            [],
        )?;

        Ok(())
    }

    fn down(&self, _conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use crate::wallet::init::migrations::tests::test_migrate;

    #[test]
    fn migrate() {
        test_migrate(&[super::MIGRATION_ID]);
    }
}
