//! Adds the gross value spent and received in post-quantum coins to transaction history.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

use super::{
    fix_v_transactions_multi_account_totals, orchard_ironwood_migration_transfer_change,
    pq_transparent_coins,
};

/// Identifies the migration that adds PQ amounts to transaction history.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xa5a71601_92e8_4c16_a550_08599467aca7);

pub(super) const DEPENDENCIES: &[Uuid] = &[
    pq_transparent_coins::MIGRATION_ID,
    fix_v_transactions_multi_account_totals::MIGRATION_ID,
    orchard_ironwood_migration_transfer_change::MIGRATION_ID,
];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Adds gross post-quantum amounts spent and received to transaction history."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        transaction.execute_batch(
            "DROP VIEW v_transactions_with_pending_migrations;
            DROP VIEW v_transactions;
            CREATE VIEW v_transactions AS
            WITH
            notes AS (
                -- Outputs received in this transaction
                SELECT ro.account_id              AS account_id,
                       ro.transaction_id          AS transaction_id,
                       ro.pool                    AS pool,
                       ro.id_within_pool_table    AS id_within_pool_table,
                       ro.value                   AS value,
                       ro.value                   AS received_value,
                       0                          AS spent_value,
                       0                          AS spent_note_count,
                       CASE
                            WHEN ro.is_change THEN 1
                            ELSE 0
                       END AS change_note_count,
                       CASE
                            WHEN ro.is_change THEN 0
                            ELSE 1
                       END AS received_count,
                       CASE
                         WHEN (ro.memo IS NULL OR ro.memo = X'F6')
                           THEN 0
                         ELSE 1
                       END AS memo_present,
                       -- The wallet cannot receive transparent outputs in shielding transactions.
                       CASE
                         WHEN ro.pool = 0
                           THEN 1
                         ELSE 0
                       END AS does_not_match_shielding
                FROM v_received_outputs ro
                UNION
                -- Outputs spent in this transaction
                SELECT ro.account_id              AS account_id,
                       ros.transaction_id         AS transaction_id,
                       ro.pool                    AS pool,
                       ro.id_within_pool_table    AS id_within_pool_table,
                       -ro.value                  AS value,
                       0                          AS received_value,
                       ro.value                   AS spent_value,
                       1                          AS spent_note_count,
                       0                          AS change_note_count,
                       0                          AS received_count,
                       0                          AS memo_present,
                       -- The wallet cannot spend shielded outputs in shielding transactions.
                       CASE
                         WHEN ro.pool != 0
                           THEN 1
                         ELSE 0
                       END AS does_not_match_shielding
                FROM v_received_outputs ro
                JOIN v_received_output_spends ros
                     ON ros.pool = ro.pool
                     AND ros.received_output_id = ro.id_within_pool_table
            ),
            -- What each account spent and received in each pool, per transaction. A pool the account
            -- received value in but spent nothing from is a pool that value crossed into from
            -- elsewhere, which is what `pool_crossings` below is built on.
            notes_by_pool AS (
                SELECT notes.account_id                                     AS account_id,
                       notes.transaction_id                                 AS transaction_id,
                       notes.pool                                           AS pool,
                       SUM(notes.spent_note_count)                          AS spent_note_count,
                       SUM(notes.received_count + notes.change_note_count)  AS received_note_count,
                       SUM(notes.received_value)                            AS received_value
                FROM notes
                GROUP BY notes.account_id, notes.transaction_id, notes.pool
            ),
            -- Obtain a count of the notes that the wallet created in each transaction,
            -- not counting change notes.
            sent_note_counts AS (
                SELECT sent_notes.from_account_id     AS account_id,
                       sent_notes.transaction_id      AS transaction_id,
                       COUNT(DISTINCT sent_notes.id)  AS sent_notes,
                       SUM(
                         CASE
                           WHEN (sent_notes.memo IS NULL OR sent_notes.memo = X'F6' OR ro.transaction_id IS NOT NULL)
                             THEN 0
                           ELSE 1
                         END
                       ) AS memo_count
                FROM sent_notes
                LEFT JOIN v_received_outputs ro ON sent_notes.id = ro.sent_note_id
                WHERE COALESCE(ro.is_change, 0) = 0
                -- Group by the SENDING account. A bare `account_id` here binds `ro.account_id`, the
                -- receiving account, because SQLite resolves a GROUP BY name against the input columns
                -- before the output aliases.
                GROUP BY sent_notes.from_account_id, sent_notes.transaction_id
            ),
            -- Identifies the transactions that are wallet-internal transfers moving an account's own
            -- funds between shielded pools, and reports the value that crossed. `crossing_value` is
            -- non-NULL exactly for such a transaction, so it carries both the classification and the
            -- amount; see the `pool_crossing_value` column below.
            pool_crossings AS (
                SELECT notes_by_pool.account_id     AS account_id,
                       notes_by_pool.transaction_id AS transaction_id,
                       CASE WHEN (
                            -- Every note spent and every output received by the wallet is shielded.
                            SUM(CASE WHEN notes_by_pool.pool = 0 THEN notes_by_pool.spent_note_count + notes_by_pool.received_note_count ELSE 0 END) = 0
                            -- The transaction spends at least one of the account's notes.
                            AND SUM(notes_by_pool.spent_note_count) > 0
                            -- At least one output was received in a pool the account spent nothing
                            -- from, so value crossed between pools.
                            AND SUM(CASE WHEN notes_by_pool.spent_note_count = 0 THEN notes_by_pool.received_note_count ELSE 0 END) > 0
                            -- We do not know about any external outputs of the transaction.
                            AND MAX(COALESCE(sent_note_counts.sent_notes, 0)) = 0
                       )
                       -- The total value received in the pools the account did not spend from. The
                       -- condition above guarantees at least one such output, so when this branch is
                       -- taken the sum is never NULL.
                       THEN SUM(CASE WHEN notes_by_pool.spent_note_count = 0 THEN notes_by_pool.received_value ELSE 0 END)
                       END AS crossing_value
                FROM notes_by_pool
                LEFT JOIN sent_note_counts
                     ON sent_note_counts.account_id = notes_by_pool.account_id
                     AND sent_note_counts.transaction_id = notes_by_pool.transaction_id
                GROUP BY notes_by_pool.account_id, notes_by_pool.transaction_id
            ),
            blocks_max_height AS (
                SELECT MAX(blocks.height) AS max_height FROM blocks
            )
            SELECT accounts.uuid                AS account_uuid,
                   transactions.mined_height    AS mined_height,
                   transactions.txid            AS txid,
                   transactions.tx_index        AS tx_index,
                   transactions.expiry_height   AS expiry_height,
                   transactions.raw             AS raw,
                   SUM(notes.value)             AS account_balance_delta,
                   SUM(notes.spent_value)       AS total_spent,
                   SUM(notes.received_value)    AS total_received,
                   transactions.fee             AS fee_paid,
                   SUM(notes.change_note_count) > 0  AS has_change,
                   MAX(COALESCE(sent_note_counts.sent_notes, 0))  AS sent_note_count,
                   SUM(notes.received_count)         AS received_note_count,
                   SUM(notes.memo_present) + MAX(COALESCE(sent_note_counts.memo_count, 0)) AS memo_count,
                   blocks.time                       AS block_time,
                   (
                        transactions.mined_height IS NULL
                        AND transactions.expiry_height BETWEEN 1 AND blocks_max_height.max_height
                   ) AS expired_unmined,
                   SUM(notes.spent_note_count) AS spent_note_count,
                   (
                        -- All of the wallet-spent and wallet-received notes are consistent with a
                        -- shielding transaction.
                        SUM(notes.does_not_match_shielding) = 0
                        -- The transaction contains at least one wallet-spent output.
                        AND SUM(notes.spent_note_count) > 0
                        -- The transaction contains at least one wallet-received note.
                        AND (SUM(notes.received_count) + SUM(notes.change_note_count)) > 0
                        -- We do not know about any external outputs of the transaction.
                        AND MAX(COALESCE(sent_note_counts.sent_notes, 0)) = 0
                   ) AS is_shielding,
                   -- The value that crossed pools, when this transaction is a wallet-internal transfer
                   -- between shielded pools; NULL when it is not such a transfer. A transaction is one
                   -- exactly when this column is non-NULL.
                   pool_crossings.crossing_value AS pool_crossing_value,
                   transactions.trust_status,
                   transactions.zip318_kind,
                   -- The transparent_received_outputs schema assigns coin_kind 1 to PQ coins.
                   (SELECT COALESCE(SUM(tro.value_zat), 0)
                    FROM transparent_received_output_spends tros
                    JOIN transparent_received_outputs tro ON tro.id = tros.transparent_received_output_id
                    WHERE tros.transaction_id = notes.transaction_id
                      AND tro.account_id = notes.account_id
                      AND tro.coin_kind = 1) AS pq_spent,
                   (SELECT COALESCE(SUM(tro.value_zat), 0)
                    FROM transparent_received_outputs tro
                    WHERE tro.transaction_id = notes.transaction_id
                      AND tro.account_id = notes.account_id
                      AND tro.coin_kind = 1) AS pq_received
            FROM notes
            JOIN accounts ON accounts.id = notes.account_id
            JOIN transactions ON transactions.id_tx = notes.transaction_id
            LEFT JOIN blocks_max_height
            LEFT JOIN blocks ON blocks.height = transactions.mined_height
            LEFT JOIN sent_note_counts
                 ON sent_note_counts.account_id = notes.account_id
                 AND sent_note_counts.transaction_id = notes.transaction_id
            LEFT JOIN pool_crossings
                 ON pool_crossings.account_id = notes.account_id
                 AND pool_crossings.transaction_id = notes.transaction_id
            GROUP BY notes.account_id, notes.transaction_id;
            CREATE VIEW v_transactions_with_pending_migrations AS
            SELECT v_transactions.account_uuid           AS account_uuid,
                   v_transactions.mined_height           AS mined_height,
                   v_transactions.txid                   AS txid,
                   v_transactions.tx_index               AS tx_index,
                   v_transactions.expiry_height          AS expiry_height,
                   v_transactions.raw                    AS raw,
                   v_transactions.account_balance_delta  AS account_balance_delta,
                   v_transactions.total_spent            AS total_spent,
                   v_transactions.total_received         AS total_received,
                   v_transactions.fee_paid               AS fee_paid,
                   v_transactions.has_change             AS has_change,
                   v_transactions.sent_note_count        AS sent_note_count,
                   v_transactions.received_note_count    AS received_note_count,
                   v_transactions.memo_count             AS memo_count,
                   v_transactions.block_time             AS block_time,
                   v_transactions.expired_unmined        AS expired_unmined,
                   v_transactions.spent_note_count       AS spent_note_count,
                   v_transactions.is_shielding           AS is_shielding,
                   v_transactions.pool_crossing_value    AS pool_crossing_value,
                   v_transactions.trust_status           AS trust_status,
                   v_transactions.zip318_kind            AS zip318_kind,
                   v_transactions.pq_spent               AS pq_spent,
                   v_transactions.pq_received            AS pq_received
            FROM v_transactions
            UNION ALL
            SELECT vmt.account_uuid          AS account_uuid,
                   NULL                      AS mined_height,
                   vmt.txid                  AS txid,
                   NULL                      AS tx_index,
                   vmt.expiry_height         AS expiry_height,
                   NULL                      AS raw,
                   -vmt.fee                  AS account_balance_delta,
                   vmt.value_spent           AS total_spent,
                   vmt.value_received        AS total_received,
                   vmt.fee                   AS fee_paid,
                   vmt.has_change            AS has_change,
                   0                         AS sent_note_count,
                   vmt.received_note_count   AS received_note_count,
                   0                         AS memo_count,
                   NULL                      AS block_time,
                   (vmt.expiry_height BETWEEN 1 AND (SELECT MAX(blocks.height) FROM blocks))
                                             AS expired_unmined,
                   vmt.spent_note_count      AS spent_note_count,
                   0                         AS is_shielding,
                   vmt.pool_crossing_value   AS pool_crossing_value,
                   NULL                      AS trust_status,
                   vmt.zip318_kind           AS zip318_kind,
                   0                         AS pq_spent,
                   0                         AS pq_received
            FROM v_migration_transactions vmt;",
        )?;
        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use crate::wallet::init::migrations::tests::test_migrate;

    #[cfg(feature = "transparent-inputs")]
    use crate::wallet::init::migrations::tests::add_seed_account_without_pq_receivers;

    #[cfg(feature = "transparent-inputs")]
    use {
        crate::{
            testing::{BlockCache, db::TestDbFactory},
            wallet::init::{WalletMigrator, migrations::threshold_policy_accounts},
        },
        proptest::prelude::*,
        rusqlite::named_params,
        transparent::bundle::OutPoint,
        zcash_client_backend::{
            data_api::{WalletRead, WalletWrite, testing::TestBuilder},
            wallet::{
                WalletTransparentCoin, WalletTransparentOutput, testing::arb_pq_wallet_output,
            },
        },
        zcash_keys::{address::TransparentReceiver, keys::zip273::PqKeyIndex},
        zcash_protocol::value::{Zatoshis, testing::arb_zatoshis},
    };

    #[test]
    fn migrate() {
        test_migrate(&[super::MIGRATION_ID]);
    }

    #[cfg(feature = "transparent-inputs")]
    proptest! {
        // Each case builds and upgrades a wallet database.
        #![proptest_config(ProptestConfig::with_cases(4))]

        #[test]
        fn upgrade_reports_gross_amounts_for_stored_pq_coins(
            generated in arb_pq_wallet_output::<u32>(
                arb_zatoshis().prop_filter("nonzero gross value", |v| *v > Zatoshis::ZERO)
            ),
        ) {
            // The schema before this migration, with the tables that the wallet API reads to
            // store a receiver.
            let factory = TestDbFactory::for_migrations(vec![
                super::pq_transparent_coins::MIGRATION_ID,
                threshold_policy_accounts::MIGRATION_ID,
            ]);
            let mut st = TestBuilder::new()
                .with_data_store_factory(factory)
                .with_block_cache(BlockCache::new())
                .build();
            let (account, _) = add_seed_account_without_pq_receivers(st.wallet_mut());
            let (h0, _) = st.generate_empty_block();
            st.scan_cached_blocks(h0, 1);
            let TransparentReceiver::Zip273(receiver) = generated.recipient() else {
                panic!("expected a PQ receiver");
            };
            let WalletTransparentCoin::Pq(coin) = generated.coin() else {
                panic!("expected a PQ coin");
            };
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[receiver])
                .unwrap();
            let received = WalletTransparentOutput::from_pq_parts(
                generated.outpoint().clone(), coin.clone(), receiver, Some(h0), None, None, None,
            )
            .unwrap();
            st.wallet_mut().put_received_transparent_utxo(&received).unwrap();
            let (spend_height, _, spend_txid) =
                st.generate_next_block_transparent(std::slice::from_ref(received.outpoint()), &[]);
            st.scan_cached_blocks(spend_height, 1);
            let returned = WalletTransparentOutput::from_pq_parts(
                OutPoint::new(<[u8; 32]>::from(spend_txid), 0),
                coin.clone(),
                receiver,
                Some(spend_height),
                None,
                None,
                None,
            )
            .unwrap();
            st.wallet_mut().put_received_transparent_utxo(&returned).unwrap();

            let before = st.wallet().db().conn.query_row(
                "SELECT total_spent, total_received, account_balance_delta
                 FROM v_transactions_with_pending_migrations WHERE txid = :txid",
                named_params![":txid": spend_txid.as_ref()],
                |r| Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?, r.get::<_, i64>(2)?)),
            ).unwrap();

            WalletMigrator::new().init_or_migrate(st.wallet_mut().db_mut()).unwrap();

            let history = st.get_tx_from_history(spend_txid).unwrap().unwrap();
            let exp_value = generated.value();
            prop_assert_eq!(history.pq_spent(), exp_value);
            prop_assert_eq!(history.pq_received(), exp_value);
            let value_zat = u64::from(exp_value);
            prop_assert_eq!(before, (value_zat, value_zat, 0));
            let after = st.wallet().db().conn.query_row(
                "SELECT total_spent, total_received, account_balance_delta, pq_spent, pq_received
                 FROM v_transactions_with_pending_migrations WHERE txid = :txid",
                named_params![":txid": spend_txid.as_ref()],
                |r| Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?, r.get::<_, i64>(2)?,
                        r.get::<_, u64>(3)?, r.get::<_, u64>(4)?)),
            ).unwrap();
            prop_assert_eq!(after, (before.0, before.1, before.2, value_zat, value_zat));
            prop_assert_eq!(st.wallet().chain_height().unwrap(), Some(spend_height));
        }
    }
}
