//! Records post-quantum transparent outputs under their own pool code.
//!
//! The wallet stores the pool of a sent output in `sent_notes.output_pool`, and the views
//! `v_received_outputs` and `v_received_output_spends` report the pool of a received coin.
//! Before this migration, the wallet stored and reported pool code `0` for both legacy and
//! post-quantum transparent outputs. This migration gives post-quantum transparent outputs
//! their own code, `5`:
//!
//! - It changes the stored pool of each existing sent post-quantum output from `0` to `5`.
//! - It recreates `v_received_outputs` and `v_received_output_spends` to report code `5` for a
//!   post-quantum coin.
//! - It recreates `v_transactions` to treat codes `0` and `5` alike as transparent.

use std::collections::HashSet;

use rusqlite::named_params;
use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;
use zcash_address::ZcashAddress;
use zcash_protocol::PoolType;

use super::{pq_spending_keys, v_transactions_pq};
use crate::wallet::{encoding::pool_code, init::WalletMigrationError};

/// Gives post-quantum transparent outputs their own pool code.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x5cad24f1_8020_4796_940a_1e8c175cc5e4);

pub(super) const DEPENDENCIES: &[Uuid] = &[
    pq_spending_keys::MIGRATION_ID,
    v_transactions_pq::MIGRATION_ID,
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
        "Records post-quantum transparent outputs under their own pool code."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        recode_sent_pq_outputs(transaction)?;

        // SQLite resolves the views that read these views when it runs a query, so those
        // views need no change.
        transaction.execute_batch(
            "DROP VIEW v_transactions;
            DROP VIEW v_received_output_spends;
            DROP VIEW v_received_outputs;",
        )?;
        transaction.execute_batch(RECEIVED_OUTPUTS_VIEW)?;
        transaction.execute_batch(RECEIVED_OUTPUT_SPENDS_VIEW)?;
        transaction.execute_batch(TRANSACTIONS_VIEW)?;

        Ok(())
    }

    fn down(&self, _transaction: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

/// Changes the stored pool of each sent post-quantum transparent output from the legacy
/// transparent code to the post-quantum transparent code.
///
/// The wallet records the recipient address of every transparent output that it sends. A
/// sent transparent output pays a post-quantum receiver if and only if its recipient is a
/// unified address that holds a post-quantum P2SH receiver: [ZIP 273] forbids a P2PKH or P2SH
/// receiver beside a post-quantum P2SH receiver.
///
/// - Preconditions: None.
/// - Inputs: `transaction` is the migration's database transaction.
/// - Outputs: `Ok(())`, or [`WalletMigrationError::CorruptedData`] if the recipient address
///   of a sent transparent output cannot be parsed.
/// - Side effects: Updates `sent_notes.output_pool` in `transaction`. The caller commits or
///   rolls back all of the updates together.
///
/// [ZIP 273]: https://zips.z.cash/zip-0273
fn recode_sent_pq_outputs(transaction: &rusqlite::Transaction) -> Result<(), WalletMigrationError> {
    let legacy_code = pool_code(PoolType::LEGACY_TRANSPARENT);
    let pq_code = pool_code(PoolType::ZIP273_TRANSPARENT);

    let mut stmt = transaction.prepare(
        "SELECT id, to_address FROM sent_notes
         WHERE output_pool = :legacy AND to_address IS NOT NULL
         ORDER BY id",
    )?;
    let sent_outputs = stmt
        .query_map(named_params![":legacy": legacy_code], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    for (id, encoded_address) in sent_outputs {
        let address = ZcashAddress::try_from_encoded(&encoded_address).map_err(|e| {
            WalletMigrationError::CorruptedData(format!(
                "The recipient address of sent output {id} cannot be parsed: {e}"
            ))
        })?;
        if address.can_receive_as(PoolType::ZIP273_TRANSPARENT) {
            transaction.execute(
                "UPDATE sent_notes SET output_pool = :pq WHERE id = :id",
                named_params![":pq": pq_code, ":id": id],
            )?;
        }
    }

    Ok(())
}

/// `v_received_outputs`, which reports pool code `5` for a post-quantum coin.
const RECEIVED_OUTPUTS_VIEW: &str = "
CREATE VIEW v_received_outputs AS
    SELECT
        sapling_received_notes.id AS id_within_pool_table,
        sapling_received_notes.transaction_id,
        2 AS pool,
        sapling_received_notes.output_index,
        account_id,
        sapling_received_notes.value,
        is_change,
        sapling_received_notes.memo,
        sent_notes.id AS sent_note_id,
        sapling_received_notes.address_id
    FROM sapling_received_notes
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (sapling_received_notes.transaction_id, 2, sapling_received_notes.output_index)
UNION
    SELECT
        orchard_received_notes.id AS id_within_pool_table,
        orchard_received_notes.transaction_id,
        3 AS pool,
        orchard_received_notes.action_index AS output_index,
        account_id,
        orchard_received_notes.value,
        is_change,
        orchard_received_notes.memo,
        sent_notes.id AS sent_note_id,
        orchard_received_notes.address_id
    FROM orchard_received_notes
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (orchard_received_notes.transaction_id, 3, orchard_received_notes.action_index)
UNION
    SELECT
        ironwood_received_notes.id AS id_within_pool_table,
        ironwood_received_notes.transaction_id,
        4 AS pool,
        ironwood_received_notes.action_index AS output_index,
        account_id,
        ironwood_received_notes.value,
        is_change,
        ironwood_received_notes.memo,
        sent_notes.id AS sent_note_id,
        ironwood_received_notes.address_id
    FROM ironwood_received_notes
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (ironwood_received_notes.transaction_id, 4, ironwood_received_notes.action_index)
UNION
    -- A coin of coin kind 1 is a post-quantum coin, of pool 5. Any other coin is a legacy
    -- coin, of pool 0.
    SELECT
        u.id AS id_within_pool_table,
        u.transaction_id,
        CASE u.coin_kind WHEN 1 THEN 5 ELSE 0 END AS pool,
        u.output_index,
        u.account_id,
        u.value_zat AS value,
        0 AS is_change,
        NULL AS memo,
        sent_notes.id AS sent_note_id,
        u.address_id
    FROM transparent_received_outputs u
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (u.transaction_id, CASE u.coin_kind WHEN 1 THEN 5 ELSE 0 END, u.output_index)";

/// `v_received_output_spends`, which reports pool code `5` for a post-quantum coin.
const RECEIVED_OUTPUT_SPENDS_VIEW: &str = "
CREATE VIEW v_received_output_spends AS
SELECT
    2 AS pool,
    s.sapling_received_note_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM sapling_received_note_spends s
JOIN sapling_received_notes rn ON rn.id = s.sapling_received_note_id
UNION
SELECT
    3 AS pool,
    s.orchard_received_note_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM orchard_received_note_spends s
JOIN orchard_received_notes rn ON rn.id = s.orchard_received_note_id
UNION
SELECT
    4 AS pool,
    s.ironwood_received_note_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM ironwood_received_note_spends s
JOIN ironwood_received_notes rn ON rn.id = s.ironwood_received_note_id
UNION
-- A coin of coin kind 1 is a post-quantum coin, of pool 5. Any other coin is a legacy coin, of
-- pool 0.
SELECT
    CASE rn.coin_kind WHEN 1 THEN 5 ELSE 0 END AS pool,
    s.transparent_received_output_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM transparent_received_output_spends s
JOIN transparent_received_outputs rn ON rn.id = s.transparent_received_output_id";

/// `v_transactions`, which treats pool codes `0` and `5` alike as transparent.
const TRANSACTIONS_VIEW: &str = "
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
             WHEN ro.pool IN (0, 5)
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
             WHEN ro.pool NOT IN (0, 5)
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
                SUM(CASE WHEN notes_by_pool.pool IN (0, 5) THEN notes_by_pool.spent_note_count + notes_by_pool.received_note_count ELSE 0 END) = 0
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
GROUP BY notes.account_id, notes.transaction_id
";

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rand_chacha::ChaChaRng;
    use rusqlite::named_params;
    use schemerz_rusqlite::RusqliteMigration;
    use secrecy::Secret;
    use tempfile::NamedTempFile;
    use transparent::address::testing::arb_transparent_addr;
    use zcash_address::unified::{Zip273Receiver, testing::arb_zip273_receiver};
    use zcash_keys::{
        address::{Address, TransparentReceiver},
        keys::UnifiedSpendingKey,
    };
    use zcash_protocol::{PoolType, consensus::Network};

    use super::{MIGRATION_ID, Migration, WalletMigrationError};
    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        util::testing::FixedClock,
        wallet::{
            encoding::pool_code,
            init::{WalletMigrator, migrations::tests::test_migrate},
        },
    };

    /// The wallet type the tests operate on: a file-backed database with the deterministic
    /// clock and RNG the crate's other tests use.
    type TestWalletDb = WalletDb<rusqlite::Connection, Network, FixedClock, ChaChaRng>;

    /// The network the test wallets are built for. The migration does not consult consensus
    /// parameters.
    const NETWORK: Network = Network::TestNetwork;
    /// The seed the test wallets derive their single account from.
    const SEED_BYTE: u8 = 0xab;
    const SEED_LEN: usize = 32;

    /// Row ids for the single account and transaction that each test writes.
    const ACCOUNT_ROW_ID: i64 = 1;
    const TX_ROW_ID: i64 = 1;

    /// Identity columns for the seeded rows. The migration does not interpret them; they exist
    /// to satisfy the tables' constraints.
    const ACCOUNT_UUID: [u8; 16] = [1; 16];
    const SEED_FINGERPRINT: [u8; 32] = [SEED_BYTE; 32];
    const ZIP32_ACCOUNT_INDEX: i64 = 0;
    const BIRTHDAY_HEIGHT: i64 = 0;
    /// The `account_kind` discriminant for an account derived from a ZIP 32 seed.
    const ACCOUNT_KIND_DERIVED: i64 = 0;
    const HAS_SPEND_KEY: bool = true;
    const TXID: [u8; 32] = [7; 32];
    /// The value of each seeded sent output. The migration does not read it.
    const SENT_VALUE_ZATS: i64 = 100_000;

    /// Row ids and output indices of the seeded sent outputs.
    const PQ_SENT_ROW_ID: i64 = 1;
    const SECOND_SENT_ROW_ID: i64 = 2;

    /// A recipient address that no Zcash address encoding accepts.
    const UNPARSEABLE_ADDRESS: &str = "not-a-zcash-address";

    /// Each case builds a wallet database, so the property tests run few cases.
    const WALLET_DB_CASES: u32 = 8;

    /// Returns the encoding of a unified address that holds only the given post-quantum P2SH
    /// receiver.
    fn pq_address(receiver: Zip273Receiver) -> String {
        Address::from(TransparentReceiver::from(receiver)).encode(&NETWORK)
    }

    /// A wallet migrated to the state immediately preceding this migration, with one account
    /// and one transaction. This is the state an upgrading wallet is in.
    ///
    /// The temporary file is returned alongside the database because dropping it would delete
    /// the database out from under the test.
    fn wallet_before_migration() -> (NamedTempFile, TestWalletDb) {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data =
            WalletDb::for_path(data_file.path(), NETWORK, test_clock(), test_rng()).unwrap();

        WalletMigrator::new()
            .with_seed(Secret::new(vec![SEED_BYTE; SEED_LEN]))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, super::DEPENDENCIES)
            .unwrap();

        // The UFVK and UIVK must be real encoded values, as `verify_network_compatibility`
        // parses them when later migrations are applied.
        let seed_bytes = vec![SEED_BYTE; SEED_LEN];
        let usk = UnifiedSpendingKey::from_seed(&NETWORK, &seed_bytes, zip32::AccountId::ZERO)
            .expect("the test seed is a valid seed for account zero");
        let ufvk = usk.to_unified_full_viewing_key();
        db_data
            .conn
            .execute(
                "INSERT INTO accounts (id, uuid, account_kind, hd_seed_fingerprint,
                 hd_account_index, ufvk, uivk, has_spend_key, birthday_height)
                 VALUES (:id, :uuid, :account_kind, :seed_fingerprint,
                 :account_index, :ufvk, :uivk, :has_spend_key, :birthday_height)",
                named_params![
                    ":id": ACCOUNT_ROW_ID,
                    ":uuid": &ACCOUNT_UUID[..],
                    ":account_kind": ACCOUNT_KIND_DERIVED,
                    ":has_spend_key": HAS_SPEND_KEY,
                    ":seed_fingerprint": &SEED_FINGERPRINT[..],
                    ":account_index": ZIP32_ACCOUNT_INDEX,
                    ":ufvk": ufvk.encode(&NETWORK).unwrap(),
                    ":uivk": ufvk.to_unified_incoming_viewing_key().unwrap().encode(&NETWORK).unwrap(),
                    ":birthday_height": BIRTHDAY_HEIGHT,
                ],
            )
            .unwrap();
        db_data
            .conn
            .execute(
                "INSERT INTO transactions (id_tx, txid, min_observed_height)
                 VALUES (:id_tx, :txid, :birthday_height)",
                named_params![
                    ":id_tx": TX_ROW_ID,
                    ":txid": &TXID[..],
                    ":birthday_height": BIRTHDAY_HEIGHT,
                ],
            )
            .unwrap();

        (data_file, db_data)
    }

    /// Writes a sent output with the given row id, recipient address and pool. The row id is
    /// also the output index.
    fn seed_sent_output(db_data: &TestWalletDb, id: i64, to_address: &str, pool: PoolType) {
        db_data
            .conn
            .execute(
                "INSERT INTO sent_notes (id, transaction_id, output_pool, output_index,
                 from_account_id, to_address, value)
                 VALUES (:id, :tx, :pool, :id, :account_id, :to_address, :value)",
                named_params![
                    ":id": id,
                    ":tx": TX_ROW_ID,
                    ":pool": pool_code(pool),
                    ":account_id": ACCOUNT_ROW_ID,
                    ":to_address": to_address,
                    ":value": SENT_VALUE_ZATS,
                ],
            )
            .unwrap();
    }

    /// Returns the stored pool code of the sent output with the given row id.
    fn sent_output_pool_code(conn: &rusqlite::Connection, id: i64) -> i64 {
        conn.query_row(
            "SELECT output_pool FROM sent_notes WHERE id = :id",
            named_params![":id": id],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// Applies this migration to a wallet already carrying seeded data.
    fn apply_migration(db_data: &mut TestWalletDb) {
        WalletMigrator::new()
            .with_seed(Secret::new(vec![SEED_BYTE; SEED_LEN]))
            .ignore_seed_relevance()
            .init_or_migrate_to(db_data, &[MIGRATION_ID])
            .unwrap();
    }

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(WALLET_DB_CASES))]

        #[test]
        fn a_sent_output_to_a_pq_receiver_moves_to_the_pq_pool_and_a_legacy_one_stays(
            pq_receiver in arb_zip273_receiver(),
            legacy_address in arb_transparent_addr(),
        ) {
            let (_data_file, mut db_data) = wallet_before_migration();
            let legacy_encoding = Address::Transparent(legacy_address).encode(&NETWORK);
            seed_sent_output(
                &db_data,
                PQ_SENT_ROW_ID,
                &pq_address(pq_receiver),
                PoolType::LEGACY_TRANSPARENT,
            );
            seed_sent_output(
                &db_data,
                SECOND_SENT_ROW_ID,
                &legacy_encoding,
                PoolType::LEGACY_TRANSPARENT,
            );

            apply_migration(&mut db_data);

            let pq_row_code = sent_output_pool_code(&db_data.conn, PQ_SENT_ROW_ID);
            let legacy_row_code = sent_output_pool_code(&db_data.conn, SECOND_SENT_ROW_ID);
            prop_assert_eq!(pq_row_code, pool_code(PoolType::ZIP273_TRANSPARENT));
            prop_assert_eq!(legacy_row_code, pool_code(PoolType::LEGACY_TRANSPARENT));
        }

        #[test]
        fn a_failed_migration_leaves_every_sent_output_in_its_pool(
            pq_receiver in arb_zip273_receiver(),
        ) {
            let (_data_file, mut db_data) = wallet_before_migration();
            // The migration visits the rows in id order, so it recodes the post-quantum
            // output before it fails on the unparseable address.
            seed_sent_output(
                &db_data,
                PQ_SENT_ROW_ID,
                &pq_address(pq_receiver),
                PoolType::LEGACY_TRANSPARENT,
            );
            seed_sent_output(
                &db_data,
                SECOND_SENT_ROW_ID,
                UNPARSEABLE_ADDRESS,
                PoolType::LEGACY_TRANSPARENT,
            );

            let result = (|| {
                let transaction = db_data.conn.transaction()?;
                Migration.up(&transaction)?;
                transaction.commit()?;
                Ok::<_, WalletMigrationError>(())
            })();

            let pq_row_code = sent_output_pool_code(&db_data.conn, PQ_SENT_ROW_ID);
            prop_assert!(matches!(result, Err(WalletMigrationError::CorruptedData(_))));
            prop_assert_eq!(pq_row_code, pool_code(PoolType::LEGACY_TRANSPARENT));
        }
    }
}
