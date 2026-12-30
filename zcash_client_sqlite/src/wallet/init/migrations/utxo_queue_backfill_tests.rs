use rusqlite::named_params;
use transparent::{
    address::Script,
    bundle::{OutPoint, TxIn, TxOut},
};
use zcash_client_backend::{
    data_api::{
        TransactionDataRequest, WalletRead, WalletWrite,
        testing::{TestBuilder, TestState},
    },
    wallet::WalletTransparentOutput,
};
use zcash_keys::{
    address::TransparentReceiver,
    keys::{UnifiedAddressRequest, transparent::TransparentKeyScope},
};
use zcash_primitives::transaction::{Authorized, TransactionData, TxVersion};
use zcash_protocol::{
    TxId, consensus::BranchId, local_consensus::LocalNetwork, value::Zatoshis, zip315::Epoch,
};

use crate::{
    AccountUuid, GapLimits, TxRef,
    testing::db::{TestDb, TestDbFactory},
    wallet::{
        TxQueryType,
        init::{WalletMigrator, migrations::tests::add_seed_account_without_pq_receivers},
        queue_tx_retrieval, queue_tx_status,
        transparent::{
            GapAdvance, mark_transparent_utxo_spent, put_transparent_output,
            queue_transparent_spend_detection,
        },
    },
};

#[cfg(not(feature = "spend-index"))]
use zcash_client_backend::data_api::{OutputStatusFilter, TransactionStatusFilter};

/// A wallet with a received output but neither its creating transaction's data nor queue entries.
fn utxo_only_wallet() -> (
    TestState<(), TestDb, LocalNetwork>,
    WalletTransparentOutput<AccountUuid>,
) {
    let mut st = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::for_migrations(vec![
            super::zip48_account_descriptors::MIGRATION_ID,
        ]))
        .build();
    let (account_id, birthday) = add_seed_account_without_pq_receivers(st.wallet_mut());
    let mined_at = birthday.height() + 100;
    let address = *st
        .wallet()
        .get_last_generated_address_matching(
            account_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();
    let tip = mined_at + 10;
    st.wallet_mut().update_chain_tip(tip).unwrap();
    let output = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        TxOut::new(Zatoshis::const_from_u64(100_000), address.script().into()),
        Some(mined_at),
        Some(account_id),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    let params = *st.network();
    {
        let tx = st.wallet_mut().db_mut().conn.transaction().unwrap();
        put_transparent_output(
            &tx,
            &params,
            &GapLimits::default(),
            &output,
            tip + 1,
            true,
            GapAdvance::Immediate,
        )
        .unwrap();
        tx.commit().unwrap();
    }
    for table in ["tx_retrieval_queue", "transparent_spend_search_queue"] {
        let count: u32 = st
            .wallet()
            .conn()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0, "the fixture has no entries in {table}");
    }
    (st, output)
}

#[test]
fn upgrade_queues_missing_utxo_enhancement_once() {
    let (mut st, output) = utxo_only_wallet();
    WalletMigrator::new()
        .init_or_migrate(st.wallet_mut().db_mut())
        .unwrap();
    let expected = TransactionDataRequest::Enhancement(TxId::from_bytes(*output.outpoint().hash()));
    assert!(
        st.wallet()
            .transaction_data_requests()
            .unwrap()
            .contains(&expected),
        "upgrade must request the existing output's creating transaction",
    );

    // Completed requests must not be recreated when an up-to-date wallet opens again.
    st.wallet()
        .conn()
        .execute_batch(
            "DELETE FROM tx_retrieval_queue; DELETE FROM transparent_spend_search_queue;",
        )
        .unwrap();
    WalletMigrator::new()
        .init_or_migrate(st.wallet_mut().db_mut())
        .unwrap();
    for table in ["tx_retrieval_queue", "transparent_spend_search_queue"] {
        let count: u32 = st
            .wallet()
            .conn()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            count, 0,
            "opening an up-to-date wallet must not refill {table}"
        );
    }
}

#[test]
fn upgrade_queues_missing_utxo_spend_detection() {
    let (mut st, output) = utxo_only_wallet();
    let observed_at = st.wallet().chain_height().unwrap().unwrap();
    WalletMigrator::new()
        .init_or_migrate(st.wallet_mut().db_mut())
        .unwrap();
    let tip = observed_at + 1;
    st.wallet_mut().update_chain_tip(tip).unwrap();

    #[cfg(feature = "spend-index")]
    let expected = TransactionDataRequest::GetSpendingTx(output.outpoint().clone());
    #[cfg(not(feature = "spend-index"))]
    let expected = TransactionDataRequest::transactions_involving_address(
        *output.recipient_address(),
        observed_at + 1,
        Some(tip + 1),
        None,
        TransactionStatusFilter::Mined,
        OutputStatusFilter::All,
    );
    assert!(
        st.wallet()
            .transaction_data_requests()
            .unwrap()
            .contains(&expected),
        "upgrade must watch the existing output without another UTXO-set result",
    );
}

#[test]
fn utxo_queue_backfill_preserves_requests_and_skips_known_data_and_spends() {
    let (mut st, output) = utxo_only_wallet();
    let params = *st.network();
    let observation_height = st.wallet().chain_height().unwrap().unwrap() + 1;
    let spending_outpoint = OutPoint::new(*output.outpoint().hash(), 2);
    let spending_tx = TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(transparent::bundle::Bundle::from_parts(
            vec![TxIn::from_parts(
                spending_outpoint.clone(),
                Script::default(),
                0,
            )],
            vec![output.txout().clone()],
            vec![],
            vec![],
            transparent::bundle::Authorized,
        )),
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut raw = vec![];
    spending_tx.write(&mut raw).unwrap();
    let spending_tx_ref;
    {
        let conn = st.wallet_mut().db_mut().conn.transaction().unwrap();
        // Multiple outputs of the same transaction need only one enhancement request.
        for index in [0, 2] {
            let additional = WalletTransparentOutput::from_parts(
                OutPoint::new(*output.outpoint().hash(), index),
                output.txout().clone(),
                output.mined_height(),
                output.recipient_account().copied(),
                output.recipient_key_scope(),
                None,
            )
            .unwrap();
            put_transparent_output(
                &conn,
                &params,
                &GapLimits::default(),
                &additional,
                observation_height,
                true,
                GapAdvance::Immediate,
            )
            .unwrap();
        }
        spending_tx_ref = conn
            .query_row(
                "INSERT INTO transactions (txid, raw, min_observed_height)
                 VALUES (:txid, :raw, :height) RETURNING id_tx",
                named_params![
                    ":txid": spending_tx.txid().as_ref(),
                    ":raw": raw,
                    ":height": u32::from(observation_height),
                ],
                |row| row.get(0).map(TxRef),
            )
            .unwrap();
        let known_output = WalletTransparentOutput::from_parts(
            OutPoint::new(spending_tx.txid().into(), 0),
            output.txout().clone(),
            output.mined_height(),
            output.recipient_account().copied(),
            output.recipient_key_scope(),
            None,
        )
        .unwrap();
        put_transparent_output(
            &conn,
            &params,
            &GapLimits::default(),
            &known_output,
            observation_height,
            true,
            GapAdvance::Immediate,
        )
        .unwrap();
        assert!(mark_transparent_utxo_spent(&conn, spending_tx_ref, &spending_outpoint).unwrap());

        let creating_txid = TxId::from_bytes(*output.outpoint().hash());
        queue_tx_retrieval(&conn, std::iter::once(creating_txid), Some(spending_tx_ref)).unwrap();
        queue_tx_status(&conn, creating_txid).unwrap();
        let creating_tx_ref = conn
            .query_row(
                "SELECT id_tx FROM transactions WHERE txid = :txid",
                named_params![":txid": creating_txid.as_ref()],
                |row| row.get(0).map(TxRef),
            )
            .unwrap();
        queue_transparent_spend_detection(
            &conn,
            &params,
            output.recipient(),
            creating_tx_ref,
            output.outpoint().n(),
        )
        .unwrap();

        // A transaction with no received transparent outputs does not need this repair.
        conn.execute(
            "INSERT INTO transactions (txid, min_observed_height) VALUES (:txid, :height)",
            named_params![
                ":txid": &[0x81u8; 32],
                ":height": u32::from(observation_height),
            ],
        )
        .unwrap();
        conn.commit().unwrap();
    }
    WalletMigrator::new()
        .init_or_migrate(st.wallet_mut().db_mut())
        .unwrap();

    let mut stmt = st
        .wallet()
        .conn()
        .prepare(
            "SELECT txid, query_type, dependent_transaction_id
             FROM tx_retrieval_queue ORDER BY query_type",
        )
        .unwrap();
    let requests = stmt
        .query_map([], |row| {
            Ok((
                TxId::from_bytes(row.get(0)?),
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let creating_txid = TxId::from_bytes(*output.outpoint().hash());
    assert_eq!(
        requests,
        vec![
            (creating_txid, TxQueryType::Status.code(), None),
            (
                creating_txid,
                TxQueryType::Enhancement.code(),
                Some(spending_tx_ref.0),
            ),
        ]
    );
    let mut stmt = st
        .wallet()
        .conn()
        .prepare(
            "SELECT t.txid, q.output_index
             FROM transparent_spend_search_queue q
             JOIN transactions t ON t.id_tx = q.transaction_id
             ORDER BY t.id_tx, q.output_index",
        )
        .unwrap();
    let outpoints = stmt
        .query_map([], |row| Ok(OutPoint::new(row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        outpoints,
        vec![
            OutPoint::new(*output.outpoint().hash(), 0),
            output.outpoint().clone(),
            OutPoint::new(spending_tx.txid().into(), 0),
        ]
    );
}

#[test]
fn utxo_queue_backfill_rolls_back_on_error() {
    let (mut st, output) = utxo_only_wallet();
    st.wallet()
        .conn()
        .execute_batch(
            "CREATE TEMP TRIGGER reject_spend_queue_backfill
             BEFORE INSERT ON transparent_spend_search_queue
             BEGIN SELECT RAISE(ABORT, 'spend queue unavailable'); END;",
        )
        .unwrap();
    assert!(
        WalletMigrator::new()
            .init_or_migrate(st.wallet_mut().db_mut())
            .is_err()
    );
    for table in ["tx_retrieval_queue", "transparent_spend_search_queue"] {
        let count: u32 = st
            .wallet()
            .conn()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            count, 0,
            "failed migration must not leave entries in {table}"
        );
    }
    st.wallet()
        .conn()
        .execute_batch("DROP TRIGGER reject_spend_queue_backfill;")
        .unwrap();
    WalletMigrator::new()
        .init_or_migrate(st.wallet_mut().db_mut())
        .unwrap();
    assert!(st.wallet().transaction_data_requests().unwrap().contains(
        &TransactionDataRequest::Enhancement(TxId::from_bytes(*output.outpoint().hash()))
    ));
    let count: u32 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM transparent_spend_search_queue",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "retry must complete both queue updates");
}
