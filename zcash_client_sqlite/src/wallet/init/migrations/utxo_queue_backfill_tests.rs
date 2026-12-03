use transparent::bundle::{OutPoint, TxOut};
use zcash_client_backend::{
    data_api::{
        Account as _, TransactionDataRequest, WalletRead, WalletWrite,
        testing::{TestBuilder, TestState},
    },
    wallet::WalletTransparentOutput,
};
use zcash_keys::{
    address::TransparentReceiver,
    keys::{UnifiedAddressRequest, transparent::TransparentKeyScope},
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{TxId, local_consensus::LocalNetwork, value::Zatoshis};

use crate::{
    AccountUuid, GapLimits,
    testing::db::{TestDb, TestDbFactory},
    wallet::{
        init::WalletMigrator,
        transparent::{GapAdvance, put_transparent_output},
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
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let account = st.test_account().unwrap();
    let account_id = account.id();
    let mined_at = account.birthday().height() + 100;
    let address = *st
        .wallet()
        .get_last_generated_address_matching(account_id, UnifiedAddressRequest::AllAvailableKeys)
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
