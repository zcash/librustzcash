use proptest::prelude::*;
use zcash_client_backend::data_api::{
    Account, AccountBirthday, AccountPurpose, WalletRead, WalletWrite,
    chain::ChainState,
    scanning::ScanPriority,
    testing::{AddressType, TestBuilder},
    wallet::ConfirmationsPolicy,
};
use zcash_keys::{address::Address, keys::testing::arb_unified_spending_key};
use zcash_primitives::block::testing::arb_block_hash;
use zcash_protocol::{consensus::Network, value::Zatoshis};

use crate::{
    WalletDb,
    error::SqliteClientError,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory, test_clock, test_rng},
    },
};

use super::priority_code;

// Each case migrates a fresh wallet database.
const DATABASE_CASES: u32 = 4;
const NAME: &str = "discovery";

proptest! {
    #![proptest_config(ProptestConfig::with_cases(DATABASE_CASES))]

    #[test]
    fn discovery_end_rolls_back_invalid_import_and_preserves_shared_work(
        source in arb_unified_spending_key(Network::TestNetwork),
        other in arb_unified_spending_key(Network::TestNetwork),
        hash in arb_block_hash(),
    ) {
        let mut st = TestBuilder::new().with_data_store_factory(TestDbFactory::default()).build();
        let first = st.sapling_activation_height() + 1;
        let prior = first - 1;
        let tip = first + 1;
        let birthday = AccountBirthday::from_parts(ChainState::empty(prior, hash), None);
        let key = source.to_unified_full_viewing_key();
        let wallet = st.wallet_mut();
        wallet.update_chain_tip(tip).unwrap();
        let exp_original = wallet.suggest_scan_ranges().unwrap();
        let import = |wallet: &mut TestDb, end| {
            wallet.db_mut().transactionally(|tx| {
                let account = tx.import_account_ufvk(NAME, &key, &birthday, AccountPurpose::ViewOnly, None)?;
                let id = account.id();
                tx.set_account_discovery_end(id, Some(end))?;
                Ok::<_, SqliteClientError>(id)
            })
        };
        let err = import(wallet, prior).unwrap_err();
        assert_matches!(err, SqliteClientError::InvalidDiscoveryEnd { .. });
        prop_assert!(wallet.get_account_ids().unwrap().is_empty());
        prop_assert_eq!(wallet.suggest_scan_ranges().unwrap(), exp_original);

        let id = import(wallet, first).unwrap();
        let db = wallet.db_mut();
        let bounded = db.suggest_scan_ranges().unwrap();
        let exp_one_block = first..tip;
        prop_assert_eq!(bounded.len(), 1);
        prop_assert_eq!(bounded[0].block_range(), &exp_one_block);

        let other_key = other.to_unified_full_viewing_key();
        db.import_account_ufvk(NAME, &other_key, &birthday, AccountPurpose::ViewOnly, None).unwrap();
        let shared = db.suggest_scan_ranges().unwrap();
        prop_assert!(shared.iter().any(|r| r.block_range().contains(&tip)));
        let err = db.transactionally(|tx| tx.set_account_discovery_end(id, Some(first))).unwrap_err();
        assert_matches!(err, SqliteClientError::DiscoveryRequiresIsolatedAccount);
    }

    #[test]
    fn discovery_end_survives_reopen_and_defers_later_spends(
        source in arb_unified_spending_key(Network::TestNetwork),
        recipient in arb_unified_spending_key(Network::TestNetwork),
        hash in arb_block_hash(),
    ) {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::file_backed())
            .with_block_cache(BlockCache::new())
            .build();
        let key = source.to_unified_full_viewing_key();
        let fvk = key.sapling().unwrap();
        const DEPOSIT: Zatoshis = Zatoshis::const_from_u64(100_000);
        const PAYMENT: Zatoshis = Zatoshis::const_from_u64(40_000);
        let (first, _, nf) = st.generate_next_block(fvk, AddressType::DefaultExternal, DEPOSIT);
        let (last, _, _) = st.generate_next_block(fvk, AddressType::DefaultExternal, DEPOSIT);
        let to = Address::Sapling(Box::new(recipient.sapling().unwrap().default_address().1));
        let (later, _) = st.generate_next_block_spending(fvk, (nf, DEPOSIT), to, PAYMENT);
        let (tip, _, _) = st.generate_next_block(fvk, AddressType::DefaultExternal, DEPOSIT);
        let birthday = AccountBirthday::from_parts(ChainState::empty(first - 1, hash), None);
        let id = st.wallet_mut().db_mut().transactionally(|tx| {
            let account = tx.import_account_ufvk(NAME, &key, &birthday, AccountPurpose::Spending { derivation: None }, None)?;
            let id = account.id();
            tx.set_account_discovery_end(id, Some(last))?;
            Ok::<_, SqliteClientError>(id)
        }).unwrap();
        st.wallet_mut().update_chain_tip(later).unwrap();
        let queued = st.wallet().suggest_scan_ranges().unwrap();
        let exp_window = first..later;
        prop_assert_eq!(queued.len(), 1);
        prop_assert_eq!(queued[0].block_range(), &exp_window);
        st.scan_cached_blocks(first, queued[0].len());
        let path = st.wallet().data_file_path();
        let reopened = WalletDb::for_path(path, *st.network(), test_clock(), test_rng()).unwrap();
        *st.wallet_mut().db_mut() = reopened;
        st.wallet_mut().update_chain_tip(tip).unwrap();
        prop_assert_eq!(st.wallet().db().account_discovery_end(id).unwrap(), Some(last));
        prop_assert_eq!(st.wallet().chain_height().unwrap(), Some(tip));
        let pending = st.wallet().suggest_scan_ranges().unwrap();
        prop_assert!(pending.is_empty());
        let exp_discovered = (DEPOSIT + DEPOSIT).unwrap();
        prop_assert_eq!(st.get_total_balance(id), exp_discovered);
        prop_assert!(!st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap().is_synced());
        prop_assert_eq!(st.get_spendable_balance(id, ConfirmationsPolicy::MIN), Zatoshis::ZERO);

        st.wallet_mut().db_mut().transactionally(|tx| tx.set_account_discovery_end(id, Some(later))).unwrap();
        let wider = st.wallet().suggest_scan_ranges().unwrap();
        prop_assert!(wider.iter().any(|r| r.block_range().contains(&later)));
        prop_assert!(!wider.iter().any(|r| r.block_range().contains(&tip)));
        st.wallet_mut().db_mut().transactionally(|tx| tx.set_account_discovery_end(id, None)).unwrap();
        let remaining = st.wallet().suggest_scan_ranges().unwrap();
        prop_assert!(remaining.iter().any(|r| r.block_range().contains(&tip)));
        let exp_remaining = later..(tip + 1);
        prop_assert_eq!(remaining.len(), 1);
        prop_assert_eq!(remaining[0].block_range(), &exp_remaining);
        st.scan_cached_blocks(later, remaining[0].len());
        let exp_reconciled = ((exp_discovered + DEPOSIT).unwrap() - PAYMENT).unwrap();
        prop_assert_eq!(st.get_total_balance(id), exp_reconciled);
        prop_assert!(st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap().is_synced());
    }

    #[test]
    fn discovery_end_defers_verify_lookahead_without_losing_priority(
        source in arb_unified_spending_key(Network::TestNetwork),
        hash in arb_block_hash(),
    ) {
        let mut st = TestBuilder::new().with_data_store_factory(TestDbFactory::default()).build();
        let first = st.sapling_activation_height();
        let tip = first + 1;
        let birthday = AccountBirthday::from_parts(ChainState::empty(first - 1, hash), None);
        let key = source.to_unified_full_viewing_key();
        let db = st.wallet_mut().db_mut();
        let id = db.import_account_ufvk(NAME, &key, &birthday, AccountPurpose::ViewOnly, None).unwrap().id();
        prop_assert_eq!(db.account_discovery_end(id).unwrap(), None);
        db.update_chain_tip(tip).unwrap();
        let verify = priority_code(&ScanPriority::Verify);
        st.wallet_mut().conn_mut().execute("UPDATE scan_queue SET priority = ?1", [verify]).unwrap();
        let exp_verify = st.wallet().suggest_scan_ranges().unwrap();
        prop_assert!(exp_verify.iter().any(|r| r.block_range().contains(&tip)));
        st.wallet_mut().db_mut().transactionally(|tx| tx.set_account_discovery_end(id, Some(first))).unwrap();
        let clipped = st.wallet().suggest_scan_ranges().unwrap();
        prop_assert_eq!(clipped.len(), 1);
        prop_assert_eq!(clipped[0].priority(), ScanPriority::Verify);
        let exp_inside = first..tip;
        prop_assert_eq!(clipped[0].block_range(), &exp_inside);
        st.wallet_mut().db_mut().transactionally(|tx| tx.set_account_discovery_end(id, None)).unwrap();
        prop_assert_eq!(st.wallet().suggest_scan_ranges().unwrap(), exp_verify);
    }

    #[test]
    fn discovery_end_limits_a_long_empty_search_without_reporting_full_sync(
        source in arb_unified_spending_key(Network::TestNetwork),
        hash in arb_block_hash(),
    ) {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .build();
        let (first, _) = st.generate_empty_block();
        let birthday = AccountBirthday::from_parts(ChainState::empty(first - 1, hash), None);
        let key = source.to_unified_full_viewing_key();
        let db = st.wallet_mut().db_mut();
        let id = db.import_account_ufvk(NAME, &key, &birthday, AccountPurpose::ViewOnly, None).unwrap().id();
        // Put the first block well outside the pruning window.
        const HISTORY: u32 = 100_000;
        let tip = first + (HISTORY - 1);
        db.update_chain_tip(tip).unwrap();
        let all = db.suggest_scan_ranges().unwrap();
        prop_assert_eq!(all.iter().map(|r| r.len()).sum::<usize>(), HISTORY as usize);
        db.transactionally(|tx| tx.set_account_discovery_end(id, Some(first))).unwrap();
        let bounded = db.suggest_scan_ranges().unwrap();
        prop_assert_eq!(bounded.len(), 1);
        prop_assert_eq!(bounded[0].len(), 1);
        st.scan_cached_blocks(first, bounded[0].len());
        st.wallet_mut().update_chain_tip(tip + 1).unwrap();
        prop_assert!(st.wallet().suggest_scan_ranges().unwrap().is_empty());
        // Empty blocks may yield no work estimate. Coverage is still authoritative.
        let snapshot = st.wallet().db().get_wallet_snapshot(ConfirmationsPolicy::MIN).unwrap().unwrap();
        prop_assert_eq!(snapshot.fully_scanned_height(), first);
        prop_assert_eq!(snapshot.chain_tip_height(), tip + 1);
        st.wallet_mut().db_mut().transactionally(|tx| tx.set_account_discovery_end(id, None)).unwrap();
        let deferred = st.wallet().suggest_scan_ranges().unwrap();
        prop_assert_eq!(deferred.iter().map(|r| r.len()).sum::<usize>(), HISTORY as usize);
    }
}
