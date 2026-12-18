//! The user selects some of their pools, and sends the maximum of each to a post-quantum (PQ)
//! receiver: their own, or the one of another wallet.

mod variations;

use core::convert::Infallible;

use prost::Message as _;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::prover::mock::{MockOutputProver, MockSpendProver};
use secrecy::{ExposeSecret as _, SecretVec};
use zcash_address::{
    ZcashAddress,
    unified::{self, Encoding as _, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem},
};
use zcash_client_backend::{
    data_api::{
        MaxSpendMode, TransactionDataRequest, TransactionStatus, WalletRead as _, WalletWrite as _,
        wallet::{
            ConfirmationsPolicy, SpendingKeys, create_proposed_transactions,
            decrypt_and_store_transaction,
            input_selection::{LockedInputPolicy, PaymentReceiver, TransparentSpendPolicy},
            pq_transfer::{PqTransferAmount, PqTransferSources, propose_move_to_pq_receiver},
            propose_send_max_transfer_with_transparent,
        },
    },
    fees::StandardFeeRule,
    proposal::MaxTransactionSize,
    proto::proposal::Proposal as EncodedProposal,
    wallet::OvkPolicy,
};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::keys::transparent::pq::SeedPqSigner;
use zcash_protocol::{
    ShieldedPool, consensus::Parameters as _, local_consensus::LocalNetwork, value::Zatoshis,
};

use crate::support::{ORCHARD_FUNDS, SAPLING_FUNDS, TRANSPARENT_FUNDS, Wallet};

/// Returns the address of another wallet, which holds an Orchard and a post-quantum receiver.
fn external_address(network: &LocalNetwork, orchard: [u8; 43]) -> ZcashAddress {
    let pq = {
        let scheme = PqScheme::BONSAI;
        let script_hash = [0x5A; 32];
        PqP2shReceiver::from_parts(scheme, script_hash)
    };
    let items = vec![
        Uitem::Data(Receiver::Orchard(orchard)),
        Uitem::Data(Receiver::PqP2sh(pq)),
    ];
    let address = unified::Address::try_from_items(Revision::R2, items).unwrap();
    ZcashAddress::try_from_encoded(&address.encode(&network.network_type())).unwrap()
}

/// The user moves their transparent and Sapling funds to their own PQ receiver.
///
/// 1. Show the spendable balance of each pool.
/// 2. Propose the transaction from the pools that the user selects, and show its amount and fee.
/// 3. Build the transaction once the user confirms, and broadcast it.
/// 4. Sync: scan the new blocks, and answer the requests that the wallet makes.
/// 5. Show the new balances.
#[test]
fn move_selected_pools_to_own_pq_receiver() {
    let mut wallet = Wallet::new();
    let (network, account) = (wallet.network, wallet.account);
    let confirmations = ConfirmationsPolicy::MIN;

    // 1. The balances. Coinbase funds, which this flow cannot move, have a balance of their own:
    //    `unshielded_coinbase_balance`.
    let balance = {
        let summary = wallet.st.wallet().get_wallet_summary(confirmations);
        let summary = summary.unwrap().expect("the wallet has scanned blocks");
        summary.account_balances()[&account]
    };
    let transparent = balance.unshielded_regular_balance().spendable_value();
    let sapling = balance.sapling_balance().spendable_value();

    // 2. The proposal. A pool that the user does not select is `None`. Proposing does not change
    //    the wallet, so it can be repeated whenever the selection changes.
    let proposal = {
        let sources = {
            let max = PqTransferAmount::All(MaxSpendMode::MaxSpendable);
            let legacy_transparent = Some(max);
            let sapling = Some(max);
            let orchard = None;
            let ironwood = None;
            PqTransferSources::new(legacy_transparent, sapling, orchard, ironwood)
        };
        let wallet_db = wallet.st.wallet();
        let max_transaction_size = MaxTransactionSize::ZIP_273_DEFAULT;
        propose_move_to_pq_receiver(
            wallet_db,
            &network,
            account,
            sources,
            confirmations,
            max_transaction_size,
        )
        .unwrap()
    };
    let amount = proposal.payment_total().unwrap();
    let fee = proposal.steps().first().balance().fee_required();
    // The application holds the proposal as bytes until the user confirms.
    let encoded = EncodedProposal::from_standard_proposal(&proposal).encode_to_vec();

    // 3. The transaction. An application uses the Sapling provers of `zcash_proofs`.
    let txid = {
        let confirmed = EncodedProposal::decode(encoded.as_slice())
            .unwrap()
            .try_into_standard_proposal(&network, wallet.st.wallet())
            .unwrap();
        let usk = wallet.st.test_account().unwrap().usk().clone();
        let keys = SpendingKeys::from_unified_spending_key(usk);
        let wallet_db = wallet.st.wallet_mut();
        let params = &network;
        let clock = SystemClock;
        let mut rng = UnwrapErr(SysRng);
        let spend_prover = MockSpendProver;
        let output_prover = MockOutputProver;
        let ovk_policy = OvkPolicy::Sender;
        let expiry_height = None;
        create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
            wallet_db,
            params,
            &clock,
            &mut rng,
            &spend_prover,
            &output_prover,
            &keys,
            ovk_policy,
            &confirmed,
            expiry_height,
        )
        .unwrap()
        .head
    };
    // The application broadcasts the transaction that `get_transaction(txid)` returns.
    let height = wallet.mine(txid);

    // 4. Scanning finds this transaction, since it spends a Sapling note. See
    //    `send_pq_and_transparent_funds_to_another_pq_wallet` for the requests of the wallet.
    {
        let limit = 1;
        wallet.st.scan_cached_blocks(height, limit);
    }

    // 5. The balances.
    let balance = {
        let summary = wallet.st.wallet().get_wallet_summary(confirmations);
        let summary = summary.unwrap().expect("the wallet has scanned blocks");
        summary.account_balances()[&account]
    };

    assert_eq!((transparent, sapling), (TRANSPARENT_FUNDS, SAPLING_FUNDS));
    assert_eq!(amount + fee, transparent + sapling);
    assert_eq!(balance.unshielded_regular_balance().total(), Zatoshis::ZERO);
    assert_eq!(balance.sapling_balance().total(), Zatoshis::ZERO);
    assert_eq!(balance.orchard_balance().spendable_value(), ORCHARD_FUNDS);
    assert_eq!(balance.pq_balance().spendable_value(), amount);
}

/// The user first moves their transparent funds to their own PQ receiver, and later sends that
/// whole PQ balance, with the transparent funds received since, to another PQ wallet.
///
/// Beyond the steps of [`move_selected_pools_to_own_pq_receiver`], this flow:
///
/// - sends to an address that holds several receivers, and requests the PQ one. Without that
///   request, the payment would go to the Orchard receiver;
/// - spends PQ coins, which needs a signer for the PQ keys of the account;
/// - answers the requests of the wallet, without which a transaction that has no shielded inputs
///   and outputs stays pending.
#[test]
fn send_pq_and_transparent_funds_to_another_pq_wallet() {
    let mut wallet = Wallet::new();
    let (network, account) = (wallet.network, wallet.account);
    let confirmations = ConfirmationsPolicy::MIN;
    wallet.move_and_check(&[variations::Pool::Transparent]);
    wallet.receive_transparent(TRANSPARENT_FUNDS);
    let balance = {
        let summary = wallet.st.wallet().get_wallet_summary(confirmations);
        let summary = summary.unwrap().expect("the wallet has scanned blocks");
        summary.account_balances()[&account]
    };
    let transparent = balance.unshielded_regular_balance().spendable_value();
    let pq = balance.pq_balance().spendable_value();

    // The proposal. `spend_pools` names the shielded pools to spend, none here, and `transparent`
    // names the transparent and PQ coins. With `None`, only shielded pools are spent.
    let proposal = {
        let recipient = external_address(&network, wallet.orchard_receiver());
        let wallet_db = wallet.st.wallet_mut();
        let spend_pools: [ShieldedPool; 0] = [];
        let transparent = TransparentSpendPolicy::any_account_receiver();
        let fee_rule = StandardFeeRule::Zip317;
        let payment_receiver = PaymentReceiver::PqP2sh;
        let memo = None;
        let mode = MaxSpendMode::MaxSpendable;
        let locked_input_policy = LockedInputPolicy::Exclude;
        let max_transaction_size = MaxTransactionSize::ZIP_273_DEFAULT;
        let lock_inputs = None;
        propose_send_max_transfer_with_transparent::<_, _, _, Infallible>(
            wallet_db,
            &network,
            account,
            &spend_pools,
            Some(&transparent),
            &fee_rule,
            recipient,
            payment_receiver,
            memo,
            mode,
            confirmations,
            &locked_input_policy,
            max_transaction_size,
            lock_inputs,
        )
        .unwrap()
    };
    let amount = proposal.payment_total().unwrap();
    let fee = proposal.steps().first().balance().fee_required();
    let encoded = EncodedProposal::from_standard_proposal(&proposal).encode_to_vec();

    let txid = {
        // The keys. The signer derives the PQ keys of the account from the seed.
        let keys = {
            let seed = wallet.st.test_seed().unwrap().expose_secret().clone();
            let mut signer = SeedPqSigner::new(SecretVec::new(seed)).unwrap();
            let pq_keys = wallet.st.wallet().get_pq_spending_key_origins(account);
            for (public_key, origin) in pq_keys.unwrap() {
                signer.register(origin, public_key);
            }
            let usk = wallet.st.test_account().unwrap().usk().clone();
            SpendingKeys::from_unified_spending_key(usk).with_pq_signer(signer)
        };

        let confirmed = EncodedProposal::decode(encoded.as_slice())
            .unwrap()
            .try_into_standard_proposal(&network, wallet.st.wallet())
            .unwrap();
        let wallet_db = wallet.st.wallet_mut();
        let params = &network;
        let clock = SystemClock;
        let mut rng = UnwrapErr(SysRng);
        let spend_prover = MockSpendProver;
        let output_prover = MockOutputProver;
        let ovk_policy = OvkPolicy::Sender;
        let expiry_height = None;
        create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
            wallet_db,
            params,
            &clock,
            &mut rng,
            &spend_prover,
            &output_prover,
            &keys,
            ovk_policy,
            &confirmed,
            expiry_height,
        )
        .unwrap()
        .head
    };
    let height = wallet.mine(txid);

    // Sync. Scanning does not find a transaction without shielded inputs and outputs.
    {
        let limit = 1;
        wallet.st.scan_cached_blocks(height, limit);
    }
    let height_after_scan = wallet.st.wallet().get_tx_height(txid).unwrap();
    for request in wallet.st.wallet().transaction_data_requests().unwrap() {
        match request {
            // The application asks a light wallet server for the status of the transaction.
            TransactionDataRequest::GetStatus(requested) if requested == txid => {
                let status = TransactionStatus::Mined(height);
                let db = wallet.st.wallet_mut();
                db.set_transaction_status(txid, status).unwrap();
            }
            // The application downloads the transaction.
            TransactionDataRequest::Enhancement(requested) if requested == txid => {
                let tx = wallet.st.wallet().get_transaction(txid).unwrap().unwrap();
                let db = wallet.st.wallet_mut();
                let mined_height = Some(height);
                decrypt_and_store_transaction(&network, db, &tx, mined_height).unwrap();
            }
            // Other transactions, and the histories of addresses.
            _ => {}
        }
    }
    let height_after_sync = wallet.st.wallet().get_tx_height(txid).unwrap();
    let balance = {
        let summary = wallet.st.wallet().get_wallet_summary(confirmations);
        let summary = summary.unwrap().expect("the wallet has scanned blocks");
        summary.account_balances()[&account]
    };

    assert_eq!(amount + fee, transparent + pq);
    assert_eq!(height_after_scan, None);
    assert_eq!(height_after_sync, Some(height));
    assert_eq!(balance.unshielded_regular_balance().total(), Zatoshis::ZERO);
    assert_eq!(balance.pq_balance().total(), Zatoshis::ZERO);
    assert_eq!(balance.sapling_balance().spendable_value(), SAPLING_FUNDS);
}
