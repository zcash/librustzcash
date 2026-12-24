//! The user sends everything that they have, post-quantum (PQ) and transparent coins included, to
//! an address that they paste.
//!
//! The `variations` of `send_max_to_pq` cover every selection of pools, every kind of address,
//! and the errors that a user can meet.

use core::convert::Infallible;

use prost::Message as _;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::prover::mock::{MockOutputProver, MockSpendProver};
use secrecy::{ExposeSecret as _, SecretVec};
use zcash_address::ZcashAddress;
use zcash_client_backend::{
    data_api::{
        MaxSpendMode, TransactionDataRequest, TransactionStatus, WalletRead as _, WalletWrite as _,
        wallet::{
            ConfirmationsPolicy, SpendingKeys, create_proposed_transactions,
            decrypt_and_store_transaction,
            input_selection::{LockedInputPolicy, PaymentReceiver, TransparentSpendPolicy},
            propose_send_max_transfer_with_transparent,
        },
    },
    fees::StandardFeeRule,
    proposal::MaxTransactionSize,
    proto::proposal::Proposal as EncodedProposal,
    wallet::OvkPolicy,
};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey, transparent::pq::SeedPqSigner};
use zcash_protocol::{ShieldedPool, local_consensus::LocalNetwork, value::Zatoshis};
use zip32::AccountId;

use crate::support::Wallet;

/// Returns the Unified Address that another wallet shows to its user.
fn address_of_another_wallet(network: &LocalNetwork) -> String {
    let usk = {
        let seed = [0x5A; 32];
        UnifiedSpendingKey::from_seed(network, &seed, AccountId::ZERO).unwrap()
    };
    let (address, _) = usk
        .to_unified_full_viewing_key()
        .default_address(UnifiedAddressRequest::AllAvailableKeys)
        .unwrap();
    address.encode(network)
}

/// The user sends the maximum of every pool to an address that they paste.
///
/// 1. Show the spendable balance of each pool.
/// 2. Read the address, propose the transaction, and show its amount and fee.
/// 3. Build the transaction once the user confirms, and broadcast it.
/// 4. Sync: scan the new blocks, and answer the requests that the wallet makes.
/// 5. Show the new balances.
///
/// The calls are the same for every kind of address. A TEX address takes two transactions, so
/// the flow adds up the fees of every step, and broadcasts every transaction.
#[test]
fn send_max_of_every_pool_to_an_address() {
    let mut wallet = Wallet::with_every_pool_funded();
    let (network, account) = (wallet.network, wallet.account);
    let confirmations = ConfirmationsPolicy::MIN;
    let pasted = address_of_another_wallet(&network);

    // 1. The balances. Coinbase funds, which this flow cannot send, have a balance of their own:
    //    `unshielded_coinbase_balance`.
    let balance = {
        let summary = wallet.st.wallet().get_wallet_summary(confirmations);
        let summary = summary.unwrap().expect("the wallet has scanned blocks");
        summary.account_balances()[&account]
    };
    let spendable = [
        balance.unshielded_regular_balance().spendable_value(),
        balance.sapling_balance().spendable_value(),
        balance.orchard_balance().spendable_value(),
        balance.ironwood_balance().spendable_value(),
        balance.pq_balance().spendable_value(),
    ];

    // 2. The proposal. `Preferred` accepts every kind of address, and pays the Orchard receiver of
    //    this one. If the only shielded receiver is a Sapling one, the proposal fails with
    //    `ProposalError::ShieldingPoolUnavailable`, since from NU8 only Sapling funds can go
    //    there: the application tells the user to paste another address.
    let proposal = {
        let recipient = ZcashAddress::try_from_encoded(&pasted).unwrap();
        let wallet_db = wallet.st.wallet_mut();
        let spend_pools = [
            ShieldedPool::Sapling,
            ShieldedPool::Orchard,
            ShieldedPool::Ironwood,
        ];
        // The legacy transparent coins and the PQ coins of the account.
        let transparent = TransparentSpendPolicy::any_account_receiver();
        let fee_rule = StandardFeeRule::Zip317;
        let payment_receiver = PaymentReceiver::Preferred;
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
    let fee = proposal
        .steps()
        .iter()
        .map(|step| step.balance().fee_required())
        .sum::<Option<Zatoshis>>()
        .unwrap();
    // The application holds the proposal as bytes until the user confirms.
    let encoded = EncodedProposal::from_standard_proposal(&proposal).encode_to_vec();

    // 3. The transactions. An application uses the Sapling provers of `zcash_proofs`.
    let txids = {
        // The signer derives the PQ keys of the account from the seed. Without it, the PQ coins
        // cannot be spent.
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
    };

    for txid in txids {
        // The application broadcasts the transactions that `get_transaction(txid)` returns, in
        // this order.
        let height = wallet.mine(txid);

        // 4. Scanning finds a transaction that has shielded inputs or outputs. The requests also
        //    cover one that has none, such as the second transaction to a TEX address.
        {
            let limit = 1;
            wallet.st.scan_cached_blocks(height, limit);
        }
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
        let mined_height = wallet.st.wallet().get_tx_height(txid).unwrap();
        assert_eq!(mined_height, Some(height));
    }

    // 5. The balances.
    let balance = {
        let summary = wallet.st.wallet().get_wallet_summary(confirmations);
        let summary = summary.unwrap().expect("the wallet has scanned blocks");
        summary.account_balances()[&account]
    };

    let exp_total = spendable.into_iter().sum::<Option<Zatoshis>>();
    assert_eq!(amount + fee, exp_total);
    assert_eq!(balance.total(), Zatoshis::ZERO);
}
