//! Every selection of pools, and the errors that a user can meet, for the flows of the parent
//! module. Helpers make the calls here; the parent module shows them in order.

use core::convert::Infallible;

use assert_matches::assert_matches;
use prost::Message;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::prover::mock::{MockOutputProver, MockSpendProver};
use secrecy::{ExposeSecret, SecretVec};
use zcash_address::{
    ToAddress as _, ZcashAddress,
    unified::{self, Encoding as _, PqP2shReceiver, PqScheme, Revision, Uitem},
};
use zcash_client_backend::{
    data_api::{
        MaxSpendMode, TransactionDataRequest, TransactionStatus, WalletRead, WalletWrite as _,
        error::Error,
        wallet::{
            ConfirmationsPolicy, ProposeSendMaxErrT, SpendingKeys, create_proposed_transactions,
            decrypt_and_store_transaction,
            input_selection::{LockedInputPolicy, PaymentReceiver, TransparentSpendPolicy},
            pq_transfer::{
                PqTransferAmount, PqTransferError, PqTransferSources, propose_move_to_pq_receiver,
                quote_move_to_pq_receiver,
            },
            propose_send_max_transfer_with_transparent,
        },
    },
    fees::StandardFeeRule,
    proposal::{MaxTransactionSize, ProposalError},
    proto::proposal::Proposal as EncodedProposal,
    wallet::OvkPolicy,
};
use zcash_client_sqlite::{ReceivedNoteId, testing::db::TestDb, util::SystemClock};
use zcash_keys::{
    address::Address,
    keys::transparent::pq::{PqKeyIndex, SeedPqSigner},
};
use zcash_primitives::transaction::TxId;
use zcash_protocol::{
    PoolType, ShieldedPool, consensus::Parameters as _, local_consensus::LocalNetwork,
    value::Zatoshis,
};

use crate::support::{IRONWOOD_FUNDS, ORCHARD_FUNDS, SAPLING_FUNDS, TRANSPARENT_FUNDS, Wallet};

type Proposal = zcash_client_backend::proposal::Proposal<StandardFeeRule, ReceivedNoteId>;

/// The public key hash of a legacy address of another wallet.
const EXTERNAL_PUBKEY_HASH: [u8; 20] = [7; 20];

/// The public key hash of a TEX address of another wallet.
const EXTERNAL_TEX_DATA: [u8; 20] = [8; 20];

/// The pools that a wallet shows, in the order of its balances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Pool {
    Transparent,
    Sapling,
    Orchard,
    Ironwood,
    Pq,
}

impl Pool {
    const ALL: [Pool; 5] = [
        Pool::Transparent,
        Pool::Sapling,
        Pool::Orchard,
        Pool::Ironwood,
        Pool::Pq,
    ];

    /// The pools that can be moved to the post-quantum receiver of the account.
    const MOVABLE: [Pool; 4] = [
        Pool::Transparent,
        Pool::Sapling,
        Pool::Orchard,
        Pool::Ironwood,
    ];

    fn shielded(self) -> Option<ShieldedPool> {
        match self {
            Pool::Sapling => Some(ShieldedPool::Sapling),
            Pool::Orchard => Some(ShieldedPool::Orchard),
            Pool::Ironwood => Some(ShieldedPool::Ironwood),
            Pool::Transparent | Pool::Pq => None,
        }
    }
}

/// Returns every non-empty selection of `pools`.
fn selections(pools: &[Pool]) -> Vec<Vec<Pool>> {
    (1..1usize << pools.len())
        .map(|mask| {
            pools
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, pool)| *pool)
                .collect()
        })
        .collect()
}

/// The spendable balance of each pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Balances([Zatoshis; 5]);

impl Balances {
    fn of(&self, pool: Pool) -> Zatoshis {
        self.0[pool as usize]
    }

    fn total(&self, pools: &[Pool]) -> Zatoshis {
        pools
            .iter()
            .map(|pool| self.of(*pool))
            .sum::<Option<Zatoshis>>()
            .unwrap()
    }

    /// Returns these balances with `pools` emptied and `received` added to the PQ balance.
    fn after_moving(&self, pools: &[Pool], received: Zatoshis) -> Self {
        let mut balances = *self;
        for pool in pools {
            balances.0[*pool as usize] = Zatoshis::ZERO;
        }
        let pq = &mut balances.0[Pool::Pq as usize];
        *pq = (*pq + received).unwrap();
        balances
    }
}

impl Wallet {
    /// The spendable balance of each pool.
    fn balances(&self, policy: ConfirmationsPolicy) -> Balances {
        let summary = self
            .st
            .wallet()
            .get_wallet_summary(policy)
            .unwrap()
            .unwrap();
        let balance = &summary.account_balances()[&self.account];
        Balances([
            balance.unshielded_regular_balance().spendable_value(),
            balance.sapling_balance().spendable_value(),
            balance.orchard_balance().spendable_value(),
            balance.ironwood_balance().spendable_value(),
            balance.pq_balance().spendable_value(),
        ])
    }

    fn sources(selected: &[Pool], mode: MaxSpendMode) -> PqTransferSources {
        let max = |pool| {
            selected
                .contains(&pool)
                .then_some(PqTransferAmount::All(mode))
        };
        let legacy_transparent = max(Pool::Transparent);
        let sapling = max(Pool::Sapling);
        let orchard = max(Pool::Orchard);
        let ironwood = max(Pool::Ironwood);
        PqTransferSources::new(legacy_transparent, sapling, orchard, ironwood)
    }

    /// Proposes to move the maximum of the selected pools to the account's own PQ receiver.
    fn propose_move(
        &self,
        selected: &[Pool],
        mode: MaxSpendMode,
        policy: ConfirmationsPolicy,
    ) -> Result<Proposal, PqTransferError<TestDb>> {
        let wallet_db = self.st.wallet();
        let sources = Self::sources(selected, mode);
        let max_transaction_size = MaxTransactionSize::ZIP_273_DEFAULT;
        propose_move_to_pq_receiver(
            wallet_db,
            &self.network,
            self.account,
            sources,
            policy,
            max_transaction_size,
        )
    }

    /// Proposes to send the maximum of the selected pools to the given receiver of `recipient`.
    fn propose_send(
        &mut self,
        selected: &[Pool],
        recipient: &ZcashAddress,
        receiver: PaymentReceiver,
    ) -> Result<Proposal, ProposeSendMaxErrT<TestDb, Infallible, StandardFeeRule>> {
        let spend_pools = selected
            .iter()
            .filter_map(|pool| pool.shielded())
            .collect::<Vec<_>>();
        let transparent = match (
            selected.contains(&Pool::Transparent),
            selected.contains(&Pool::Pq),
        ) {
            (true, true) => Some(TransparentSpendPolicy::any_account_receiver()),
            (true, false) => Some(TransparentSpendPolicy::any_account_addr()),
            (false, true) => Some(TransparentSpendPolicy::any_account_pq_receiver()),
            (false, false) => None,
        };
        let wallet_db = self.st.wallet_mut();
        let transparent = transparent.as_ref();
        let fee_rule = StandardFeeRule::Zip317;
        let recipient = recipient.clone();
        let memo = None;
        let mode = MaxSpendMode::MaxSpendable;
        let confirmations_policy = ConfirmationsPolicy::MIN;
        let locked_input_policy = LockedInputPolicy::Exclude;
        let max_transaction_size = MaxTransactionSize::ZIP_273_DEFAULT;
        let lock_inputs = None;
        propose_send_max_transfer_with_transparent(
            wallet_db,
            &self.network,
            self.account,
            &spend_pools,
            transparent,
            &fee_rule,
            recipient,
            receiver,
            memo,
            mode,
            confirmations_policy,
            &locked_input_policy,
            max_transaction_size,
            lock_inputs,
        )
    }

    /// Returns the address of the account that holds its Orchard and its PQ receiver.
    fn own_address(&self) -> ZcashAddress {
        let pq = self
            .st
            .wallet()
            .get_pq_receiver_for_index(self.account, PqKeyIndex::ZERO)
            .unwrap()
            .unwrap();
        let receivers = vec![
            unified::Receiver::Orchard(self.orchard_receiver()),
            unified::Receiver::PqP2sh(pq),
        ];
        unified_address(&self.network, receivers)
    }

    /// A wallet with funds in all five pools.
    pub(crate) fn with_every_pool_funded() -> Self {
        let mut wallet = Self::new();
        wallet.move_and_check(&[Pool::Transparent]);
        wallet.receive_transparent(TRANSPARENT_FUNDS);
        let balances = wallet.balances(ConfirmationsPolicy::MIN);
        for pool in Pool::ALL {
            assert!(balances.of(pool).is_positive(), "{pool:?}");
        }
        wallet
    }

    /// Builds the proposal that the user confirms, as an SDK does: from its encoding, and with a
    /// signer for the PQ keys of the account.
    fn confirm(&mut self, proposal: &Proposal) -> TxId {
        let txids = {
            let decoded = {
                let encoded = EncodedProposal::from_standard_proposal(proposal).encode_to_vec();
                EncodedProposal::decode(encoded.as_slice())
                    .unwrap()
                    .try_into_standard_proposal(&self.network, self.st.wallet())
                    .unwrap()
            };
            let keys = {
                let seed = self.st.test_seed().unwrap().expose_secret().clone();
                let mut signer = SeedPqSigner::new(SecretVec::new(seed)).unwrap();
                let pq_keys = self
                    .st
                    .wallet()
                    .get_pq_spending_key_origins(self.account)
                    .unwrap();
                for (public_key, origin) in pq_keys {
                    signer.register(origin, public_key);
                }
                let usk = self.st.test_account().unwrap().usk().clone();
                SpendingKeys::from_unified_spending_key(usk).with_pq_signer(signer)
            };
            let wallet_db = self.st.wallet_mut();
            let params = &self.network;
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
                &decoded,
                expiry_height,
            )
            .unwrap()
        };
        assert_eq!(txids.len(), 1);
        txids.head
    }

    /// Mines `txid` in the next block, and syncs: scans the block, and answers the requests that
    /// the wallet makes about the transaction. Scanning does not find a transaction without
    /// shielded inputs and outputs, so only an answered request reports that one as mined.
    fn mine_and_sync(&mut self, txid: TxId) {
        let height = self.mine(txid);
        {
            let limit = 1;
            self.st.scan_cached_blocks(height, limit);
        }
        let requests = self.st.wallet().transaction_data_requests().unwrap();
        for request in requests {
            match request {
                TransactionDataRequest::GetStatus(requested) if requested == txid => {
                    let status = TransactionStatus::Mined(height);
                    let db = self.st.wallet_mut();
                    db.set_transaction_status(txid, status).unwrap();
                }
                TransactionDataRequest::Enhancement(requested) if requested == txid => {
                    let tx = self.st.wallet().get_transaction(txid).unwrap().unwrap();
                    let db = self.st.wallet_mut();
                    let mined_height = Some(height);
                    decrypt_and_store_transaction(&self.network, db, &tx, mined_height).unwrap();
                }
                // Requests about other transactions, and address histories.
                _ => {}
            }
        }
        assert_eq!(self.st.wallet().get_tx_height(txid).unwrap(), Some(height));
    }

    /// Moves the maximum of the selected pools to the account's own PQ receiver, and checks the
    /// balances once the transaction is mined.
    pub(super) fn move_and_check(&mut self, selected: &[Pool]) {
        let before = self.balances(ConfirmationsPolicy::MIN);

        let proposal = {
            let mode = MaxSpendMode::MaxSpendable;
            let policy = ConfirmationsPolicy::MIN;
            self.propose_move(selected, mode, policy).unwrap()
        };
        let received = proposal.payment_total().unwrap();
        let txid = self.confirm(&proposal);
        self.mine_and_sync(txid);

        let exp_after = before.after_moving(selected, received);
        assert_eq!(
            self.balances(ConfirmationsPolicy::MIN),
            exp_after,
            "{selected:?}"
        );
    }
}

/// The post-quantum receiver of another wallet.
fn external_pq_receiver() -> unified::Receiver {
    let scheme = PqScheme::BONSAI;
    let script_hash = [0x5A; 32];
    let receiver = PqP2shReceiver::from_parts(scheme, script_hash);
    unified::Receiver::PqP2sh(receiver)
}

/// Returns the Unified Address that holds `receivers`.
fn unified_address(network: &LocalNetwork, receivers: Vec<unified::Receiver>) -> ZcashAddress {
    let items = receivers.into_iter().map(Uitem::Data).collect();
    let address = unified::Address::try_from_items(Revision::R2, items).unwrap();
    ZcashAddress::try_from_encoded(&address.encode(&network.network_type())).unwrap()
}

fn fee(proposal: &Proposal) -> Zatoshis {
    proposal.steps().first().balance().fee_required()
}

#[test]
fn a_new_wallet_shows_the_balance_of_each_pool_and_has_a_pq_receiver() {
    let wallet = Wallet::new();
    let exp_balances = Balances([
        TRANSPARENT_FUNDS,
        SAPLING_FUNDS,
        ORCHARD_FUNDS,
        IRONWOOD_FUNDS,
        Zatoshis::ZERO,
    ]);

    let balances = wallet.balances(ConfirmationsPolicy::MIN);
    let receiver = wallet
        .st
        .wallet()
        .get_pq_receiver_for_index(wallet.account, PqKeyIndex::ZERO)
        .unwrap();

    assert_eq!(balances, exp_balances);
    assert!(receiver.is_some());
}

/// Every selection proposes to move exactly the balances that it names, less the quoted fee, and
/// a proposal does not change the balances.
#[test]
fn every_selection_moves_the_balances_that_it_names() {
    let wallet = Wallet::new();
    let balances = wallet.balances(ConfirmationsPolicy::MIN);

    for selected in selections(&Pool::MOVABLE) {
        let mode = MaxSpendMode::MaxSpendable;
        let policy = ConfirmationsPolicy::MIN;
        let quoted_fee = {
            let wallet_db = wallet.st.wallet();
            let sources = Wallet::sources(&selected, mode);
            let max_transaction_size = MaxTransactionSize::ZIP_273_DEFAULT;
            quote_move_to_pq_receiver(
                wallet_db,
                &wallet.network,
                wallet.account,
                sources,
                policy,
                max_transaction_size,
            )
            .unwrap()
        };
        let proposal = wallet.propose_move(&selected, mode, policy).unwrap();
        let payment = proposal.payment_total().unwrap();
        let exp_total = balances.total(&selected);

        assert_eq!(fee(&proposal), quoted_fee, "{selected:?}");
        assert_eq!(payment + quoted_fee, Some(exp_total), "{selected:?}");
        assert_eq!(
            wallet.balances(ConfirmationsPolicy::MIN),
            balances,
            "{selected:?}"
        );
    }
}

#[test]
fn moving_every_pool_at_once_leaves_only_a_pq_balance() {
    let mut wallet = Wallet::new();

    wallet.move_and_check(&Pool::MOVABLE);
}

#[test]
fn moving_each_pool_in_turn_accumulates_the_pq_balance() {
    let mut wallet = Wallet::new();

    for pool in Pool::MOVABLE {
        wallet.move_and_check(&[pool]);
    }
}

/// Funds moved to the PQ receiver are not stuck there: the whole PQ balance can be sent on, to
/// the PQ address of another wallet and, after more funds arrive, to a legacy address.
#[test]
fn the_pq_balance_can_be_sent_on() {
    let mut wallet = Wallet::new();
    let pq_address = unified_address(&wallet.network, vec![external_pq_receiver()]);
    let legacy_address =
        ZcashAddress::from_transparent_p2pkh(wallet.network.network_type(), EXTERNAL_PUBKEY_HASH);

    for (source, recipient) in [
        (Pool::Sapling, pq_address),
        (Pool::Transparent, legacy_address),
    ] {
        wallet.move_and_check(&[source]);
        let before = wallet.balances(ConfirmationsPolicy::MIN);

        let proposal = wallet
            .propose_send(&[Pool::Pq], &recipient, PaymentReceiver::Preferred)
            .unwrap();
        let payment = proposal.payment_total().unwrap();
        let txid = wallet.confirm(&proposal);
        wallet.mine_and_sync(txid);

        let exp_after = before.after_moving(&[Pool::Pq], Zatoshis::ZERO);
        assert_eq!(payment + fee(&proposal), Some(before.of(Pool::Pq)));
        assert_eq!(wallet.balances(ConfirmationsPolicy::MIN), exp_after);
    }
}

/// The maximum of every selection of the five pools can be sent to every destination pool of
/// another wallet that accepts funds, and goes to the pool that the caller requests.
#[test]
fn every_selection_can_be_sent_to_every_destination_pool() {
    let mut wallet = Wallet::with_every_pool_funded();
    let net = wallet.network.network_type();
    let orchard_and_pq = unified_address(
        &wallet.network,
        vec![
            unified::Receiver::Orchard(wallet.orchard_receiver()),
            external_pq_receiver(),
        ],
    );
    let legacy = ZcashAddress::from_transparent_p2pkh(net, EXTERNAL_PUBKEY_HASH);
    let tex = ZcashAddress::from_tex(net, EXTERNAL_TEX_DATA);
    let destinations = [
        (
            &orchard_and_pq,
            PaymentReceiver::Preferred,
            PoolType::IRONWOOD,
        ),
        (
            &orchard_and_pq,
            PaymentReceiver::Orchard,
            PoolType::IRONWOOD,
        ),
        (
            &orchard_and_pq,
            PaymentReceiver::PqP2sh,
            PoolType::TRANSPARENT,
        ),
        (
            &legacy,
            PaymentReceiver::LegacyTransparent,
            PoolType::TRANSPARENT,
        ),
        (
            &tex,
            PaymentReceiver::LegacyTransparent,
            PoolType::TRANSPARENT,
        ),
    ];
    let balances = wallet.balances(ConfirmationsPolicy::MIN);

    for selected in selections(&Pool::ALL) {
        for (recipient, receiver, exp_pool) in destinations {
            let proposal = wallet.propose_send(&selected, recipient, receiver).unwrap();
            let payment = proposal.payment_total().unwrap();
            let fees = proposal
                .steps()
                .iter()
                .map(|step| step.balance().fee_required())
                .sum::<Option<Zatoshis>>()
                .unwrap();
            let payment_pool = proposal.steps().last().payment_pools()[&0];
            let exp_total = balances.total(&selected);

            assert_eq!(
                payment + fees,
                Some(exp_total),
                "{selected:?}, {receiver:?}"
            );
            assert_eq!(payment_pool, exp_pool, "{selected:?}, {receiver:?}");
        }
    }
}

/// The funds of every pool can be gathered in one pool of the same wallet, which then holds the
/// whole amount of the payment.
#[test]
fn every_pool_can_be_gathered_in_one_pool() {
    for (destination, receiver) in [
        (Pool::Pq, PaymentReceiver::PqP2sh),
        (Pool::Ironwood, PaymentReceiver::Orchard),
        (Pool::Transparent, PaymentReceiver::LegacyTransparent),
    ] {
        let mut wallet = Wallet::with_every_pool_funded();
        let before = wallet.balances(ConfirmationsPolicy::MIN);
        let recipient = match destination {
            Pool::Transparent => {
                Address::from(wallet.transparent_address()).to_zcash_address(&wallet.network)
            }
            _ => wallet.own_address(),
        };

        let proposal = wallet
            .propose_send(&Pool::ALL, &recipient, receiver)
            .unwrap();
        let payment = proposal.payment_total().unwrap();
        let txid = wallet.confirm(&proposal);
        wallet.mine_and_sync(txid);

        let mut exp_after = Balances([Zatoshis::ZERO; 5]);
        exp_after.0[destination as usize] = payment;
        assert_eq!(
            wallet.balances(ConfirmationsPolicy::MIN),
            exp_after,
            "{destination:?}"
        );
        assert_eq!(payment + fee(&proposal), Some(before.total(&Pool::ALL)));
    }
}

/// A request for a receiver that the address does not hold is an error: the payment does not go
/// to another pool.
#[test]
fn a_missing_receiver_is_reported() {
    let mut wallet = Wallet::new();
    let orchard_only = unified_address(
        &wallet.network,
        vec![unified::Receiver::Orchard(wallet.orchard_receiver())],
    );
    let pq_only = unified_address(&wallet.network, vec![external_pq_receiver()]);
    let legacy =
        ZcashAddress::from_transparent_p2pkh(wallet.network.network_type(), EXTERNAL_PUBKEY_HASH);

    for (recipient, missing) in [
        (&orchard_only, PaymentReceiver::PqP2sh),
        (&orchard_only, PaymentReceiver::Sapling),
        (&orchard_only, PaymentReceiver::LegacyTransparent),
        (&pq_only, PaymentReceiver::Orchard),
        (&pq_only, PaymentReceiver::LegacyTransparent),
        (&legacy, PaymentReceiver::PqP2sh),
    ] {
        let result = wallet.propose_send(&[Pool::Ironwood], recipient, missing);

        assert_matches!(
            result,
            Err(Error::Proposal(ProposalError::PaymentReceiverUnavailable(receiver)))
                if receiver == missing
        );
    }
}

/// From NU8 only Sapling funds can go to a Sapling receiver. An address that also holds a legacy
/// transparent receiver can still be paid from every pool, if the caller requests that receiver.
#[test]
fn an_address_with_a_sapling_receiver_is_paid_from_other_pools_at_its_legacy_receiver() {
    let mut wallet = Wallet::with_every_pool_funded();
    let recipient = {
        let usk = wallet.st.test_account().unwrap().usk().clone();
        let (_, sapling) = usk
            .to_unified_full_viewing_key()
            .sapling()
            .unwrap()
            .default_address();
        unified_address(
            &wallet.network,
            vec![
                unified::Receiver::Sapling(sapling.to_bytes()),
                unified::Receiver::P2pkh(EXTERNAL_PUBKEY_HASH),
            ],
        )
    };

    let from_sapling = wallet.propose_send(&[Pool::Sapling], &recipient, PaymentReceiver::Sapling);
    let to_sapling = wallet.propose_send(&Pool::ALL, &recipient, PaymentReceiver::Sapling);
    let to_legacy = wallet.propose_send(&Pool::ALL, &recipient, PaymentReceiver::LegacyTransparent);

    assert!(from_sapling.is_ok());
    assert_matches!(
        to_sapling,
        Err(Error::Proposal(ProposalError::ShieldingPoolUnavailable(
            ShieldedPool::Sapling
        )))
    );
    assert!(to_legacy.is_ok());
}

#[test]
fn an_empty_selection_or_an_empty_pool_reports_insufficient_funds() {
    let mut wallet = Wallet::new();
    wallet.move_and_check(&[Pool::Sapling]);

    for selected in [vec![], vec![Pool::Sapling]] {
        let result = {
            let mode = MaxSpendMode::MaxSpendable;
            let policy = ConfirmationsPolicy::MIN;
            wallet.propose_move(&selected, mode, policy)
        };

        assert_matches!(
            result,
            Err(Error::InsufficientFunds { available, .. }) if available == Zatoshis::ZERO,
            "{selected:?}"
        );
    }
}

/// Under the default confirmations policy, funds that arrived recently are shown as not yet
/// spendable. `MaxSpendable` moves the rest, and `Everything` refuses to leave them behind.
#[test]
fn recent_funds_are_left_out_or_reported() {
    let mut wallet = Wallet::new();
    let policy = ConfirmationsPolicy::default();
    for _ in 0..u32::from(policy.untrusted()) {
        let (height, _) = wallet.st.generate_empty_block();
        let limit = 1;
        wallet.st.scan_cached_blocks(height, limit);
    }
    wallet.receive_transparent(TRANSPARENT_FUNDS);
    let selected = [Pool::Transparent];
    let balances = wallet.balances(policy);

    let spendable = wallet
        .propose_move(&selected, MaxSpendMode::MaxSpendable, policy)
        .unwrap();
    let everything = wallet.propose_move(&selected, MaxSpendMode::Everything, policy);
    let payment = spendable.payment_total().unwrap();

    assert_eq!(balances.of(Pool::Transparent), TRANSPARENT_FUNDS);
    assert_eq!(payment + fee(&spendable), Some(TRANSPARENT_FUNDS));
    assert_matches!(
        everything,
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
            if value_left == TRANSPARENT_FUNDS
    );
}
