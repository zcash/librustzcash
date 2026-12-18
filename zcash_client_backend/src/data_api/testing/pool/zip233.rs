//! Tests for removing value from circulation under ZIP 233 (the Network Sustainability
//! Mechanism) through the standard wallet transfer API.

use assert_matches::assert_matches;
use prost::Message;
use zcash_primitives::{block::BlockHash, transaction::TxVersion};
use zcash_protocol::{
    ShieldedPool,
    consensus::{NetworkUpgrade, Parameters as _},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};
use zip321::TransactionRequest;

use crate::{
    data_api::{
        Account as _, WalletRead,
        error::Error,
        testing::{
            AddressType, DataStoreFactory, IronwoodFvk, TestAccount, TestBuilder, TestCache,
            TestState,
        },
        wallet::{ConfirmationsPolicy, input_selection::GreedyInputSelector},
    },
    fees::{DustOutputPolicy, StandardFeeRule, standard},
    proposal::ProposalError,
    proto::proposal::Proposal as EncodedProposal,
    wallet::OvkPolicy,
};

#[cfg(feature = "transparent-inputs")]
use {zcash_keys::address::Address, zip321::Payment};

#[cfg(feature = "pczt")]
use zcash_protocol::constants::V7_TX_VERSION;

/// The value of the Ironwood note that funds the wallet.
const FUNDING: Zatoshis = Zatoshis::const_from_u64(1_000_000);
/// The amount removed from circulation.
const ZIP233_AMOUNT: Zatoshis = Zatoshis::const_from_u64(250_000);

/// A network on which NU6.3 (Ironwood) activates one block after Sapling and NU8 three blocks
/// after that, so that a wallet funded in the Ironwood pool targets its first V7 transaction at
/// NU8 activation.
fn nu8_network() -> LocalNetwork {
    network(true)
}

/// The network of [`nu8_network`], without NU8 if `nu8` is false.
fn network(nu8: bool) -> LocalNetwork {
    let default_network = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    let overwinter = default_network
        .activation_height(NetworkUpgrade::Overwinter)
        .unwrap();
    let sapling = default_network
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();
    let mut upgrades = vec![
        (NetworkUpgrade::Overwinter, overwinter),
        (NetworkUpgrade::Sapling, sapling),
        (NetworkUpgrade::Nu6_2, sapling),
        (NetworkUpgrade::Nu6_3, sapling + 1),
    ];
    if nu8 {
        upgrades.push((NetworkUpgrade::Nu8, sapling + 3));
    }
    LocalNetwork::new(&upgrades).unwrap()
}

/// A change strategy that sends change to the Ironwood pool under the ZIP 317 fee rule.
fn strategy<I>() -> standard::SingleOutputChangeStrategy<I> {
    standard::SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        ShieldedPool::Ironwood,
        DustOutputPolicy::default(),
    )
}

/// The value of the payment to a TEX address in the ZIP 320 test.
#[cfg(feature = "transparent-inputs")]
const TEX_PAYMENT: Zatoshis = Zatoshis::const_from_u64(100_000);
/// The transparent P2PKH hash of the TEX address in the ZIP 320 test. No key is needed for it:
/// the wallet only pays to the address.
#[cfg(feature = "transparent-inputs")]
const TEX_ADDRESS_DATA: [u8; 20] = [0x4; 20];

/// A request with no payment that removes `zip233_amount` from circulation.
fn removal_request(zip233_amount: Zatoshis) -> TransactionRequest {
    TransactionRequest::empty().with_zip233_amount(zip233_amount)
}

/// Builds a wallet on `network` holding one Ironwood note of [`FUNDING`], whose next
/// transaction targets Sapling activation + 3 (NU8 activation on [`nu8_network`]).
#[allow(clippy::type_complexity)]
fn funded_wallet<Dsf: DataStoreFactory, C: TestCache>(
    dsf: Dsf,
    cache: C,
    network: LocalNetwork,
) -> (
    TestState<C, Dsf::DataStore, LocalNetwork>,
    TestAccount<<Dsf::DataStore as WalletRead>::Account>,
) {
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_network(network)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let account = st.test_account().cloned().unwrap();
    let orchard_fvk = account
        .usk()
        .to_unified_full_viewing_key()
        .orchard()
        .unwrap()
        .clone();

    // Blocks at Sapling, Sapling + 1 (the Ironwood funding note), and Sapling + 2.
    let (first, _) = st.generate_empty_block();
    st.generate_next_block(
        &IronwoodFvk(orchard_fvk),
        AddressType::DefaultExternal,
        FUNDING,
    );
    st.generate_empty_block();
    st.scan_cached_blocks(first, 3);
    assert_eq!(st.get_total_balance(account.id()), FUNDING);
    (st, account)
}

/// Checks that a wallet can propose, serialize, build, and store a transaction that only
/// removes value from circulation under ZIP 233 (a "donation" with no payment), through
/// `propose_transfer` and `create_proposed_transactions` with a transaction request that
/// holds the ZIP 233 amount.
///
/// The proposal's inputs cover the ZIP 233 amount without a higher fee, the amount survives a
/// protobuf round trip, and the built transaction is V7 and carries it.
pub fn zip233_donation_via_propose_transfer<Dsf: DataStoreFactory, C: TestCache>(
    dsf: Dsf,
    cache: C,
) {
    let (mut st, account) = funded_wallet(dsf, cache, nu8_network());
    let propose = |st: &mut TestState<C, Dsf::DataStore, LocalNetwork>, zip233_amount| {
        st.propose_transfer(
            account.id(),
            &GreedyInputSelector::new(),
            &strategy(),
            removal_request(zip233_amount),
            ConfirmationsPolicy::MIN,
        )
        .unwrap()
    };

    let baseline = propose(&mut st, Zatoshis::ZERO);
    let proposal = propose(&mut st, ZIP233_AMOUNT);
    assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));
    let step = proposal.steps().first();
    let balance = step.balance();
    let baseline_balance = baseline.steps().first().balance();
    let exp_total = (FUNDING - ZIP233_AMOUNT).unwrap();
    assert_eq!(step.transaction_request().zip233_amount(), ZIP233_AMOUNT);
    assert_eq!(balance.fee_required(), baseline_balance.fee_required());
    // The change and the fee take what the ZIP 233 amount leaves of the funding note.
    assert_eq!(balance.total(), exp_total);

    // The amount survives the protobuf encoding the mobile SDKs use between proposing and
    // creating.
    let chain = *st.network();
    let decoded = EncodedProposal::decode(
        EncodedProposal::from_standard_proposal(&proposal)
            .encode_to_vec()
            .as_slice(),
    )
    .unwrap()
    .try_into_standard_proposal(&chain, st.wallet())
    .unwrap();
    assert_eq!(decoded, proposal);

    let txids = st
        .create_proposed_transactions::<std::convert::Infallible, _, std::convert::Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &decoded,
        )
        .unwrap();
    let tx = st
        .wallet()
        .get_transaction(*txids.first())
        .unwrap()
        .expect("the created transaction is stored");
    assert_eq!(tx.version(), TxVersion::V7);
    assert_eq!(tx.zip233_amount(), ZIP233_AMOUNT);
    // The ZIP 233 amount is not part of the fee the transaction pays.
    assert_eq!(
        tx.fee_paid(|_| Ok::<_, zcash_protocol::value::BalanceError>(None)),
        Ok(Some(balance.fee_required()))
    );
}

/// Checks that proposing a ZIP 233 removal before NU8, where version 7 transactions are not
/// valid, fails with [`ProposalError::Zip233RequiresV7`] instead of building a transaction that
/// could not be mined.
pub fn zip233_donation_before_nu8_is_rejected<Dsf: DataStoreFactory, C: TestCache>(
    dsf: Dsf,
    cache: C,
) {
    let (mut st, account) = funded_wallet(dsf, cache, network(false));
    let result = st.propose_transfer(
        account.id(),
        &GreedyInputSelector::new(),
        &strategy(),
        removal_request(ZIP233_AMOUNT),
        ConfirmationsPolicy::MIN,
    );
    assert_matches!(
        result,
        Err(Error::Proposal(ProposalError::Zip233RequiresV7(
            TxVersion::V6
        )))
    );
}

/// Checks that a request with a payment to a TEX address and a ZIP 233 amount is proposed as
/// a [ZIP 320] pair of version 7 transactions in which the first transaction removes the
/// amount and the second has none, that the pair survives a protobuf round trip, and that the
/// built transactions carry the same amounts.
///
/// [ZIP 320]: https://zips.z.cash/zip-0320
#[cfg(feature = "transparent-inputs")]
pub fn zip233_amount_is_removed_by_the_first_transaction_of_a_zip320_pair<
    Dsf: DataStoreFactory,
    C: TestCache,
>(
    dsf: Dsf,
    cache: C,
) {
    let (mut st, account) = funded_wallet(dsf, cache, nu8_network());
    let chain = *st.network();
    let tex_address = Address::Tex(TEX_ADDRESS_DATA).to_zcash_address(&chain);
    let payment = Payment::without_memo(tex_address, TEX_PAYMENT);
    let request = TransactionRequest::new(vec![payment])
        .unwrap()
        .with_zip233_amount(ZIP233_AMOUNT);
    // The wallet's funds go to the change, the fee, the ephemeral output that funds the
    // second transaction, and the ZIP 233 amount.
    let exp_first_total = (FUNDING - ZIP233_AMOUNT).unwrap();

    let proposal = st
        .propose_transfer(
            account.id(),
            &GreedyInputSelector::new(),
            &strategy(),
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));
    assert_eq!(proposal.steps().len(), 2);
    let first = proposal.steps().first();
    let second = proposal.steps().last();
    assert_eq!(first.transaction_request().zip233_amount(), ZIP233_AMOUNT);
    assert!(first.transaction_request().payments().is_empty());
    assert_eq!(first.balance().total(), exp_first_total);
    assert_eq!(second.transaction_request().zip233_amount(), Zatoshis::ZERO);
    assert_eq!(second.transaction_request().total(), Ok(Some(TEX_PAYMENT)));

    // The request of the first step has no payment, so its URI in the protobuf encoding has
    // the ZIP 233 amount alone.
    let decoded = EncodedProposal::decode(
        EncodedProposal::from_standard_proposal(&proposal)
            .encode_to_vec()
            .as_slice(),
    )
    .unwrap()
    .try_into_standard_proposal(&chain, st.wallet())
    .unwrap();
    assert_eq!(decoded, proposal);

    let txids = st
        .create_proposed_transactions::<std::convert::Infallible, _, std::convert::Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &decoded,
        )
        .unwrap();

    assert_eq!(txids.len(), 2);
    let first_tx = st
        .wallet()
        .get_transaction(*txids.first())
        .unwrap()
        .expect("the first transaction is stored");
    let second_tx = st
        .wallet()
        .get_transaction(*txids.last())
        .unwrap()
        .expect("the second transaction is stored");
    assert_eq!(first_tx.version(), TxVersion::V7);
    assert_eq!(first_tx.zip233_amount(), ZIP233_AMOUNT);
    assert_eq!(second_tx.zip233_amount(), Zatoshis::ZERO);
}

/// Checks that `create_pczt_from_proposal` builds a version 7 PCZT that carries the ZIP 233
/// amount of the proposal's transaction request.
#[cfg(feature = "pczt")]
pub fn zip233_amount_is_set_on_the_pczt<Dsf: DataStoreFactory, C: TestCache>(dsf: Dsf, cache: C)
where
    <Dsf::DataStore as WalletRead>::AccountId: serde::Serialize,
{
    let (mut st, account) = funded_wallet(dsf, cache, nu8_network());
    let proposal = st
        .propose_transfer(
            account.id(),
            &GreedyInputSelector::new(),
            &strategy(),
            removal_request(ZIP233_AMOUNT),
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let pczt = st
        .create_pczt_from_proposal::<std::convert::Infallible, _, std::convert::Infallible>(
            account.id(),
            OvkPolicy::Sender,
            &proposal,
            None,
        )
        .unwrap();

    assert_eq!(*pczt.global().tx_version(), V7_TX_VERSION);
    assert_eq!(pczt.global().zip233_amount(), ZIP233_AMOUNT);
}
