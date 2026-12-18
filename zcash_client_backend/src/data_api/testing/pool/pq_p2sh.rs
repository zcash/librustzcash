//! Backend-agnostic tests of payments to a Unified Address that holds a post-quantum
//! P2SH receiver, as specified in [ZIP 273].
//!
//! [ZIP 273]: https://zips.z.cash/zip-0273

#[cfg(feature = "transparent-inputs")]
pub mod transfer;

use std::convert::Infallible;

use assert_matches::assert_matches;
use transparent::address::TransparentAddress;
use zcash_address::{
    ZcashAddress,
    unified::{self, Encoding as _, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem},
};
use zcash_keys::{address::Address, keys::transparent::pq::receiver_output};
use zcash_primitives::{block::BlockHash, transaction::TxVersion};
use zcash_protocol::{
    ShieldedPool,
    consensus::{NetworkUpgrade, Parameters, ZIP212_GRACE_PERIOD},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};
use zip321::{Payment, TransactionRequest};

use super::{
    ShieldedPoolTester,
    dsl::{TestDsl, TestScenario},
};
use crate::{
    data_api::{
        Account as _, InputSource, MaxSpendMode, WalletRead as _, WalletTest as _,
        chain::ChainState,
        error::Error,
        testing::{
            DataStoreFactory, InitialChainState, TestBuilder, TestCache,
            orchard::OrchardPoolTester, sapling::SaplingPoolTester,
        },
        wallet::{
            ConfirmationsPolicy,
            input_selection::{GreedyInputSelector, GreedyInputSelectorError},
        },
    },
    fees::{DustOutputPolicy, StandardFeeRule, standard},
    proposal::Proposal,
    wallet::OvkPolicy,
};

#[cfg(feature = "pczt")]
use pczt::{EncodingVersion, Pczt};

/// The value that these tests pay to the post-quantum P2SH receiver.
const PAYMENT: Zatoshis = Zatoshis::const_from_u64(10000);

/// The post-quantum P2SH receiver that these tests pay.
fn pq_receiver() -> PqP2shReceiver {
    PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x5A; 32])
}

/// Returns the Unified Address whose only receiver is [`pq_receiver`].
fn pq_only_address<P: Parameters>(params: &P) -> ZcashAddress {
    pq_only_address_for(params, pq_receiver())
}

/// Returns the Unified Address whose only receiver is `receiver`, encoded for the network of
/// `params`.
fn pq_only_address_for<P: Parameters>(params: &P, receiver: PqP2shReceiver) -> ZcashAddress {
    let recipient = unified::Address::try_from_items(
        Revision::R2,
        vec![Uitem::Data(Receiver::PqP2sh(receiver))],
    )
    .unwrap();
    ZcashAddress::try_from_encoded(&recipient.encode(&params.network_type())).unwrap()
}

/// A network on which every network upgrade through NU8 activates the block after Sapling,
/// so that a wallet with a Sapling note can pay a post-quantum P2SH receiver in a version 7
/// transaction.
fn nu8_network() -> LocalNetwork {
    let default_network = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    let overwinter = default_network
        .activation_height(NetworkUpgrade::Overwinter)
        .expect("the default test network activates Overwinter");
    let sapling = default_network
        .activation_height(NetworkUpgrade::Sapling)
        .expect("the default test network activates Sapling");
    LocalNetwork::new(&[
        (NetworkUpgrade::Overwinter, overwinter),
        (NetworkUpgrade::Sapling, sapling),
        (NetworkUpgrade::Nu8, sapling + 1),
    ])
    .expect("the activation heights are in activation order")
}

type PqTestState<Dsf, C> = TestDsl<TestScenario<SaplingPoolTester, C, Dsf>>;
type PqProposal<Dsf> =
    Proposal<StandardFeeRule, <<Dsf as DataStoreFactory>::DataStore as InputSource>::NoteRef>;

/// The value of the Sapling note that funds the wallets of these tests.
const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(60000);

/// Returns a wallet on [`nu8_network`] with a Sapling note of [`NOTE_VALUE`].
fn nu8_wallet<Dsf: DataStoreFactory, C: TestCache>(dsf: Dsf, cache: C) -> PqTestState<Dsf, C> {
    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_data_store_factory(dsf)
            .with_block_cache(cache)
            .with_network(nu8_network())
            .with_initial_chain_state(|_, network| {
                // Sapling PCZTs require ZIP 212 to be enforced.
                let canopy = network.activation_height(NetworkUpgrade::Canopy).unwrap();
                let birthday_height = canopy + ZIP212_GRACE_PERIOD;
                InitialChainState {
                    chain_state: ChainState::empty(birthday_height - 1, BlockHash([0; 32])),
                    prior_sapling_roots: vec![],
                    prior_orchard_roots: vec![],
                }
            })
            .with_account_having_current_birthday(),
    )
    .build::<SaplingPoolTester>();
    st.add_a_single_note_checking_balance(NOTE_VALUE);
    st
}

/// Returns a wallet from [`nu8_wallet`], and its proposal to pay [`PAYMENT`] to
/// [`pq_only_address`].
fn wallet_paying_pq_receiver<Dsf: DataStoreFactory, C: TestCache>(
    dsf: Dsf,
    cache: C,
) -> (PqTestState<Dsf, C>, PqProposal<Dsf>) {
    let mut st = nu8_wallet(dsf, cache);
    let request = TransactionRequest::new(vec![Payment::without_memo(
        pq_only_address(st.network()),
        PAYMENT,
    )])
    .unwrap();
    let change_strategy = standard::SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        ShieldedPool::Sapling,
        DustOutputPolicy::default(),
    );
    let account = st.get_account();
    let proposal = st
        .propose_transfer(
            account.id(),
            &GreedyInputSelector::new(),
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    (st, proposal)
}

/// Checks that the wallet pays a Unified Address whose only receiver is a post-quantum
/// P2SH receiver, in a version 7 transaction whose PQ output copies the receiver's scheme
/// and commitment, and records the payment as sent to that address.
pub fn pay_pq_p2sh_only_address(dsf: impl DataStoreFactory, cache: impl TestCache) {
    let (mut st, proposal) = wallet_paying_pq_receiver(dsf, cache);
    assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));

    let account = st.get_account();
    let txid = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap()[0];
    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);

    let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
    assert_eq!(tx.version(), TxVersion::V7);
    let bundle = tx.transparent_bundle().unwrap();
    assert!(bundle.vout().is_empty());
    let expected = receiver_output(&pq_receiver(), PAYMENT);
    assert_eq!(bundle.pq_outputs(), &[expected][..]);

    let recipient = pq_only_address(st.network());
    let sent = st.wallet().get_sent_outputs(&txid).unwrap();
    assert!(sent.iter().any(|output| {
        output.value() == PAYMENT
            && output
                .external_recipient()
                .map(|address| address.to_zcash_address(st.network()))
                == Some(recipient.clone())
    }));
}

/// Checks that a transaction paying both a P2PKH address and a post-quantum P2SH receiver
/// records the two payments as distinct sent outputs, so that the PQ output's index, which
/// follows the legacy outputs, does not collide with the legacy output's.
pub fn pay_p2pkh_and_pq_p2sh_together(dsf: impl DataStoreFactory, cache: impl TestCache) {
    const LEGACY_PAYMENT: Zatoshis = Zatoshis::const_from_u64(20000);

    let mut st = nu8_wallet(dsf, cache);
    let legacy = Address::Transparent(TransparentAddress::PublicKeyHash([7; 20]))
        .to_zcash_address(st.network());
    let request = TransactionRequest::new(vec![
        Payment::without_memo(legacy, LEGACY_PAYMENT),
        Payment::without_memo(pq_only_address(st.network()), PAYMENT),
    ])
    .unwrap();
    let change_strategy = standard::SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        ShieldedPool::Sapling,
        DustOutputPolicy::default(),
    );
    let account = st.get_account();
    let proposal = st
        .propose_transfer(
            account.id(),
            &GreedyInputSelector::new(),
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    let txid = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap()[0];

    let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
    let bundle = tx.transparent_bundle().unwrap();
    assert_eq!((bundle.vout().len(), bundle.pq_outputs().len()), (1, 1));

    let mut sent_values: Vec<Zatoshis> = st
        .wallet()
        .get_sent_outputs(&txid)
        .unwrap()
        .iter()
        .filter(|output| output.external_recipient().is_some())
        .map(|output| output.value())
        .collect();
    sent_values.sort();
    assert_eq!(sent_values, vec![PAYMENT, LEGACY_PAYMENT]);
}

/// Checks that sending the whole balance to a Unified Address whose only receiver is a
/// post-quantum P2SH receiver proposes a fee that the builder accepts, which counts the PQ
/// output at its own size.
pub fn send_max_to_pq_p2sh_only_address(dsf: impl DataStoreFactory, cache: impl TestCache) {
    let mut st = nu8_wallet(dsf, cache);
    let account = st.get_account();
    let recipient = pq_only_address(st.network());
    let proposal = st
        .propose_send_max_transfer(
            account.id(),
            &StandardFeeRule::Zip317,
            recipient,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));
    let fee = proposal.steps().first().balance().fee_required();

    let txid = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap()[0];
    let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
    let outputs = tx.transparent_bundle().unwrap().pq_outputs();
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].value() + fee, Some(NOTE_VALUE));
}

/// Checks that a proposal to pay a post-quantum P2SH receiver keeps its version 7 and its
/// transparent payment pool through the proposal encoding, and still builds once decoded.
pub fn proposal_to_pq_p2sh_receiver_survives_encoding(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let (mut st, proposal) = wallet_paying_pq_receiver(dsf, cache);
    let decoded = crate::proto::proposal::Proposal::from_standard_proposal(&proposal)
        .try_into_standard_proposal(st.network(), st.wallet())
        .unwrap();
    assert_eq!(decoded.proposed_version(), Some(TxVersion::V7));
    assert_eq!(
        decoded.steps().first().payment_pools(),
        proposal.steps().first().payment_pools()
    );

    let account = st.get_account();
    let txid = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &decoded,
        )
        .unwrap()[0];
    let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
    assert_eq!(tx.transparent_bundle().unwrap().pq_outputs().len(), 1);
}

/// Checks that a payment to a post-quantum P2SH receiver survives PCZT v3 serialization.
#[cfg(feature = "pczt")]
pub fn pczt_pays_pq_p2sh_receiver<Dsf>(dsf: Dsf, cache: impl TestCache)
where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: serde::Serialize,
{
    let (mut st, proposal) = wallet_paying_pq_receiver(dsf, cache);
    let account = st.get_account();
    let pczt = st
        .create_pczt_from_proposal::<Infallible, _, Infallible>(
            account.id(),
            OvkPolicy::Sender,
            &proposal,
            None,
        )
        .unwrap();
    let (encoding, encoded) = pczt.serialize_with_version().unwrap();
    assert_eq!(encoding, EncodingVersion::V3);

    let effects = Pczt::parse(&encoded).unwrap().into_effects().unwrap();
    assert_eq!(effects.version(), TxVersion::V7);
    let bundle = effects.transparent_bundle().unwrap();
    assert!(bundle.vout().is_empty());
    let exp_output = receiver_output(&pq_receiver(), PAYMENT);
    assert_eq!(bundle.pq_outputs(), &[exp_output]);
}

/// Checks that the wallet does not propose a payment to a Unified Address whose only
/// receiver is a post-quantum P2SH receiver before NU8, when no version 7 transaction can
/// pay it.
pub fn proposal_to_pq_p2sh_only_address_is_unsupported(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<OrchardPoolTester>();
    st.add_a_single_note_checking_balance(NOTE_VALUE);

    let request = TransactionRequest::new(vec![Payment::without_memo(
        pq_only_address(st.network()),
        PAYMENT,
    )])
    .unwrap();

    let change_strategy = standard::SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        OrchardPoolTester::SHIELDED_PROTOCOL,
        DustOutputPolicy::default(),
    );
    let account = st.get_account();
    assert_matches!(
        st.propose_transfer(
            account.id(),
            &GreedyInputSelector::new(),
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        ),
        Err(Error::NoteSelection(
            GreedyInputSelectorError::UnsupportedAddress(_)
        ))
    );
}
