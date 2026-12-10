//! Backend-agnostic tests of payments to a Unified Address that holds a post-quantum
//! P2SH receiver, as specified in [ZIP 273].
//!
//! [ZIP 273]: https://zips.z.cash/zip-0273

use std::convert::Infallible;

use assert_matches::assert_matches;
use nonempty::NonEmpty;
use zcash_address::{
    ZcashAddress,
    unified::{self, Encoding as _, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem},
};
use zcash_protocol::{
    PoolType,
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    value::Zatoshis,
};
use zip321::{Payment, TransactionRequest};

use super::{ShieldedPoolTester, dsl::TestDsl};
use crate::{
    data_api::{
        Account as _,
        error::Error,
        testing::{DataStoreFactory, TestCache, orchard::OrchardPoolTester},
        wallet::{
            ConfirmationsPolicy,
            input_selection::{GreedyInputSelector, GreedyInputSelectorError},
        },
    },
    fees::{DustOutputPolicy, StandardFeeRule, standard},
    proposal::{Proposal, Step},
    wallet::OvkPolicy,
};

/// Checks that the wallet returns an error, and does not panic, when it creates a
/// transaction for a proposal that pays a post-quantum P2SH receiver in the transparent
/// pool.
///
/// A post-quantum P2SH receiver is a transparent receiver, so `Step::from_parts` accepts
/// such a proposal. The wallet cannot yet build an output to the receiver.
pub fn transparent_payment_to_pq_p2sh_receiver_is_an_error(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<OrchardPoolTester>();
    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    let orchard_receiver = OrchardPoolTester::sk_to_fvk(&OrchardPoolTester::sk(&[0xf5; 32]))
        .address_at(0u32, zip32::Scope::External)
        .to_raw_address_bytes();
    let recipient = unified::Address::try_from_items(
        Revision::R2,
        vec![
            Uitem::Data(Receiver::Orchard(orchard_receiver)),
            Uitem::Data(Receiver::PqP2sh(PqP2shReceiver::from_parts(
                PqScheme::BONSAI,
                [0x5A; 32],
            ))),
        ],
    )
    .unwrap();
    let recipient =
        ZcashAddress::try_from_encoded(&recipient.encode(&st.network().network_type())).unwrap();
    let request = TransactionRequest::new(vec![Payment::without_memo(
        recipient,
        Zatoshis::const_from_u64(10000),
    )])
    .unwrap();

    let change_strategy = standard::SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        OrchardPoolTester::SHIELDED_PROTOCOL,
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

    // The wallet pays the Orchard receiver. A proposal from another source can direct
    // the same payment to the transparent pool.
    let step = proposal.steps().first();
    let ironwood_active = st.network().is_nu_active(
        NetworkUpgrade::Nu6_3,
        BlockHeight::from(proposal.min_target_height()),
    );
    let transparent_step = Step::from_parts(
        &[],
        step.transaction_request().clone(),
        step.payment_pools()
            .keys()
            .map(|payment_index| (*payment_index, PoolType::TRANSPARENT))
            .collect(),
        step.transparent_inputs().to_vec(),
        step.shielded_inputs().cloned(),
        step.anchor_height(),
        step.prior_step_inputs().to_vec(),
        step.balance().clone(),
        step.is_shielding(),
        ironwood_active,
    )
    .expect("`zcash_address` counts the post-quantum P2SH receiver in the transparent pool");
    let transparent_proposal = Proposal::multi_step(
        *proposal.fee_rule(),
        proposal.min_target_height(),
        proposal.confirmations_policy(),
        NonEmpty::singleton(transparent_step),
    )
    .unwrap();

    assert_matches!(
        st.create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &transparent_proposal,
        ),
        Err(Error::ProposalNotSupported)
    );
}

/// Checks that the wallet does not propose a payment to a Unified Address whose only
/// receiver is a post-quantum P2SH receiver, because the wallet cannot yet build an output
/// to that receiver.
pub fn proposal_to_pq_p2sh_only_address_is_unsupported(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<OrchardPoolTester>();
    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    let recipient = unified::Address::try_from_items(
        Revision::R2,
        vec![Uitem::Data(Receiver::PqP2sh(PqP2shReceiver::from_parts(
            PqScheme::BONSAI,
            [0x5A; 32],
        )))],
    )
    .unwrap();
    let recipient =
        ZcashAddress::try_from_encoded(&recipient.encode(&st.network().network_type())).unwrap();
    let request = TransactionRequest::new(vec![Payment::without_memo(
        recipient,
        Zatoshis::const_from_u64(10000),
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
