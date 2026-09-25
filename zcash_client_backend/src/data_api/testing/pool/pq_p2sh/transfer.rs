//! Backend-agnostic tests of transfers to an account's own post-quantum receiver.

use std::convert::Infallible;

use assert_matches::assert_matches;
use prost::Message;
use zcash_address::unified::Zip273Receiver;
use zcash_keys::{
    address::TransparentReceiver,
    keys::{
        UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey,
        zip273::{PqKeyIndex, receiver_output},
    },
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        TxVersion, components::sapling::SPEND_DESCRIPTION_SIZE,
        fees::transparent::PQ_OUTPUT_DUST_THRESHOLD,
    },
};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{NetworkUpgrade, Parameters as _},
    local_consensus::LocalNetwork,
    value::Zatoshis,
    zip218::SAPLING_BLOCK_IO_LIMIT,
    zip315::Epoch,
};

use crate::{
    data_api::{
        Account, AccountBirthday, AccountPurpose, InputSource, MaxSpendMode, OutputLockStore,
        WalletRead, WalletWrite,
        chain::ChainState,
        error::Error,
        locking::LockFilter,
        testing::{
            AddressType, DataStoreFactory, FakeCompactOutput, IronwoodFvk, TestBuilder, TestCache,
            TestState, nu8_network,
        },
        wallet::{
            ConfirmationsPolicy, TargetHeight,
            pq_transfer::{
                PqTransferAmount, PqTransferSources, propose_move_to_pq_receiver,
                quote_move_to_pq_receiver,
            },
        },
    },
    proposal::{MaxTransactionSize, ProposalError},
    proto::proposal::Proposal as EncodedProposal,
    wallet::{LockOwner, OutputRef, OvkPolicy},
};

use super::{super::receive_utxo, NOTE_VALUE, PAYMENT, pq_only_address_for, pq_receiver};

#[cfg(feature = "test-dependencies")]
use {
    super::super::shielding::InputSnapshots,
    crate::wallet::WalletTransparentOutput,
    transparent::{
        address::TransparentAddress,
        bundle::{OutPoint, TxOut},
    },
    zcash_keys::keys::transparent::TransparentKeyScope,
    zcash_primitives::transaction::fees::transparent::standard_p2pkh_input_size,
    zcash_protocol::value::COIN,
};

type TransferWallet<Dsf, C> = TestState<C, <Dsf as DataStoreFactory>::DataStore, LocalNetwork>;

const ALL: Option<PqTransferAmount> = Some(PqTransferAmount::All(MaxSpendMode::Everything));
const SAPLING_ALL: PqTransferSources = PqTransferSources::new(None, ALL, None, None);
const LEGACY_ALL: PqTransferSources = PqTransferSources::new(ALL, None, None, None);

fn transfer_network(nu8: bool) -> LocalNetwork {
    transfer_network_with(nu8, false)
}

/// The network of [`transfer_network`], on which NU7 also activates, one block before NU8, if
/// `nu7` is true.
fn transfer_network_with(nu8: bool, nu7: bool) -> LocalNetwork {
    let default_network = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    let overwinter = default_network
        .activation_height(NetworkUpgrade::Overwinter)
        .unwrap();
    let sapling = default_network
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();
    // Fund each shielded pool while it can accept deposits, and target the first NU8 block.
    let mut upgrades = vec![
        (NetworkUpgrade::Overwinter, overwinter),
        (NetworkUpgrade::Sapling, sapling),
        (NetworkUpgrade::Nu6_2, sapling + 1),
        (NetworkUpgrade::Nu6_3, sapling + 2),
    ];
    if nu7 {
        upgrades.push((NetworkUpgrade::Nu7, sapling + 3));
    }
    if nu8 {
        upgrades.push((NetworkUpgrade::Nu8, sapling + 4));
    }
    LocalNetwork::new(&upgrades).unwrap()
}

fn funded_wallet<Dsf: DataStoreFactory, C: TestCache>(
    dsf: Dsf,
    cache: C,
    nu8: bool,
    sapling_values: &[Zatoshis],
) -> (TransferWallet<Dsf, C>, OutputRef) {
    funded_wallet_on(dsf, cache, transfer_network(nu8), sapling_values)
}

/// The wallet of [`funded_wallet`], on `network`.
fn funded_wallet_on<Dsf: DataStoreFactory, C: TestCache>(
    dsf: Dsf,
    cache: C,
    network: LocalNetwork,
    sapling_values: &[Zatoshis],
) -> (TransferWallet<Dsf, C>, OutputRef) {
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_network(network)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let ufvk = st
        .test_account()
        .unwrap()
        .usk()
        .to_unified_full_viewing_key();
    let external = AddressType::DefaultExternal;
    let orchard = ufvk.orchard().unwrap();
    let sapling_outputs = sapling_values
        .iter()
        .map(|value| FakeCompactOutput::new(ufvk.sapling().unwrap().clone(), external, *value))
        .collect::<Vec<_>>();
    let (first, _, _) = st.generate_next_block_multi(&sapling_outputs);
    st.generate_next_block(orchard, external, NOTE_VALUE);
    st.generate_next_block(&IronwoodFvk(orchard.clone()), external, NOTE_VALUE);
    let account = st.test_account().unwrap().id();
    let legacy = *st
        .wallet()
        .get_last_generated_address_matching(
            account,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();
    let (_, _, txid) = st.generate_next_block_transparent(&[], &[(legacy, NOTE_VALUE)]);
    st.scan_cached_blocks(first, 4);
    (st, OutputRef::new(txid, PoolType::LEGACY_TRANSPARENT, 0))
}

/// Returns the post-quantum P2SH receiver that an account stores at key index 0, and stores
/// [`pq_receiver`] there first if the account stores none.
///
/// A backend may store a receiver at key index 0 when it adds an account. `zcash_client_sqlite`
/// does so with its `pq-transparent` feature.
///
/// - Preconditions: none.
/// - Inputs: `wallet` holds the account, and `account` names it.
/// - Outputs: the receiver at key index 0 of the account.
/// - Side effects: stores [`pq_receiver`] at key index 0 if the account stores no receiver
///   there.
fn provision<W: WalletWrite>(
    wallet: &mut W,
    account: <W as WalletRead>::AccountId,
) -> Zip273Receiver {
    match wallet
        .get_pq_receiver_for_index(account, PqKeyIndex::ZERO)
        .unwrap()
    {
        Some(receiver) => receiver,
        None => {
            wallet
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[pq_receiver()])
                .unwrap();
            pq_receiver()
        }
    }
}

/// Checks fee parity, source isolation, value conservation, proposal encoding, and the normal
/// transaction builder for a post-quantum transfer from the given pools.
pub fn transfer_to_account_pq(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
    pools: &[PoolType],
    exact_sapling: bool,
) {
    let (mut st, _) = funded_wallet(dsf, cache, true, &[NOTE_VALUE]);
    let account = st.test_account().cloned().unwrap();
    let receiver = provision(st.wallet_mut(), account.id());

    let sapling = if exact_sapling {
        Some(PqTransferAmount::Exact((NOTE_VALUE - PAYMENT).unwrap()))
    } else {
        ALL
    };
    let take = |pool, amount| pools.contains(&pool).then_some(amount).flatten();
    let sources = PqTransferSources::new(
        take(PoolType::LEGACY_TRANSPARENT, ALL),
        take(PoolType::SAPLING, sapling),
        take(PoolType::ORCHARD, ALL),
        take(PoolType::IRONWOOD, ALL),
    );
    let chain = *st.network();
    let policy = ConfirmationsPolicy::MIN;
    let exp_addr_count = st.wallet().list_addresses(account.id()).unwrap().len();
    let fee = quote_move_to_pq_receiver(
        st.wallet(),
        &chain,
        account.id(),
        sources,
        policy,
        MaxTransactionSize::default(),
        &st.full_spend_authority(),
    )
    .unwrap();
    assert_eq!(
        st.wallet().list_addresses(account.id()).unwrap().len(),
        exp_addr_count
    );
    assert!(
        st.wallet()
            .get_locked_outputs(account.id())
            .unwrap()
            .is_empty()
    );

    let proposal = propose_move_to_pq_receiver(
        st.wallet(),
        &chain,
        account.id(),
        sources,
        policy,
        MaxTransactionSize::default(),
        &st.full_spend_authority(),
    )
    .unwrap();
    assert_eq!(
        st.wallet().list_addresses(account.id()).unwrap().len(),
        exp_addr_count
    );
    assert!(
        st.wallet()
            .get_locked_outputs(account.id())
            .unwrap()
            .is_empty()
    );
    let encoded = EncodedProposal::from_standard_proposal(&proposal).encode_to_vec();
    let decoded = EncodedProposal::decode(encoded.as_slice())
        .unwrap()
        .try_into_standard_proposal(&chain, st.wallet())
        .unwrap();
    assert_eq!(decoded.steps().len(), 1);
    assert_eq!(decoded.proposed_version(), Some(TxVersion::V7));
    let step = decoded.steps().first();
    for pool in [
        PoolType::LEGACY_TRANSPARENT,
        PoolType::SAPLING,
        PoolType::ORCHARD,
        PoolType::IRONWOOD,
    ] {
        let exp_inputs = usize::from(pools.contains(&pool));
        assert_eq!(step.input_count_in_pool(pool), exp_inputs, "{pool:?}");
    }
    assert_eq!(step.balance().fee_required(), fee);
    let exp_change = if exact_sapling {
        PAYMENT
    } else {
        Zatoshis::ZERO
    };
    let change = step.balance().proposed_change();
    if exact_sapling {
        assert_matches!(change, [value] if value.output_pool() == PoolType::IRONWOOD && value.value() == exp_change);
    } else {
        assert!(change.is_empty());
    }
    let exp_paid = ((NOTE_VALUE * pools.len()).unwrap() - exp_change - fee).unwrap();
    let payment = &step.transaction_request().payments()[&0];
    assert_eq!(
        payment.recipient_address(),
        &pq_only_address_for(&chain, receiver)
    );
    assert_eq!(payment.amount(), Some(exp_paid));
    let txid = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &decoded,
        )
        .unwrap()[0];
    assert_eq!(st.wallet().get_tx_height(txid).unwrap(), None);
    let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
    assert_eq!(tx.version(), TxVersion::V7);
    let transparent = tx.transparent_bundle().unwrap();
    assert!(transparent.vout().is_empty());
    assert!(transparent.pq_inputs().is_empty());
    let exp_output = receiver_output(&receiver, exp_paid);
    assert_eq!(transparent.pq_outputs(), &[exp_output]);

    // An unmined payment counts as issuance.
    let next_address = st
        .wallet_mut()
        .get_next_available_address(account.id(), UnifiedAddressRequest::ZIP273_ONLY);
    assert!(next_address.is_err(), "the PQ issue window should be full");
}

/// Checks missing-receiver, exact-source, fee shortfall, and locked transparent input errors.
pub fn transfer_to_account_pq_selection_errors(dsf: impl DataStoreFactory, cache: impl TestCache) {
    let (mut st, legacy_output) = funded_wallet(dsf, cache, true, &[NOTE_VALUE, NOTE_VALUE]);
    let account = st.test_account().unwrap().id();
    let chain = *st.network();
    let policy = ConfirmationsPolicy::MIN;
    let receiver = provision(st.wallet_mut(), account);
    let exp_addr_count = st.wallet().list_addresses(account).unwrap().len();
    let exact = |value| Some(PqTransferAmount::Exact(value));
    let exact_legacy = PqTransferSources::new(exact(NOTE_VALUE), None, None, None);
    assert_matches!(
        propose_move_to_pq_receiver(
            st.wallet(),
            &chain,
            account,
            exact_legacy,
            policy,
            MaxTransactionSize::default(),
            &st.full_spend_authority()
        ),
        Err(Error::Proposal(
            ProposalError::PqTransferExactLegacyUnsupported
        ))
    );
    let exp_sapling_total = (NOTE_VALUE + NOTE_VALUE).unwrap();
    let shortfall = (exp_sapling_total + PAYMENT).unwrap();
    let exact_sapling = PqTransferSources::new(ALL, exact(shortfall), ALL, ALL);
    assert_matches!(
        quote_move_to_pq_receiver(st.wallet(), &chain, account, exact_sapling, policy, MaxTransactionSize::default(), &st.full_spend_authority()),
        Err(Error::Proposal(ProposalError::PqTransferInsufficientSource {
            pool: ShieldedPool::Sapling,
            available,
            required,
        })) if available == exp_sapling_total && required == shortfall
    );
    let below_fee = Zatoshis::const_from_u64(1);
    let small = PqTransferSources::new(None, exact(below_fee), None, None);
    let fee = quote_move_to_pq_receiver(
        st.wallet(),
        &chain,
        account,
        small,
        policy,
        MaxTransactionSize::default(),
        &st.full_spend_authority(),
    )
    .unwrap();
    let exp_required = (fee + below_fee).unwrap();
    assert_matches!(
        propose_move_to_pq_receiver(st.wallet(), &chain, account, small, policy, MaxTransactionSize::default(), &st.full_spend_authority()),
        Err(Error::InsufficientFunds { available, required }) if available == below_fee && required == exp_required
    );
    let fee_only = PqTransferSources::new(None, exact(fee), None, None);
    assert_eq!(
        quote_move_to_pq_receiver(
            st.wallet(),
            &chain,
            account,
            fee_only,
            policy,
            MaxTransactionSize::default(),
            &st.full_spend_authority()
        )
        .unwrap(),
        fee
    );
    assert_matches!(
        propose_move_to_pq_receiver(st.wallet(), &chain, account, fee_only, policy, MaxTransactionSize::default(), &st.full_spend_authority()),
        Err(Error::InsufficientFunds { available, required }) if available == fee && required == exp_required
    );
    let exp_dust = (PQ_OUTPUT_DUST_THRESHOLD - below_fee).unwrap();
    let dust = PqTransferSources::new(None, exact((fee + exp_dust).unwrap()), None, None);
    assert_matches!(
        propose_move_to_pq_receiver(st.wallet(), &chain, account, dust, policy, MaxTransactionSize::default(), &st.full_spend_authority()),
        Err(Error::Proposal(ProposalError::PqPaymentBelowDustThreshold { value, .. })) if value == exp_dust
    );
    assert_eq!(
        st.wallet().list_addresses(account).unwrap().len(),
        exp_addr_count
    );

    let height = st.latest_cached_block().unwrap().height();
    let lock_expiry = height + 10;
    st.wallet_mut()
        .lock_outputs(&[legacy_output], LockOwner::new([0; 32]), lock_expiry)
        .unwrap();
    assert_matches!(
        propose_move_to_pq_receiver(st.wallet(), &chain, account, LEGACY_ALL, policy, MaxTransactionSize::default(), &st.full_spend_authority()),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left })) if value_left == NOTE_VALUE
    );
    let target_height = TargetHeight::from(height + 1);
    let legacy = st
        .wallet()
        .get_last_generated_address_matching(
            account,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let legacy = *legacy
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();
    // An output inserted from a UTXO lookup has no funding transaction index.
    receive_utxo(st.wallet_mut(), account, legacy, NOTE_VALUE, height, 1);
    assert_matches!(
        quote_move_to_pq_receiver(st.wallet(), &chain, account, LEGACY_ALL, policy, MaxTransactionSize::default(), &st.full_spend_authority()),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left })) if value_left == exp_sapling_total
    );
    let legacy_spendable = Some(PqTransferAmount::All(MaxSpendMode::MaxSpendable));
    let mixed = PqTransferSources::new(legacy_spendable, ALL, None, None);
    let proposal = propose_move_to_pq_receiver(
        st.wallet(),
        &chain,
        account,
        mixed,
        policy,
        MaxTransactionSize::default(),
        &st.full_spend_authority(),
    )
    .unwrap();
    assert!(proposal.steps().first().transparent_inputs().is_empty());
    assert_eq!(
        st.wallet().get_locked_outputs(account).unwrap(),
        vec![legacy_output]
    );
    assert_eq!(
        st.wallet().list_addresses(account).unwrap().len(),
        exp_addr_count
    );

    // The proposal leaves index zero available for issuance. Once issued, it is still the
    // destination for a second proposal.
    let (issued, _) = st
        .wallet_mut()
        .get_next_available_address(account, UnifiedAddressRequest::ZIP273_ONLY)
        .unwrap()
        .unwrap();
    let exp_recipient = pq_only_address_for(&chain, receiver);
    assert_eq!(issued.to_zcash_address(chain.network_type()), exp_recipient);
    let second = propose_move_to_pq_receiver(
        st.wallet(),
        &chain,
        account,
        mixed,
        policy,
        MaxTransactionSize::default(),
        &st.full_spend_authority(),
    )
    .unwrap();
    for proposal in [&proposal, &second] {
        let request = proposal.steps().first().transaction_request();
        assert_eq!(request.payments()[&0].recipient_address(), &exp_recipient);
    }
    assert_eq!(
        quote_move_to_pq_receiver(
            st.wallet(),
            &chain,
            account,
            mixed,
            policy,
            MaxTransactionSize::default(),
            &st.full_spend_authority()
        )
        .unwrap(),
        second.steps().first().balance().fee_required()
    );

    let notes = st
        .wallet()
        .select_unspent_notes(
            account,
            &[ShieldedPool::Sapling],
            target_height,
            &[],
            LockFilter::Unfiltered,
        )
        .unwrap();
    let note = &notes.sapling()[0];
    let locked_note = OutputRef::new(*note.txid(), PoolType::SAPLING, note.output_index().into());
    st.wallet_mut()
        .lock_outputs(&[locked_note], LockOwner::new([0; 32]), lock_expiry)
        .unwrap();
    assert_matches!(
        quote_move_to_pq_receiver(st.wallet(), &chain, account, SAPLING_ALL, policy, MaxTransactionSize::default(), &st.full_spend_authority()),
        Err(Error::Proposal(ProposalError::PqTransferInsufficientSource {
            pool: ShieldedPool::Sapling, available, required,
        })) if available == NOTE_VALUE && required == exp_sapling_total
    );
    let sapling_spendable = PqTransferSources::new(None, legacy_spendable, None, None);
    assert!(
        quote_move_to_pq_receiver(
            st.wallet(),
            &chain,
            account,
            sapling_spendable,
            policy,
            MaxTransactionSize::default(),
            &st.full_spend_authority()
        )
        .is_ok()
    );

    // A backend may store a receiver at key index 0 of the test account when it adds the
    // account. The missing receiver is therefore checked on an imported account without
    // post-quantum receivers. This check comes last: a wallet may rewind its scanned blocks to
    // the birthday of an account that it imports, so the test rescans the cached blocks.
    let unprovisioned = account_without_pq_receivers(st.wallet_mut(), &chain);
    let first = st.sapling_activation_height();
    let last = st.latest_cached_block().unwrap().height();
    st.scan_cached_blocks(first, usize::try_from(last - first + 1).unwrap());
    assert_matches!(
        quote_move_to_pq_receiver(
            st.wallet(),
            &chain,
            unprovisioned,
            SAPLING_ALL,
            policy,
            MaxTransactionSize::default(),
            &st.full_spend_authority()
        ),
        Err(Error::Proposal(ProposalError::PqTransferNoReceiver))
    );
    assert_matches!(
        propose_move_to_pq_receiver(
            st.wallet(),
            &chain,
            unprovisioned,
            SAPLING_ALL,
            policy,
            MaxTransactionSize::default(),
            &st.full_spend_authority()
        ),
        Err(Error::Proposal(ProposalError::PqTransferNoReceiver))
    );
}

/// Imports an account that stores no post-quantum P2SH receiver.
///
/// - Preconditions: `wallet` holds no account with the viewing key of the seed `[0x2d; 32]`,
///   and `chain` activates Sapling.
/// - Inputs: `wallet` is the wallet, and `chain` gives its network.
/// - Outputs: the ID of the new account. Its viewing key holds a transparent and a Sapling key.
/// - Side effects: adds the account to the wallet, with a birthday at Sapling activation.
fn account_without_pq_receivers<W: WalletWrite>(
    wallet: &mut W,
    chain: &LocalNetwork,
) -> <W as WalletRead>::AccountId {
    let sapling = chain.activation_height(NetworkUpgrade::Sapling).unwrap();
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(sapling - 1, BlockHash([0; 32])), None);
    let usk = UnifiedSpendingKey::from_seed(chain, &[0x2d; 32], zip32::AccountId::ZERO).unwrap();
    let full = usk.to_unified_full_viewing_key();
    let ufvk =
        UnifiedFullViewingKey::new(full.p2pkh().cloned(), full.sapling().cloned(), None).unwrap();
    wallet
        .import_account_ufvk(
            "Account without post-quantum receivers",
            &ufvk,
            &birthday,
            AccountPurpose::Spending { derivation: None },
            None,
        )
        .unwrap()
        .id()
}

/// Checks that a post-quantum transfer requires NU8 at the target height.
pub fn transfer_to_account_pq_before_nu8(dsf: impl DataStoreFactory, cache: impl TestCache) {
    let (mut st, _) = funded_wallet(dsf, cache, false, &[NOTE_VALUE]);
    let account = st.test_account().unwrap().id();
    let chain = *st.network();
    provision(st.wallet_mut(), account);
    assert_matches!(
        propose_move_to_pq_receiver(
            st.wallet(),
            &chain,
            account,
            SAPLING_ALL,
            ConfirmationsPolicy::MIN,
            MaxTransactionSize::default(),
            &st.full_spend_authority()
        ),
        Err(Error::Proposal(ProposalError::IncompatibleTxVersion(_)))
    );
}

/// Checks that an account without Ironwood can move all of its Sapling funds but cannot
/// request an exact amount that would need change.
pub fn transfer_to_account_pq_without_ironwood(dsf: impl DataStoreFactory, cache: impl TestCache) {
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_network(nu8_network())
        .build();
    let chain = *st.network();
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
        None,
    );
    let usk = UnifiedSpendingKey::from_seed(&chain, &[0x2c; 32], zip32::AccountId::ZERO).unwrap();
    let full = usk.to_unified_full_viewing_key();
    let ufvk =
        UnifiedFullViewingKey::new(full.p2pkh().cloned(), full.sapling().cloned(), None).unwrap();
    let account = st
        .wallet_mut()
        .import_account_ufvk(
            "Sapling account",
            &ufvk,
            &birthday,
            AccountPurpose::Spending { derivation: None },
            None,
        )
        .unwrap()
        .id();
    let (height, _, _) = st.generate_next_block(
        ufvk.sapling().unwrap(),
        AddressType::DefaultExternal,
        NOTE_VALUE,
    );
    st.scan_cached_blocks(height, 1);
    provision(st.wallet_mut(), account);

    let spend = PqTransferSources::new(None, Some(PqTransferAmount::Exact(PAYMENT)), None, None);
    let policy = ConfirmationsPolicy::MIN;
    assert_matches!(
        propose_move_to_pq_receiver(
            st.wallet(),
            &chain,
            account,
            spend,
            policy,
            MaxTransactionSize::default(),
            &st.full_spend_authority()
        ),
        Err(Error::Proposal(ProposalError::PqTransferNoIronwoodReceiver))
    );
    let proposal = propose_move_to_pq_receiver(
        st.wallet(),
        &chain,
        account,
        SAPLING_ALL,
        policy,
        MaxTransactionSize::default(),
        &st.full_spend_authority(),
    )
    .unwrap();
    assert!(
        proposal
            .steps()
            .first()
            .balance()
            .proposed_change()
            .is_empty()
    );
}

/// Checks that shielded bundles reduce the byte budget for legacy inputs, and that the
/// highest-value input is retained.
#[cfg(feature = "test-dependencies")]
pub fn transfer_to_account_pq_combined_size_cap(dsf: impl DataStoreFactory, cache: impl TestCache) {
    let (mut st, legacy_output) = funded_wallet(dsf, cache, true, &[NOTE_VALUE]);
    let account = st.test_account().unwrap().id();
    provision(st.wallet_mut(), account);
    let height = st.latest_cached_block().unwrap().height();
    // The simulated legacy inputs fit together alone, but leave only enough room for
    // framing, not a padded Sapling bundle.
    let input_size = MaxTransactionSize::ZIP_273_DEFAULT.bytes() / 2 - SPEND_DESCRIPTION_SIZE;
    let higher_value = Zatoshis::const_from_u64(COIN);
    let lower_value = (higher_value - PAYMENT).unwrap();
    let address = TransparentAddress::ScriptHash([1; 20]);
    let input = |index, value, size| {
        let outpoint = OutPoint::new(*legacy_output.txid().as_ref(), index);
        WalletTransparentOutput::from_parts(
            outpoint,
            TxOut::new(value, address.script().into()),
            Some(height),
            Some(account),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap()
        .with_known_non_coinbase()
        .with_known_input_size(size)
    };
    let high = input(0, higher_value, input_size);
    let low = input(1, lower_value, input_size);
    let small = input(2, NOTE_VALUE, standard_p2pkh_input_size(TxVersion::V6));
    let legacy_candidates = vec![low.clone(), high.clone()];
    let mixed_candidates = vec![small.clone(), low, high.clone()];
    let chain = *st.network();
    let policy = ConfirmationsPolicy::MIN;
    let snapshots =
        std::iter::repeat_n(legacy_candidates, 2).chain(std::iter::repeat_n(mixed_candidates, 4));
    let spend_authority = st.full_spend_authority();
    let snapshots = InputSnapshots::new(st.wallet_mut(), snapshots);
    assert!(
        quote_move_to_pq_receiver(
            &snapshots,
            &chain,
            account,
            LEGACY_ALL,
            policy,
            MaxTransactionSize::default(),
            &spend_authority
        )
        .is_ok()
    );
    let mixed_all = PqTransferSources::new(ALL, ALL, None, None);
    assert_matches!(
        quote_move_to_pq_receiver(&snapshots, &chain, account, mixed_all, policy, MaxTransactionSize::default(), &spend_authority),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left })) if value_left == lower_value
    );
    let legacy_spendable = Some(PqTransferAmount::All(MaxSpendMode::MaxSpendable));
    let mixed_spendable = PqTransferSources::new(legacy_spendable, ALL, None, None);
    let proposal = propose_move_to_pq_receiver(
        &snapshots,
        &chain,
        account,
        mixed_spendable,
        policy,
        MaxTransactionSize::default(),
        &spend_authority,
    )
    .unwrap();
    assert_matches!(
        proposal.steps().first().transparent_inputs(), [first, second]
            if first.outpoint() == high.outpoint() && second.outpoint() == small.outpoint()
    );
    snapshots.assert_snapshots_consumed();
}

/// Checks that a quote and a proposal that spend more notes than the ZIP 218 shielded action
/// limits admit in one transaction are rejected.
pub fn transfer_to_account_pq_beyond_the_action_limits(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    /// More Sapling notes than the Sapling limit admits spends of in one transaction.
    const NOTE_COUNT: usize = SAPLING_BLOCK_IO_LIMIT + 1;
    let network = transfer_network_with(true, true);
    let (mut st, _) = funded_wallet_on(dsf, cache, network, &[NOTE_VALUE; NOTE_COUNT]);
    let account = st.test_account().unwrap().id();
    provision(st.wallet_mut(), account);
    let chain = *st.network();
    let policy = ConfirmationsPolicy::MIN;

    let quote = quote_move_to_pq_receiver(
        st.wallet(),
        &chain,
        account,
        SAPLING_ALL,
        policy,
        MaxTransactionSize::default(),
        &st.full_spend_authority(),
    );
    let proposal = propose_move_to_pq_receiver(
        st.wallet(),
        &chain,
        account,
        SAPLING_ALL,
        policy,
        MaxTransactionSize::default(),
        &st.full_spend_authority(),
    );

    assert_matches!(
        quote,
        Err(Error::Proposal(ProposalError::ShieldedActionLimitExceeded(
            _
        )))
    );
    assert_matches!(
        proposal,
        Err(Error::Proposal(ProposalError::ShieldedActionLimitExceeded(
            _
        )))
    );
}

/// An exact source can use a newer note when the oldest notes exceed the action limits.
pub fn transfer_to_account_pq_reselects_exact_sources(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    const OLD_NOTE_COUNT: usize = SAPLING_BLOCK_IO_LIMIT + 1;
    const OLD_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
    let requested = (OLD_NOTE_VALUE * OLD_NOTE_COUNT as u64).unwrap();
    let mut values = vec![OLD_NOTE_VALUE; OLD_NOTE_COUNT];
    values.push(requested);
    let network = transfer_network_with(true, true);
    let (mut st, _) = funded_wallet_on(dsf, cache, network, &values);
    let account = st.test_account().unwrap().id();
    provision(st.wallet_mut(), account);
    let policy = ConfirmationsPolicy::MIN;
    let exact_sapling = Some(PqTransferAmount::Exact(requested));
    let exact_ironwood = Some(PqTransferAmount::Exact((NOTE_VALUE - PAYMENT).unwrap()));
    for (ironwood, exp_change) in [(None, Zatoshis::ZERO), (exact_ironwood, PAYMENT)] {
        let sources = PqTransferSources::new(None, exact_sapling, None, ironwood);
        let quote = quote_move_to_pq_receiver(
            st.wallet(),
            &network,
            account,
            sources,
            policy,
            MaxTransactionSize::default(),
            &st.full_spend_authority(),
        );
        let proposal = propose_move_to_pq_receiver(
            st.wallet(),
            &network,
            account,
            sources,
            policy,
            MaxTransactionSize::default(),
            &st.full_spend_authority(),
        )
        .expect("a single newer Sapling note covers the exact source amount");
        let step = proposal.steps().first();
        let exp_fee = quote.unwrap();
        let exp_paid = ((requested
            + ironwood.map_or(Zatoshis::ZERO, |_| (NOTE_VALUE - PAYMENT).unwrap()))
        .unwrap()
            - exp_fee)
            .unwrap();

        assert_eq!(step.input_count_in_pool(PoolType::SAPLING), 1);
        assert_eq!(step.balance().fee_required(), exp_fee);
        assert_eq!(step.balance().total(), (exp_fee + exp_change).unwrap());
        assert_eq!(step.transaction_request().total().unwrap(), Some(exp_paid));
        assert!(proposal.check_shielded_action_limits(&network).is_ok());
    }
}

/// An exact source can use a newer note when the oldest notes exceed the transaction size
/// bound, within the ZIP 218 action limits.
pub fn transfer_to_account_pq_reselects_exact_sources_within_the_size_bound(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    /// Old notes enough that their spends alone take twice the bound, and few enough to stay
    /// within the action limits.
    const OLD_NOTE_COUNT: usize = 100;
    const OLD_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
    let max_size = MaxTransactionSize::new(OLD_NOTE_COUNT * SPEND_DESCRIPTION_SIZE / 2)
        .expect("the bound is smaller than a block");
    let requested = (OLD_NOTE_VALUE * OLD_NOTE_COUNT as u64).unwrap();
    let mut values = vec![OLD_NOTE_VALUE; OLD_NOTE_COUNT];
    values.push(requested);
    let network = transfer_network_with(true, true);
    let (mut st, _) = funded_wallet_on(dsf, cache, network, &values);
    let account = st.test_account().unwrap().id();
    provision(st.wallet_mut(), account);
    let policy = ConfirmationsPolicy::MIN;
    let sources =
        PqTransferSources::new(None, Some(PqTransferAmount::Exact(requested)), None, None);

    let proposal = propose_move_to_pq_receiver(
        st.wallet(),
        &network,
        account,
        sources,
        policy,
        max_size,
        &st.full_spend_authority(),
    )
    .expect("a single newer Sapling note covers the exact source amount");

    let step = proposal.steps().first();
    assert_eq!(step.input_count_in_pool(PoolType::SAPLING), 1);
    assert_matches!(proposal.check_transaction_size(&network, max_size), Ok(()));
}
