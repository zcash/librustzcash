use std::{
    collections::{BTreeMap, HashSet},
    convert::Infallible,
    num::NonZeroU32,
};

use assert_matches::assert_matches;

use nonempty::NonEmpty;
use proptest::prelude::*;
use sapling::zip32::ExtendedSpendingKey;
use subtle::ConditionallySelectable;
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
};
use zcash_address::unified::{Zip273Receiver, Zip273Scheme};
use zcash_keys::{
    address::{Address, TransparentReceiver},
    keys::{
        ReceiverRequirement::{Allow, Require},
        UnifiedAddressRequest,
        transparent::{
            IncomingViewingKey as _, NonHardenedChildIndex, TransparentKeyScope,
            gap_limits::GapLimits, window::SETTLEMENT_DEPTH,
        },
    },
};
use zcash_primitives::{
    block::{Block, BlockHash, BlockHeaderData},
    transaction::{Transaction, TransactionData, TxVersion, fees::zip317},
};
use zcash_protocol::{
    PoolType,
    consensus::{BlockHeight, BranchId, COINBASE_MATURITY_BLOCKS, NetworkUpgrade, Parameters},
    local_consensus::LocalNetwork,
    value::{COIN, Zatoshis},
    zip315::{Epoch, NU7_DEFAULT_TX_EXPIRY_DELTA},
};
use zip321::{Payment, TransactionRequest};

#[cfg(feature = "transparent-key-import")]
use {
    crate::{
        data_api::{
            AccountBirthday,
            spend_authority::{
                AccountSpendAuthority, SpendAuthority, SpendingKeyCustody, StandalonePubkeys,
            },
            wallet,
        },
        wallet::TransparentAddressSource,
    },
    rand::{rand_core::UnwrapErr, rngs::SysRng},
    secp256k1::SecretKey,
    secrecy::Secret,
    std::collections::{BTreeSet, HashMap},
    zcash_primitives::transaction::fees::transparent::{
        InputSize, InputView as _, p2sh_input_serialized_len, sighash_info_size,
    },
    zcash_script::{descriptor::sh, pattern::check_multisig, script},
};

use super::TestAccount;
use crate::{
    data_api::{
        Account as _, AccountBalance, Balance, BlockMetadata, CoinbaseFilter, InputSource as _,
        MaxSpendMode, ScannedBlock, TargetValue, TransactionExpiry, TransactionStatus, WalletRead,
        WalletTest as _, WalletWrite,
        chain::ChainState,
        testing::{
            AddressType, DataStoreFactory, ShieldedPool, TestBuilder, TestCache, TestState,
            single_output_change_strategy,
        },
        wallet::{
            ConfirmationsPolicy, SpendPurpose, SpendingKeys, TargetHeight,
            decrypt_and_store_transaction,
            input_selection::{
                GreedyInputSelector, LockFilter, LockedInputPolicy, SpendPolicy,
                TransparentSpendPolicy,
            },
            propose_shielding,
        },
    },
    fees::{ChangeValue, StandardFeeRule, TransparentChangePolicy},
    proposal::MaxTransactionSize,
    scanning::{
        ScanningKeys, SpendIdentifiers,
        full::{decrypt_block, scan_block},
    },
    wallet::{Exposure, OvkPolicy, WalletTransparentOutput},
};

pub use super::pool::locking::transparent_note_locking;

/// Returns a strategy for a [`TransactionExpiry`], built from [`super::arb_expiry_height_field`].
///
/// Preconditions: None.
///
/// Inputs: None.
///
/// Outputs: the strategy, which generates [`TransactionExpiry::NEVER`] with non-negligible
/// weight.
///
/// Side effects: None.
pub fn arb_transaction_expiry() -> impl Strategy<Value = TransactionExpiry> {
    super::arb_expiry_height_field().prop_map(TransactionExpiry::from_expiry_height)
}

/// Mines and scans empty blocks until a payment mined at `paid_at` has [`SETTLEMENT_DEPTH`]
/// confirmations.
///
/// Preconditions: the block cache holds at least one block, and the wallet has scanned every
/// block of the block cache.
///
/// Inputs: the test state, and the height at which the payment is mined.
///
/// Outputs: None.
///
/// Side effects: mines and scans empty blocks up to height `paid_at + SETTLEMENT_DEPTH - 1`, if
/// the block cache ends below that height.
pub fn settle_payment_at<DSF>(
    st: &mut TestState<impl TestCache, <DSF as DataStoreFactory>::DataStore, LocalNetwork>,
    paid_at: BlockHeight,
) where
    DSF: DataStoreFactory,
{
    let tip = st.latest_cached_block().map_or(paid_at, |b| b.height());
    let settled_tip = paid_at + (SETTLEMENT_DEPTH - 1);
    if tip < settled_tip {
        let blocks = usize::try_from(u32::from(settled_tip) - u32::from(tip)).unwrap();
        for _ in 0..blocks {
            st.generate_empty_block();
        }
        st.scan_cached_blocks(tip + 1, blocks);
    }
}

/// Checks whether the transparent balance of the given test `account` is as `expected`
/// considering the `confirmations_policy`, in the wallet summary and in the balance of `taddr`,
/// which must be the only receiver of the account that holds transparent funds. Checks also that
/// the outputs that a payment may spend sum to the spendable value.
fn check_balance<DSF>(
    st: &TestState<impl TestCache, <DSF as DataStoreFactory>::DataStore, LocalNetwork>,
    account: &TestAccount<<DSF as DataStoreFactory>::Account>,
    taddr: &TransparentAddress,
    confirmations_policy: ConfirmationsPolicy,
    expected: &Balance,
) where
    DSF: DataStoreFactory,
{
    // Check the wallet summary returns the expected transparent balance.
    let summary = st
        .wallet()
        .get_wallet_summary(confirmations_policy, &st.full_spend_authority())
        .unwrap()
        .unwrap();
    let balance = summary.account_balances().get(&account.id()).unwrap();

    #[allow(deprecated)]
    let old_unshielded_value = balance.unshielded();
    assert_eq!(old_unshielded_value, expected.total());
    assert_eq!(balance.unshielded_regular_balance(), expected);
    assert_eq!(balance.unshielded_coinbase_balance(), &Balance::ZERO);
    assert_eq!(balance.unshielded_balance(), *expected);

    // Check the older APIs for consistency.
    let target_height = TargetHeight::from(st.wallet().chain_height().unwrap().unwrap() + 1);
    assert_eq!(
        st.wallet()
            .get_transparent_balances(
                account.id(),
                target_height,
                confirmations_policy,
                &st.full_spend_authority()
            )
            .unwrap()
            .get(&(*taddr).into())
            .map_or(Balance::ZERO, |(_, b)| *b),
        *expected,
    );
    assert_eq!(
        st.wallet()
            .get_spendable_transparent_outputs(
                &(*taddr).into(),
                target_height,
                confirmations_policy,
                SpendPurpose::Payment,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Policy(&LockedInputPolicy::Exclude),
                &st.full_spend_authority(),
            )
            .unwrap()
            .into_iter()
            .map(|utxo| utxo.value())
            .sum::<Option<Zatoshis>>(),
        Some(expected.spendable_value()),
    );
}

pub fn put_received_transparent_utxo<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug + PartialEq,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let birthday = st.test_account().unwrap().birthday().height();
    let account_id = st.test_account().unwrap().id();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    let height_1 = birthday + 12345;
    st.wallet_mut().update_chain_tip(height_1).unwrap();

    let bal_absent = st
        .wallet()
        .get_transparent_balances(
            account_id,
            TargetHeight::from(height_1 + 1),
            ConfirmationsPolicy::MIN,
            &st.full_spend_authority(),
        )
        .unwrap();
    assert!(bal_absent.is_empty());

    // Create a fake transparent output.
    let value = Zatoshis::const_from_u64(100000);
    let outpoint = OutPoint::fake();
    let txout = TxOut::new(value, taddr.script().into());

    // Pretend the output's transaction was mined at `height_1`.
    let utxo = WalletTransparentOutput::from_parts(
        outpoint.clone(),
        txout.clone(),
        Some(height_1),
        Some(account_id),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    let res0 = st.wallet_mut().put_received_transparent_utxo(&utxo);
    assert_matches!(res0, Ok(_));

    let target_height = TargetHeight::from(height_1 + 1);
    // Confirm that we see the output unspent as of `height_1`.
    assert_matches!(
        st.wallet().get_spendable_transparent_outputs(
            &(*taddr).into(),
            target_height,
            ConfirmationsPolicy::MIN,
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Policy(&LockedInputPolicy::Exclude), &st.full_spend_authority(),
        ).as_deref(),
        Ok([ret])
        if (ret.outpoint(), ret.txout(), ret.mined_height()) == (utxo.outpoint(), utxo.txout(), Some(height_1))
    );
    assert_matches!(
        st.wallet()
            .get_unspent_transparent_output(utxo.outpoint(), target_height),
        Ok(Some(ret))
        if (ret.outpoint(), ret.txout(), ret.mined_height()) == (utxo.outpoint(), utxo.txout(), Some(height_1))
    );

    // Change the mined height of the UTXO and upsert; we should get back
    // the same `UtxoId`.
    let height_2 = birthday + 34567;
    st.wallet_mut().update_chain_tip(height_2).unwrap();
    let utxo2 = WalletTransparentOutput::from_parts(
        outpoint,
        txout,
        Some(height_2),
        Some(account_id),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    let res1 = st.wallet_mut().put_received_transparent_utxo(&utxo2);
    assert_matches!(res1, Ok(id) if id == res0.unwrap());

    // Confirm that we no longer see any unspent outputs as of `height_1`.
    assert_matches!(
        st.wallet()
            .get_spendable_transparent_outputs(
                &(*taddr).into(),
                target_height,
                ConfirmationsPolicy::MIN,
                SpendPurpose::Shielding,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Policy(&LockedInputPolicy::Exclude),
                &st.full_spend_authority()
            )
            .as_deref(),
        Ok(&[])
    );

    // We can still look up the specific output, and it has the expected height.
    assert_matches!(
        st.wallet()
            .get_unspent_transparent_output(utxo2.outpoint(), target_height),
        Ok(Some(ret))
        if (ret.outpoint(), ret.txout(), ret.mined_height()) == (utxo2.outpoint(), utxo2.txout(), Some(height_2))
    );

    // If we include `height_2` then the output is returned.
    assert_matches!(
        st.wallet()
            .get_spendable_transparent_outputs(&(*taddr).into(), TargetHeight::from(height_2 + 1), ConfirmationsPolicy::MIN, SpendPurpose::Shielding, CoinbaseFilter::AllTransparentOutputs, LockFilter::Policy(&LockedInputPolicy::Exclude), &st.full_spend_authority())
            .as_deref(),
        Ok([ret]) if (ret.outpoint(), ret.txout(), ret.mined_height()) == (utxo.outpoint(), utxo.txout(), Some(height_2))
    );

    assert_matches!(
        st.wallet().get_transparent_balances(
            account_id,
            TargetHeight::from(height_2 + 1),
            ConfirmationsPolicy::MIN, &st.full_spend_authority()
        ),
        Ok(h) if h.get(&(*taddr).into()).map(|(_, b)| b.spendable_value()) == Some(value)
    );
}

/// Tests that an unmined UTXO received when the chain tip is one block below NU7 activation is
/// assumed to expire after the default expiry delta for the mempool height, which is the NU7
/// activation height.
pub fn put_received_unmined_utxo_uses_mempool_height_expiry_delta<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    /// The number of blocks between Sapling activation and NU7 activation on the test network.
    const NU7_ACTIVATION_OFFSET: u32 = 10;

    let sapling_activation = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activation_height(NetworkUpgrade::Sapling)
        .expect("the default test network activates Sapling");
    let nu7_activation = sapling_activation + NU7_ACTIVATION_OFFSET;
    let mut st = TestBuilder::new()
        .with_network(
            TestBuilder::<(), ()>::DEFAULT_NETWORK
                .activating_through(NetworkUpgrade::Nu6_3, sapling_activation)
                .and_then(|network| network.activating_through(NetworkUpgrade::Nu7, nu7_activation))
                .expect("the activation heights are in activation order"),
        )
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    st.wallet_mut()
        .update_chain_tip(nu7_activation - 1)
        .unwrap();

    let outpoint = OutPoint::fake();
    let utxo = WalletTransparentOutput::from_parts(
        outpoint.clone(),
        TxOut::new(Zatoshis::const_from_u64(100000), taddr.script().into()),
        None,
        Some(account_id),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // The output is unexpired at every target height up to the NU7 activation height plus the
    // NU7 default expiry delta, and expired above it.
    let last_unexpired_height = nu7_activation + NU7_DEFAULT_TX_EXPIRY_DELTA;
    assert_matches!(
        st.wallet()
            .get_transparent_output(&outpoint, Some(TargetHeight::from(last_unexpired_height))),
        Ok(Some(_))
    );
    assert_matches!(
        st.wallet().get_transparent_output(
            &outpoint,
            Some(TargetHeight::from(last_unexpired_height + 1))
        ),
        Ok(None)
    );
}

pub fn transparent_balance_across_shielding<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Initialize the wallet with chain data that has no shielded notes for us.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // The wallet starts out with zero balance.
    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::MIN,
        &Balance::ZERO,
    );

    // Create a fake transparent output.
    let value = Zatoshis::from_u64(100000).unwrap();
    let txout = TxOut::new(value, taddr.script().into());

    // Pretend the output was received in the chain tip.
    let height = st.wallet().chain_height().unwrap().unwrap();
    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        txout,
        Some(height),
        Some(account.id()),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // The wallet should detect the balance as available
    let mut zero_or_one_conf_value = Balance::ZERO;

    // add the spendable value to the expected balance
    zero_or_one_conf_value.add_spendable_value(value).unwrap();

    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::MIN,
        &zero_or_one_conf_value,
    );

    // Shield the output.
    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);
    let spending_keys = SpendingKeys::from_unified_spending_key(account.usk().clone());
    let txid = st
        .shield_transparent_funds(
            &input_selector,
            &change_strategy,
            value,
            &spending_keys,
            &[TransparentReceiver::from(*taddr)],
            account.id(),
            ConfirmationsPolicy::MIN,
        )
        .unwrap()[0];

    // The wallet should have zero transparent balance, because the shielding
    // transaction can be mined.
    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::MIN,
        &Balance::ZERO,
    );

    // Mine the shielding transaction.
    let (mined_height, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(mined_height, 1);

    // The wallet should still have zero transparent balance.
    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::MIN,
        &Balance::ZERO,
    );

    // Unmine the shielding transaction via a reorg.
    st.wallet_mut()
        .truncate_to_height(mined_height - 1)
        .unwrap();
    assert_eq!(st.wallet().chain_height().unwrap(), Some(mined_height - 1));

    // The wallet should still have zero transparent balance.
    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::MIN,
        &Balance::ZERO,
    );

    // Expire the shielding transaction.
    let expiry_height = st
        .wallet()
        .get_transaction(txid)
        .unwrap()
        .expect("Transaction exists in the wallet.")
        .expiry_height();
    st.wallet_mut().update_chain_tip(expiry_height).unwrap();

    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::MIN,
        &zero_or_one_conf_value,
    );
}

/// Regression test for [PRO-291]: shielding a transparent balance composed of many P2PKH
/// UTXOs must not fail with `ChangeRequired` due to fee disagreement between the proposal
/// and builder layers.
///
/// At 150 P2PKH inputs the proposal-time fee computation (which uses
/// `STANDARD_P2PKH = 150` bytes per input) starts to diverge from the builder-time
/// fee computation (which historically used the actual serialized size, 149 bytes per
/// input) due to the `ceildiv(t_in_total_size, 150)` term in the ZIP 317 fee formula.
/// The discrepancy grows by one logical action (5000 zats) for every additional 150
/// inputs.
///
/// [PRO-291]: https://linear.app/zodl/issue/PRO-291
pub fn shielding_many_transparent_utxos<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    // Choose enough UTXOs to cross the first ceildiv(_, 150) boundary.
    const NUM_UTXOS: usize = 160;
    // Per-UTXO value comfortably above the marginal fee so none are treated as dust.
    const PER_UTXO: u64 = 100_000;

    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Initialize the wallet with chain data that has no shielded notes for us.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10_000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // Add many distinct P2PKH UTXOs to the wallet, all at the same transparent address.
    let value = Zatoshis::const_from_u64(PER_UTXO);
    let txout = TxOut::new(value, taddr.script().into());
    let height = st.wallet().chain_height().unwrap().unwrap();
    for i in 0..NUM_UTXOS {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&(i as u32).to_le_bytes());
        let outpoint = OutPoint::new(hash, 0);
        let utxo = WalletTransparentOutput::from_parts(
            outpoint,
            txout.clone(),
            Some(height),
            Some(account.id()),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    // Shield the transparent balance.
    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);
    let spending_keys = SpendingKeys::from_unified_spending_key(account.usk().clone());
    let txids = st
        .shield_transparent_funds(
            &input_selector,
            &change_strategy,
            value,
            &spending_keys,
            &[TransparentReceiver::from(*taddr)],
            account.id(),
            ConfirmationsPolicy::MIN,
        )
        .expect("shielding many P2PKH UTXOs should succeed");
    assert_eq!(txids.len(), 1);

    // After shielding, the transparent balance should be zero.
    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::MIN,
        &Balance::ZERO,
    );
}

/// Tests that a shielding transaction larger than the default relay limit, and proposed under
/// the block-size bound, is built: the build entry point bounds a transaction by the block size,
/// not by the bound the proposal was made under.
pub fn shielding_beyond_the_relay_limit_builds<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    /// More P2PKH inputs than fit in a transaction of the default relay limit.
    const NUM_UTXOS: usize =
        MaxTransactionSize::ZIP_273_DEFAULT.bytes() / zip317::P2PKH_STANDARD_INPUT_SIZE + 1;
    /// A share of the block that holds `NUM_UTXOS` inputs.
    const BLOCK_SPACE_PERCENT: u32 = 20;
    /// Per-UTXO value comfortably above the marginal fee, so none is treated as dust.
    const PER_UTXO: u64 = 100_000;

    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10_000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    st.scan_cached_blocks(start_height, 1);

    let value = Zatoshis::const_from_u64(PER_UTXO);
    let txout = TxOut::new(value, taddr.script().into());
    let height = st.wallet().chain_height().unwrap().unwrap();
    for i in 0..NUM_UTXOS {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&(i as u32).to_le_bytes());
        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::new(hash, 0),
            txout.clone(),
            Some(height),
            Some(account.id()),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    let input_selector =
        GreedyInputSelector::new().with_shielding_block_space_percent(BLOCK_SPACE_PERCENT);
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);
    let network = *st.network();
    let spend_authority = st.full_spend_authority();
    let proposal = propose_shielding::<_, _, _, _, Infallible>(
        st.wallet_mut(),
        &network,
        &input_selector,
        &change_strategy,
        value,
        &[TransparentReceiver::from(*taddr)],
        account.id(),
        ConfirmationsPolicy::MIN,
        CoinbaseFilter::AllTransparentOutputs,
        MaxTransactionSize::BLOCK,
        None,
        &spend_authority,
    )
    .expect("the block-size bound admits the shielding transaction");
    assert!(
        proposal.estimated_serialized_size(&network) > MaxTransactionSize::ZIP_273_DEFAULT.bytes()
    );

    let txids = st.create_proposed_transactions::<Infallible, _, Infallible, _>(
        account.usk(),
        OvkPolicy::Sender,
        &proposal,
    );

    assert_matches!(txids, Ok(txids) if txids.len() == 1);
}

/// Verifies that `InputSource::get_spendable_transparent_outputs_for_addresses` returns the
/// spendable outputs for a *set* of addresses in a single call, equivalent to the union of
/// per-address queries, and honours subset and empty requests.
pub fn get_spendable_transparent_outputs_for_addresses<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let birthday = st.test_account().unwrap().birthday().height();

    let height_1 = birthday + 12345;
    st.wallet_mut().update_chain_tip(height_1).unwrap();

    // Obtain three distinct transparent receivers for the account.
    let mut taddrs = Vec::new();
    while taddrs.len() < 3 {
        let (ua, _) = st
            .wallet_mut()
            .get_next_available_address(
                account_id,
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
            )
            .unwrap()
            .expect("an address should be available within the gap limit");
        if let Some(taddr) = ua.transparent().and_then(TransparentReceiver::legacy) {
            taddrs.push(*taddr);
        }
    }

    // Place one distinct UTXO at each address.
    let value = Zatoshis::const_from_u64(100_000);
    for (i, taddr) in taddrs.iter().enumerate() {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&(i as u32).to_le_bytes());
        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::new(hash, 0),
            TxOut::new(value, taddr.script().into()),
            Some(height_1),
            Some(account_id),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    let target_height = TargetHeight::from(height_1 + 1);
    let sorted = |mut v: Vec<TransparentAddress>| {
        v.sort();
        v
    };

    // The batched query over all three addresses returns one output per address.
    let receivers = taddrs
        .iter()
        .copied()
        .map(TransparentReceiver::from)
        .collect::<Vec<_>>();
    let all = st
        .wallet()
        .get_spendable_transparent_outputs_for_addresses(
            &receivers,
            target_height,
            ConfirmationsPolicy::MIN,
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            &st.full_spend_authority(),
        )
        .unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(
        sorted(all.iter().map(|u| *u.recipient_address()).collect()),
        sorted(taddrs.clone()),
    );

    // It is equivalent to the union of per-address queries.
    let mut per_address = Vec::new();
    for receiver in &receivers {
        per_address.extend(
            st.wallet()
                .get_spendable_transparent_outputs(
                    receiver,
                    target_height,
                    ConfirmationsPolicy::MIN,
                    SpendPurpose::Shielding,
                    CoinbaseFilter::AllTransparentOutputs,
                    LockFilter::Policy(&LockedInputPolicy::Exclude),
                    &st.full_spend_authority(),
                )
                .unwrap(),
        );
    }
    assert_eq!(
        sorted(all.iter().map(|u| *u.recipient_address()).collect()),
        sorted(per_address.iter().map(|u| *u.recipient_address()).collect()),
    );

    // A subset request returns only the requested address's output.
    let subset_receivers = &receivers[..1];
    let subset = st
        .wallet()
        .get_spendable_transparent_outputs_for_addresses(
            subset_receivers,
            target_height,
            ConfirmationsPolicy::MIN,
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            &st.full_spend_authority(),
        )
        .unwrap();
    assert_eq!(subset.len(), 1);
    assert_eq!(subset[0].recipient_address(), &taddrs[0]);

    // An empty request returns no outputs.
    assert!(
        st.wallet()
            .get_spendable_transparent_outputs_for_addresses(
                &[],
                target_height,
                ConfirmationsPolicy::MIN,
                SpendPurpose::Shielding,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Policy(&LockedInputPolicy::Exclude),
                &st.full_spend_authority(),
            )
            .unwrap()
            .is_empty()
    );
}

/// Verifies that a shielding proposal caps the number of transparent inputs in a single
/// transaction to the selector's configured fraction of block space, selecting the highest-value
/// UTXOs first and leaving the remainder unspent.
pub fn shielding_transparent_input_cap<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    // At 1% of block space the cap is (2_000_000 * 1 / 100) / 150 = 133 inputs.
    const BLOCK_SPACE_PERCENT: u32 = 1;
    const CAP: usize = 133;
    const NUM_UTXOS: usize = CAP + 7; // 140; the 7 smallest must be dropped.
    const BASE: u64 = 100_000;
    const STEP: u64 = 1_000;

    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Initialize the wallet with chain data that has no shielded notes for us.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10_000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // Add `NUM_UTXOS` distinct-value P2PKH UTXOs at the same transparent address, so that
    // largest-first selection is unambiguous.
    let height = st.wallet().chain_height().unwrap().unwrap();
    for i in 0..NUM_UTXOS {
        let value = Zatoshis::const_from_u64(BASE + (i as u64) * STEP);
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&(i as u32).to_le_bytes());
        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::new(hash, 0),
            TxOut::new(value, taddr.script().into()),
            Some(height),
            Some(account.id()),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    // Propose shielding with a 1%-of-block-space input cap.
    let input_selector =
        GreedyInputSelector::new().with_shielding_block_space_percent(BLOCK_SPACE_PERCENT);
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);
    let proposal = st
        .propose_shielding(
            &input_selector,
            &change_strategy,
            Zatoshis::const_from_u64(BASE),
            &[TransparentReceiver::from(*taddr)],
            account.id(),
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
        )
        .expect("shielding proposal should succeed");

    let inputs = proposal.steps().first().transparent_inputs();
    assert_eq!(
        inputs.len(),
        CAP,
        "the number of transparent inputs should be capped",
    );

    // The selected inputs must be the `CAP` highest-value UTXOs: the `NUM_UTXOS - CAP` smallest
    // are dropped, so the smallest selected value is `BASE + (NUM_UTXOS - CAP) * STEP`.
    let min_selected = inputs.iter().map(|u| u.value()).min().unwrap();
    assert_eq!(
        min_selected,
        Zatoshis::const_from_u64(BASE + ((NUM_UTXOS - CAP) as u64) * STEP),
        "the lowest-value UTXOs should be the ones left unspent",
    );
}

/// This test attempts to verify that transparent funds spendability is
/// accounted for properly given the different minimum confirmations values
/// that can be set when querying for balances.
pub fn transparent_balance_spendability<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Initialize the wallet with chain data that has no shielded notes for us.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // The wallet starts out with zero balance.
    check_balance::<DSF>(
        &st as &TestState<_, DSF::DataStore, _>,
        &account,
        taddr,
        ConfirmationsPolicy::MIN,
        &Balance::ZERO,
    );

    // Create a fake transparent output.
    let value = Zatoshis::from_u64(100000).unwrap();
    let txout = TxOut::new(value, taddr.script().into());

    // Pretend the output was received in the chain tip.
    let height = st.wallet().chain_height().unwrap().unwrap();
    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        txout,
        Some(height),
        Some(account.id()),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // The wallet should detect the balance as available
    let mut zero_or_one_conf_value = Balance::ZERO;

    // add the spendable value to the expected balance
    zero_or_one_conf_value.add_spendable_value(value).unwrap();

    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::MIN,
        &zero_or_one_conf_value,
    );

    // now if we increase the number of confirmations our spendable balance should
    // be zero and the total balance equal to `value`
    let mut not_confirmed_yet_value = Balance::ZERO;

    not_confirmed_yet_value
        .add_pending_spendable_value(value)
        .unwrap();

    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::new_symmetrical_unchecked(2, false),
        &not_confirmed_yet_value,
    );

    // Add one extra block
    st.generate_empty_block();

    // Scan that block
    st.scan_cached_blocks(height, 1);

    // now we generate one more block and the balance should be the same as when the
    // check_balance function was called with zero or one confirmation.
    st.generate_empty_block();
    st.scan_cached_blocks(height + 1, 1);

    check_balance::<DSF>(
        &st,
        &account,
        taddr,
        ConfirmationsPolicy::new_symmetrical_unchecked(2, true),
        &zero_or_one_conf_value,
    );
}

/// Constructs a fake transparent-only coinbase transaction paying `value` to `taddr`.
///
/// The result is a structurally valid coinbase transaction (a single input spending the null
/// outpoint), which causes the receiving wallet to classify it as coinbase when it is stored
/// via [`decrypt_and_store_transaction`]. The `lock_time` parameter has no consensus meaning
/// here; distinct values may be used to give otherwise-identical coinbase transactions
/// distinct txids.
pub(crate) fn fake_transparent_coinbase_tx(
    lock_time: u32,
    value: Zatoshis,
    taddr: &TransparentAddress,
) -> Transaction {
    let coinbase_bundle = Bundle::from_legacy_parts(
        vec![TxIn::from_parts(
            OutPoint::NULL,
            Script::default(),
            u32::MAX,
        )],
        vec![TxOut::new(value, taddr.script().into())],
        Authorized,
    );

    TransactionData::<zcash_primitives::transaction::Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        lock_time,
        // Coinbase transactions do not expire.
        BlockHeight::from(0),
        // Coinbase transactions burn nothing.
        Some(coinbase_bundle),
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap()
}

/// Retrieves the [`AccountBalance`] for the given test account from the wallet summary.
fn get_account_balance<DSF>(
    st: &TestState<impl TestCache, <DSF as DataStoreFactory>::DataStore, LocalNetwork>,
    account: &TestAccount<<DSF as DataStoreFactory>::Account>,
    confirmations_policy: ConfirmationsPolicy,
) -> AccountBalance
where
    DSF: DataStoreFactory,
{
    let summary = st
        .wallet()
        .get_wallet_summary(confirmations_policy, &st.full_spend_authority())
        .unwrap()
        .unwrap();
    summary
        .account_balances()
        .get(&account.id())
        .unwrap()
        .clone()
}

/// Verifies that transparent funds are reported in the correct `AccountBalance` bucket
/// (regular vs. coinbase), that immature coinbase value is reported as pending rather than
/// spendable, and that it becomes spendable upon reaching coinbase maturity. At each step, the
/// balance of the receiver that holds the funds, from [`WalletRead::get_transparent_balances`],
/// equals the account's combined transparent balance.
pub fn transparent_coinbase_balance_split<DSF>(ds_factory: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();
    // Checks that the receiver's balance equals the account's combined transparent balance,
    // which the receiver holds alone.
    let check_receiver_balance =
        |st: &TestState<_, DSF::DataStore, LocalNetwork>,
         confirmations_policy: ConfirmationsPolicy| {
            let target_height =
                TargetHeight::from(st.wallet().chain_height().unwrap().unwrap() + 1);
            assert_eq!(
                st.wallet()
                    .get_transparent_balances(
                        account.id(),
                        target_height,
                        confirmations_policy,
                        &st.full_spend_authority()
                    )
                    .unwrap()
                    .get(&(*taddr).into())
                    .map(|(_, balance)| *balance),
                Some(
                    get_account_balance::<DSF>(st, &account, confirmations_policy)
                        .unshielded_balance()
                ),
            );
        };

    // Mine a coinbase output paying the wallet's transparent address at tx index 0.
    let coinbase_value = Zatoshis::const_from_u64(625_000_000);
    let coinbase_tx = fake_transparent_coinbase_tx(0, coinbase_value, taddr);
    let (h, _) = st.generate_next_block_from_tx(0, &coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), &coinbase_tx, Some(h)).unwrap();

    // Immature coinbase: the value is pending spendability in the coinbase bucket, not
    // spendable; the regular bucket is untouched.
    let balance = get_account_balance::<DSF>(&st, &account, ConfirmationsPolicy::MIN);
    assert_eq!(
        balance.unshielded_coinbase_balance().spendable_value(),
        Zatoshis::ZERO
    );
    assert_eq!(
        balance
            .unshielded_coinbase_balance()
            .value_pending_spendability(),
        coinbase_value
    );
    assert_eq!(balance.unshielded_regular_balance(), &Balance::ZERO);
    check_receiver_balance(&st, ConfirmationsPolicy::MIN);

    // The same holds when the confirmations policy itself is not yet satisfied (the coinbase
    // output has only one confirmation here), which exercises the pending-balance query.
    let balance = get_account_balance::<DSF>(
        &st,
        &account,
        ConfirmationsPolicy::new_symmetrical_unchecked(2, false),
    );
    assert_eq!(
        balance.unshielded_coinbase_balance().spendable_value(),
        Zatoshis::ZERO
    );
    assert_eq!(
        balance
            .unshielded_coinbase_balance()
            .value_pending_spendability(),
        coinbase_value
    );
    assert_eq!(balance.unshielded_regular_balance(), &Balance::ZERO);
    check_receiver_balance(
        &st,
        ConfirmationsPolicy::new_symmetrical_unchecked(2, false),
    );

    // Receive a regular (non-coinbase) UTXO. This output's transaction has no known tx_index,
    // so it must be classified as regular (non-coinbase) funds.
    let regular_value = Zatoshis::const_from_u64(100_000);
    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        TxOut::new(regular_value, taddr.script().into()),
        Some(h),
        Some(account.id()),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // Mixed state: the regular value is spendable, the coinbase value remains pending, and the
    // combined accessors report the sums of the two buckets.
    let balance = get_account_balance::<DSF>(&st, &account, ConfirmationsPolicy::MIN);
    assert_eq!(
        balance.unshielded_regular_balance().spendable_value(),
        regular_value
    );
    assert_eq!(
        balance
            .unshielded_coinbase_balance()
            .value_pending_spendability(),
        coinbase_value
    );
    assert_eq!(
        balance.unshielded_balance(),
        (*balance.unshielded_regular_balance() + *balance.unshielded_coinbase_balance()).unwrap()
    );
    #[allow(deprecated)]
    let unshielded = balance.unshielded();
    assert_eq!(unshielded, (regular_value + coinbase_value).unwrap());
    assert_eq!(balance.total(), (regular_value + coinbase_value).unwrap());
    check_receiver_balance(&st, ConfirmationsPolicy::MIN);

    // Once the coinbase output reaches maturity, its value moves from pending to spendable.
    for _ in 0..COINBASE_MATURITY_BLOCKS {
        st.generate_empty_block();
    }
    st.scan_cached_blocks(h + 1, COINBASE_MATURITY_BLOCKS as usize);

    let balance = get_account_balance::<DSF>(&st, &account, ConfirmationsPolicy::MIN);
    assert_eq!(
        balance.unshielded_coinbase_balance().spendable_value(),
        coinbase_value
    );
    assert_eq!(
        balance
            .unshielded_coinbase_balance()
            .value_pending_spendability(),
        Zatoshis::ZERO
    );
    assert_eq!(
        balance.unshielded_regular_balance().spendable_value(),
        regular_value
    );
    assert_eq!(balance.total(), (regular_value + coinbase_value).unwrap());
    check_receiver_balance(&st, ConfirmationsPolicy::MIN);
}

/// Verifies that dust-valued (uneconomic) transparent outputs are reported in the
/// `uneconomic_value` field of the correct `AccountBalance` bucket (regular vs. coinbase).
pub fn transparent_coinbase_balance_dust<DSF>(ds_factory: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let dust_value = Zatoshis::const_from_u64(1000);
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    assert!(dust_value <= zip317::marginal_fee(st.network(), account.birthday().height() + 1));
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Mine a dust coinbase output paying the wallet's transparent address at tx index 0.
    let coinbase_tx = fake_transparent_coinbase_tx(0, dust_value, taddr);
    let (h, _) = st.generate_next_block_from_tx(0, &coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), &coinbase_tx, Some(h)).unwrap();

    // Receive a dust regular (non-coinbase) UTXO.
    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        TxOut::new(dust_value, taddr.script().into()),
        Some(h),
        Some(account.id()),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // Each dust output lands in the uneconomic value of its own bucket, and contributes to
    // neither spendable nor pending value.
    let balance = get_account_balance::<DSF>(&st, &account, ConfirmationsPolicy::MIN);
    assert_eq!(
        balance.unshielded_regular_balance().uneconomic_value(),
        dust_value
    );
    assert_eq!(
        balance.unshielded_coinbase_balance().uneconomic_value(),
        dust_value
    );
    assert_eq!(
        balance.uneconomic_value(),
        (dust_value + dust_value).unwrap()
    );
    assert_eq!(
        balance.unshielded_balance().spendable_value(),
        Zatoshis::ZERO
    );
    assert_eq!(
        balance.unshielded_balance().value_pending_spendability(),
        Zatoshis::ZERO
    );
    assert_eq!(balance.total(), Zatoshis::ZERO);

    // Dust classification takes precedence over coinbase maturity: after the coinbase output
    // matures, its value remains uneconomic rather than becoming spendable.
    for _ in 0..COINBASE_MATURITY_BLOCKS {
        st.generate_empty_block();
    }
    st.scan_cached_blocks(h + 1, COINBASE_MATURITY_BLOCKS as usize);

    let balance = get_account_balance::<DSF>(&st, &account, ConfirmationsPolicy::MIN);
    assert_eq!(
        balance.unshielded_coinbase_balance().uneconomic_value(),
        dust_value
    );
    assert_eq!(
        balance.unshielded_coinbase_balance().spendable_value(),
        Zatoshis::ZERO
    );
}

/// The wallet classifies a transparent output as uneconomic by the ZIP 317 marginal fee in effect
/// at the target height: an output worth the marginal fee before the fee reduction height of
/// [ZIP 2009] is reported as uneconomic and left out of selection while the target height is
/// below that height, and is spendable from it.
///
/// [ZIP 2009]: https://zips.z.cash/zip-2009
pub fn transparent_dust_threshold_follows_marginal_fee_at_target_height<DSF>(
    ds_factory: DSF,
    cache: impl TestCache,
) where
    DSF: DataStoreFactory,
{
    let network = super::pool::nu7_activating_network();
    // On a regtest network the fee reduction takes effect at NU7 activation.
    let reduction_height = network
        .activation_height(NetworkUpgrade::Nu7)
        .expect("the test network activates NU7");
    let value = zip317::marginal_fee(&network, reduction_height - 1);
    assert!(value > zip317::marginal_fee(&network, reduction_height));

    let mut st = TestBuilder::new()
        .with_network(network)
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Receive the output in the first block, well below the reduction height.
    let received_height = st.generate_and_scan_empty_blocks(1);
    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        TxOut::new(value, taddr.script().into()),
        Some(received_height),
        Some(account.id()),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // Advance the tip to two blocks below the reduction, so that the next transaction targets the
    // block before it.
    let blocks_to_add = u32::from(reduction_height) - 2 - u32::from(received_height);
    let tip = st.generate_and_scan_empty_blocks(
        usize::try_from(blocks_to_add).expect("block count fits in a usize"),
    );
    assert_eq!(tip, reduction_height - 2);

    macro_rules! assert_classified {
        ($uneconomic:expr, $spendable:expr) => {{
            let policy = ConfirmationsPolicy::MIN;
            let tip = st.wallet().chain_height().unwrap().unwrap();
            let target_height = TargetHeight::from(tip + 1);
            let balance = get_account_balance::<DSF>(&st, &account, policy);
            assert_eq!(
                balance.unshielded_regular_balance().uneconomic_value(),
                $uneconomic
            );
            assert_eq!(
                balance.unshielded_regular_balance().spendable_value(),
                $spendable
            );
            let address_balance = st
                .wallet()
                .get_transparent_balances(
                    account.id(),
                    target_height,
                    policy,
                    &st.full_spend_authority(),
                )
                .unwrap()
                .get(&(*taddr).into())
                .cloned()
                .map(|(_, balance)| balance);
            assert_eq!(
                address_balance.map_or(Zatoshis::ZERO, |b| b.uneconomic_value()),
                $uneconomic
            );
            assert_eq!(
                address_balance.map_or(Zatoshis::ZERO, |b| b.spendable_value()),
                $spendable
            );
            assert_eq!(
                st.wallet()
                    .get_spendable_transparent_outputs(
                        &(*taddr).into(),
                        target_height,
                        policy,
                        SpendPurpose::Shielding,
                        CoinbaseFilter::AllTransparentOutputs,
                        LockFilter::Policy(&LockedInputPolicy::Exclude),
                        &st.full_spend_authority(),
                    )
                    .unwrap()
                    .into_iter()
                    .map(|utxo| utxo.value())
                    .sum::<Option<Zatoshis>>(),
                Some($spendable),
            );
            assert_eq!(
                st.wallet()
                    .select_spendable_transparent_outputs(
                        account.id(),
                        target_height,
                        TxVersion::suggested_for_height(
                            st.network(),
                            BlockHeight::from(target_height)
                        ),
                        policy,
                        CoinbaseFilter::AllTransparentOutputs,
                        None,
                        TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                        usize::MAX,
                        &StandardFeeRule::Zip317,
                        LockFilter::Policy(&LockedInputPolicy::Exclude),
                        &st.full_spend_authority(),
                    )
                    .unwrap()
                    .into_iter()
                    .map(|utxo| utxo.value())
                    .sum::<Option<Zatoshis>>(),
                Some($spendable),
            );
        }};
    }

    // Below the reduction height, the output is uneconomic.
    assert_classified!(value, Zatoshis::ZERO);

    // From the reduction height, it is spendable.
    let tip = st.generate_and_scan_empty_blocks(1);
    assert_eq!(tip, reduction_height - 1);
    assert_classified!(Zatoshis::ZERO, value);
}

pub fn gap_limits<DSF>(ds_factory: DSF, cache: impl TestCache, gap_limits: GapLimits)
where
    DSF: DataStoreFactory,
    <DSF as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_gap_limits(gap_limits)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let test_account = st.test_account().cloned().unwrap();
    let account_uuid = test_account.account().id();
    let ufvk = test_account.account().ufvk().unwrap().clone();

    // The gap limits govern the BIP 44 receivers, so the counts below leave out any
    // post-quantum receiver of the account.

    let external_taddrs = st
        .wallet()
        .get_transparent_receivers(account_uuid, false, true)
        .unwrap()
        .into_iter()
        .filter(|(receiver, _)| receiver.legacy().is_some())
        .collect::<Vec<_>>();
    assert_eq!(
        u32::try_from(external_taddrs.len()).unwrap(),
        gap_limits.external().get()
    );
    let internal_taddrs = st
        .wallet()
        .get_transparent_receivers(account_uuid, true, false)
        .unwrap()
        .into_iter()
        .filter(|(receiver, _)| receiver.legacy().is_some())
        .collect::<Vec<_>>();
    assert_eq!(
        u32::try_from(internal_taddrs.len()).unwrap(),
        gap_limits.external().get() + gap_limits.internal().get()
    );
    let ephemeral_taddrs = st
        .wallet()
        .get_known_ephemeral_addresses(account_uuid, None)
        .unwrap();
    assert_eq!(
        u32::try_from(ephemeral_taddrs.len()).unwrap(),
        gap_limits.ephemeral().get()
    );

    // Add some funds to the wallet
    let (h0, _, _) = st.generate_next_block(
        &ufvk.sapling().unwrap(),
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(1000000),
    );
    st.scan_cached_blocks(h0, 1);

    // The previous operation was shielded-only, but unified address usage within the
    // valid transparent child index range still count towards the gap limit, so this
    // updates the gap limit by the index of the default Sapling receiver
    let external_taddrs = st
        .wallet()
        .get_transparent_receivers(account_uuid, false, true)
        .unwrap()
        .into_iter()
        .filter(|(receiver, _)| receiver.legacy().is_some())
        .collect::<Vec<_>>();
    assert_eq!(
        u32::try_from(external_taddrs.len()).unwrap(),
        gap_limits.external().get()
            + (u32::try_from(ufvk.sapling().unwrap().default_address().0).unwrap() + 1)
    );

    // Pick an address half way through the set of external taddrs
    let external_taddrs_sorted = external_taddrs
        .into_iter()
        .filter_map(|(addr, meta)| meta.address_index().map(|i| (i, addr)))
        .collect::<BTreeMap<_, _>>();
    let to = Address::from(
        *external_taddrs_sorted
            .get(&NonHardenedChildIndex::from_index(4).unwrap())
            .expect("An address exists at index 4."),
    )
    .to_zcash_address(st.network());

    // Create a transaction & scan the block. Since the txid corresponds to one our wallet
    // generated, this should cause the gap limit to be bumped (generating addresses with index
    // 10..15)
    let txids = st
        .create_standard_transaction(&test_account, to, Zatoshis::const_from_u64(20000))
        .unwrap();
    let (h1, _) = st.generate_next_block_including(txids.head);

    // At this point, the transaction has been created, but since it has not been mined it does
    // not cause an update to the gap limit; we have to wait for the transaction to actually be
    // mined or we could bump the gap limit too soon and start generating addresses that will
    // never be inspected on wallet recovery.
    let external_taddrs = st
        .wallet()
        .get_transparent_receivers(account_uuid, false, true)
        .unwrap()
        .into_iter()
        .filter(|(receiver, _)| receiver.legacy().is_some())
        .collect::<Vec<_>>();
    assert_eq!(
        u32::try_from(external_taddrs.len()).unwrap(),
        gap_limits.external().get()
            + (u32::try_from(ufvk.sapling().unwrap().default_address().0).unwrap() + 1)
    );

    // Mine the block, then use `decrypt_and_store_transaction` to ensure that the wallet sees
    // the transaction as mined (since transparent handling doesn't get this from
    // `scan_cached_blocks`)
    st.scan_cached_blocks(h1, 1);
    let tx = st.wallet().get_transaction(txids.head).unwrap().unwrap();
    decrypt_and_store_transaction(&st.network().clone(), st.wallet_mut(), &tx, Some(h1)).unwrap();

    // Now that the transaction has been mined, the gap limit should have increased.
    let external_taddrs = st
        .wallet()
        .get_transparent_receivers(account_uuid, false, true)
        .unwrap()
        .into_iter()
        .filter(|(receiver, _)| receiver.legacy().is_some())
        .collect::<Vec<_>>();
    assert_eq!(
        u32::try_from(external_taddrs.len()).unwrap(),
        gap_limits.external().get() + 5
    );

    // The utxo query height should be equal to the minimum mined height among transactions
    // sent to any of the set of {addresses in the gap limit range | address prior to the gap}.
    let query_height = st.wallet().utxo_query_height(account_uuid).unwrap();
    assert_eq!(query_height, h0);
}

/// The value with which [`pay_external_index_zero_and_fill_issue_window`] funds the test
/// account on regtest: enough for the payment and its fee.
const FILL_ISSUE_WINDOW_FUNDING: Zatoshis = Zatoshis::const_from_u64(COIN / 100);

/// The value that [`pay_external_index_zero_and_fill_issue_window`] pays to external index 0.
const FILL_ISSUE_WINDOW_PAYMENT: Zatoshis = Zatoshis::const_from_u64(COIN / 5_000);

/// Funds the test account, pays its external transparent address at index 0 in a new block,
/// and issues every other index of the external issue window while that payment is unsettled.
///
/// The funding output goes to the internal Sapling receiver of the account, so the payment to
/// index 0 is the only use of an external index.
///
/// Preconditions: `st` holds a test account whose UFVK has Sapling and P2PKH items, whose
/// default Sapling address has a diversifier index below the external gap limit, and whose
/// wallet uses `gap_limits`.
///
/// Inputs:
/// - `st`, `gap_limits`: the test state and its gap limits.
/// - `is_reached_gap_limit`: returns `true` if and only if the error is the backend's "reached
///   gap limit" error for the external scope with the given first index past the window.
///
/// Outputs: the height of the block that holds the payment.
///
/// Side effects: mines and scans two blocks; issues each external address in `[1, W)` except
/// the one at the index of the default address, which account creation issued, where `W` is
/// the external gap limit. Panics if the wallet issues an index other than the next one that
/// it has not issued, or if a further request does not fail with the "reached gap limit" error
/// at index `W`.
pub fn pay_external_index_zero_and_fill_issue_window<DSF>(
    st: &mut TestState<impl TestCache, <DSF as DataStoreFactory>::DataStore, LocalNetwork>,
    gap_limits: &GapLimits,
    is_reached_gap_limit: impl Fn(&<DSF as DataStoreFactory>::DsError, u32) -> bool,
) -> BlockHeight
where
    DSF: DataStoreFactory,
{
    let test_account = st.test_account().cloned().unwrap();
    let account_uuid = test_account.account().id();
    let ufvk = test_account.account().ufvk().unwrap().clone();
    let p2pkh_request = UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require);

    let (h0, _, _) = st.generate_next_block(
        &ufvk.sapling().unwrap(),
        AddressType::Internal,
        FILL_ISSUE_WINDOW_FUNDING,
    );
    st.scan_cached_blocks(h0, 1);
    let index_0 = ufvk
        .p2pkh()
        .unwrap()
        .derive_external_ivk()
        .unwrap()
        .derive_address(NonHardenedChildIndex::ZERO)
        .unwrap();
    let txids = st
        .create_standard_transaction(
            &test_account,
            Address::from(index_0).to_zcash_address(st.network()),
            FILL_ISSUE_WINDOW_PAYMENT,
        )
        .unwrap();
    let (h1, _) = st.generate_next_block_including(txids.head);
    st.scan_cached_blocks(h1, 1);
    let tx = st.wallet().get_transaction(txids.head).unwrap().unwrap();
    decrypt_and_store_transaction(&st.network().clone(), st.wallet_mut(), &tx, Some(h1)).unwrap();

    // The payment is mined but unsettled, so the issue window still starts at index 0. The
    // payment issued index 0 and account creation issued the index of the default address, so
    // the wallet issues the other indices below `W` and then reports that the window is full.
    let default_index = u32::try_from(ufvk.sapling().unwrap().default_address().0).unwrap();
    assert!(default_index < gap_limits.external().get());
    for expected in (1..gap_limits.external().get()).filter(|i| *i != default_index) {
        let (_, j) = st
            .wallet_mut()
            .get_next_available_address(account_uuid, p2pkh_request)
            .unwrap()
            .unwrap();
        assert_eq!(u32::try_from(j).unwrap(), expected);
    }
    assert_matches!(
        st.wallet_mut()
            .get_next_available_address(account_uuid, p2pkh_request),
        Err(e) if is_reached_gap_limit(&e, gap_limits.external().get())
    );
    h1
}

/// Tests that an external address beyond the issue window is issued only after a payment to an
/// earlier address has [`SETTLEMENT_DEPTH`] confirmations, even though the wallet watches it as
/// soon as the payment is mined.
///
/// The `is_reached_gap_limit` predicate is that of
/// [`pay_external_index_zero_and_fill_issue_window`].
pub fn issue_window_follows_settled_payments<DSF>(
    ds_factory: DSF,
    cache: impl TestCache,
    is_reached_gap_limit: impl Fn(&<DSF as DataStoreFactory>::DsError, u32) -> bool,
) where
    DSF: DataStoreFactory,
{
    let gap_limits = GapLimits::default();
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_gap_limits(gap_limits)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let account_uuid = st.test_account().cloned().unwrap().account().id();
    let h1 = pay_external_index_zero_and_fill_issue_window::<DSF>(
        &mut st,
        &gap_limits,
        &is_reached_gap_limit,
    );
    let p2pkh_request = UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require);

    // One block short of SETTLEMENT_DEPTH confirmations, the payment is unsettled and the
    // window is still full.
    let unsettled_blocks = SETTLEMENT_DEPTH - 2;
    for _ in 0..unsettled_blocks {
        st.generate_empty_block();
    }
    st.scan_cached_blocks(h1 + 1, usize::try_from(unsettled_blocks).unwrap());
    assert_eq!(
        st.latest_cached_block().map(|b| b.height()),
        Some(h1 + unsettled_blocks)
    );
    assert_matches!(
        st.wallet_mut()
            .get_next_available_address(account_uuid, p2pkh_request),
        Err(e) if is_reached_gap_limit(&e, gap_limits.external().get())
    );

    // With one more block, the payment has SETTLEMENT_DEPTH confirmations, and the window
    // starts after index 0.
    settle_payment_at::<DSF>(&mut st, h1);
    assert_eq!(
        st.latest_cached_block().map(|b| b.height()),
        Some(h1 + (SETTLEMENT_DEPTH - 1))
    );
    let (_, j) = st
        .wallet_mut()
        .get_next_available_address(account_uuid, p2pkh_request)
        .unwrap()
        .unwrap();
    assert_eq!(u32::try_from(j).unwrap(), gap_limits.external().get());
}

/// Builds a test 1-of-1 multisig redeem script from a single keypair.
#[cfg(feature = "transparent-key-import")]
fn build_test_redeem_script() -> (script::Redeem, secp256k1::SecretKey) {
    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let pubkey = secret_key.public_key();
    let redeem_script = script::Component(
        check_multisig(1, &[&pubkey.serialize()], false)
            .unwrap()
            .into_iter()
            .collect(),
    );
    (redeem_script, secret_key)
}

/// Tests that importing standalone transparent addresses without key material succeeds and
/// the addresses appear in `get_transparent_receivers` with the
/// [`TransparentAddressSource::StandaloneAddress`] source.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_address<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();

    // A P2PKH address, imported without its pubkey.
    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let p2pkh_addr = TransparentAddress::from_pubkey(&secret_key.public_key());
    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_address(account_id, p2pkh_addr),
        Ok(_)
    );

    // A P2SH address, imported without its redeem script.
    let (redeem_script, _) = build_test_redeem_script();
    let p2sh_addr = TransparentAddress::from_script_pubkey(
        &sh(&redeem_script).expect("1-of-1 redeem script fits P2SH"),
    )
    .expect("valid P2SH address");
    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_address(account_id, p2sh_addr),
        Ok(_)
    );

    let receivers = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();
    for addr in [p2pkh_addr, p2sh_addr] {
        let metadata = receivers
            .get(&addr.into())
            .expect("address should be present");
        assert!(matches!(
            metadata.source(),
            TransparentAddressSource::StandaloneAddress
        ));
    }
}

/// Tests that importing the same standalone address twice to the same account is idempotent.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_address_idempotent<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();

    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let taddr = TransparentAddress::from_pubkey(&secret_key.public_key());

    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_address(account_id, taddr),
        Ok(_)
    );

    let receivers_before = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();

    // Second import to the same account should also succeed (idempotent).
    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_address(account_id, taddr),
        Ok(_)
    );

    let receivers_after = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();
    assert_eq!(receivers_before.len(), receivers_after.len());
}

/// Tests that importing the same standalone address to a different account fails.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_address_conflict<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account1_id = st.test_account().unwrap().id();

    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let taddr = TransparentAddress::from_pubkey(&secret_key.public_key());

    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_address(account1_id, taddr),
        Ok(_)
    );

    // Create a second account
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(
            st.network()
                .activation_height(NetworkUpgrade::Sapling)
                .unwrap()
                - 1,
            BlockHash([0; 32]),
        ),
        None,
    );
    let seed2 = Secret::new(vec![42u8; 32]);
    let (account2_id, _) = st
        .wallet_mut()
        .create_account("account2", &seed2, &birthday, None)
        .unwrap();

    // Import of the same address to the second account should fail
    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_address(account2_id, taddr),
        Err(_)
    );
}

/// Tests that a UTXO received at an address imported without key material is reflected in the
/// wallet balance, but is not offered as a spendable output.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_address_balance<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let birthday = st.test_account().unwrap().birthday().height();

    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let taddr = TransparentAddress::from_pubkey(&secret_key.public_key());

    // Import the address without its pubkey.
    st.wallet_mut()
        .import_standalone_transparent_address(account_id, taddr)
        .unwrap();

    let height = birthday + 1000;
    st.wallet_mut().update_chain_tip(height).unwrap();

    // Create a fake UTXO at the address.
    let value = Zatoshis::const_from_u64(50_000);
    let outpoint = OutPoint::fake();
    let txout = TxOut::new(value, taddr.script().into());
    let utxo = WalletTransparentOutput::from_parts(
        outpoint,
        txout,
        Some(height),
        Some(account_id),
        None,
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // Verify the balance is reflected via get_transparent_balances.
    let target_height = TargetHeight::from(height + 1);
    let balances = st
        .wallet()
        .get_transparent_balances(
            account_id,
            target_height,
            ConfirmationsPolicy::MIN,
            &st.full_spend_authority(),
        )
        .unwrap();
    assert_eq!(
        balances.get(&taddr.into()).map(|(_, b)| b.total()),
        Some(value),
    );

    // The output must not be offered for spending: the wallet holds no key material with
    // which a spend could be constructed.
    let utxos = st
        .wallet()
        .get_spendable_transparent_outputs(
            &taddr.into(),
            target_height,
            ConfirmationsPolicy::MIN,
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            &st.full_spend_authority(),
        )
        .unwrap();
    assert_eq!(utxos, vec![]);
}

/// Tests that transparent selection returns only the outputs that the spend authority
/// authorizes: a derived receiver needs transparent authority over its account, a standalone
/// P2PKH receiver needs its public key, and a standalone P2SH receiver needs its script to be
/// named. Holding a key that the script refers to does not authorize it, and authority stated
/// for another account authorizes nothing. Also tests that balances report unauthorized value
/// as watch-only, and standalone script value by script address.
#[cfg(feature = "transparent-key-import")]
pub fn spend_authority_restricts_transparent_selection<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();

    // A second account, whose authority must not extend to the first account's outputs.
    let other_account_birthday = AccountBirthday::from_parts(
        ChainState::empty(
            st.network()
                .activation_height(NetworkUpgrade::Sapling)
                .unwrap()
                - 1,
            BlockHash([0; 32]),
        ),
        None,
    );
    let (other_account_id, _) = st
        .wallet_mut()
        .create_account(
            "other",
            &Secret::new(vec![42u8; 32]),
            &other_account_birthday,
            None,
        )
        .unwrap();

    // Scan some chain data with no notes for the wallet, so that it has a summary.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    let standalone_pubkey = SecretKey::from_secret_bytes([2u8; 32])
        .expect("valid secret key")
        .public_key();
    let p2pkh_addr = TransparentAddress::from_pubkey(&standalone_pubkey);
    st.wallet_mut()
        .import_standalone_transparent_pubkey(
            account_id,
            standalone_pubkey,
            SpendingKeyCustody::Held,
        )
        .unwrap();

    let (redeem_script, member_key) = build_test_redeem_script();
    let p2sh_addr = TransparentAddress::from_script_pubkey(
        &sh(&redeem_script).expect("1-of-1 redeem script fits P2SH"),
    )
    .expect("valid P2SH address");
    st.wallet_mut()
        .import_standalone_transparent_script(account_id, redeem_script)
        .unwrap();

    let derived_addr = st
        .wallet()
        .get_transparent_receivers(account_id, false, false)
        .unwrap()
        .into_keys()
        .find_map(|receiver| match receiver {
            TransparentReceiver::Legacy(address) => Some(address),
            TransparentReceiver::Zip273(_) => None,
        })
        .expect("the account has a derived transparent receiver");

    let height = st.wallet().chain_height().unwrap().unwrap();

    let value = Zatoshis::const_from_u64(50_000);
    let addresses = [derived_addr, p2pkh_addr, p2sh_addr];
    let receivers = addresses.map(TransparentReceiver::Legacy);
    for (txid_byte, address) in (1u8..).zip(addresses) {
        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::new([txid_byte; 32], 0),
            TxOut::new(value, address.script().into()),
            Some(height),
            Some(account_id),
            None,
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    let target_height = TargetHeight::from(height + 1);
    let spendable_under = |spend_authority: &SpendAuthority<_>| -> BTreeSet<TransparentReceiver> {
        st.wallet()
            .get_spendable_transparent_outputs_for_addresses(
                &receivers,
                target_height,
                ConfirmationsPolicy::MIN,
                SpendPurpose::Shielding,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Policy(&LockedInputPolicy::Exclude),
                spend_authority,
            )
            .unwrap()
            .into_iter()
            .map(|output| output.recipient())
            .collect()
    };
    let exp_receivers =
        |address: TransparentAddress| BTreeSet::from([TransparentReceiver::Legacy(address)]);

    assert_eq!(spendable_under(&SpendAuthority::none()), BTreeSet::new());

    let for_account =
        |account, authority| SpendAuthority::new(HashMap::from([(account, authority)]));
    let transparent_only =
        AccountSpendAuthority::for_pools(BTreeSet::from([PoolType::LEGACY_TRANSPARENT]));
    assert_eq!(
        spendable_under(&for_account(account_id, transparent_only)),
        exp_receivers(derived_addr)
    );

    let held_keys = AccountSpendAuthority::new(
        BTreeSet::new(),
        StandalonePubkeys::Only(BTreeSet::from([standalone_pubkey, member_key.public_key()])),
        BTreeSet::new(),
    );
    assert_eq!(
        spendable_under(&for_account(account_id, held_keys.clone())),
        exp_receivers(p2pkh_addr)
    );

    let named_script = AccountSpendAuthority::new(
        BTreeSet::new(),
        StandalonePubkeys::Only(BTreeSet::new()),
        BTreeSet::from([p2sh_addr]),
    );
    assert_eq!(
        spendable_under(&for_account(account_id, named_script.clone())),
        exp_receivers(p2sh_addr)
    );

    // Authority stated for another account does not authorize this account's outputs.
    let every_key_of_other_account = AccountSpendAuthority::new(
        BTreeSet::from([PoolType::LEGACY_TRANSPARENT]),
        StandalonePubkeys::All,
        BTreeSet::from([p2sh_addr]),
    );
    assert_eq!(
        spendable_under(&for_account(other_account_id, every_key_of_other_account)),
        BTreeSet::new()
    );

    assert_eq!(
        spendable_under(&st.full_spend_authority()),
        BTreeSet::from(receivers)
    );

    // Balances report the value that a spend authority does not authorize as watch-only, and
    // report standalone script value under its script address.
    let derived_only = for_account(
        account_id,
        AccountSpendAuthority::for_pools(BTreeSet::from([PoolType::LEGACY_TRANSPARENT])),
    );
    let per_address = st
        .wallet()
        .get_transparent_balances(
            account_id,
            target_height,
            ConfirmationsPolicy::MIN,
            &derived_only,
        )
        .unwrap();
    let balance_at = |address: TransparentAddress| {
        per_address
            .get(&TransparentReceiver::Legacy(address))
            .unwrap()
            .1
    };
    assert_eq!(balance_at(derived_addr).spendable_value(), value);
    assert_eq!(balance_at(p2pkh_addr).watch_only_value(), value);
    assert_eq!(balance_at(p2sh_addr).watch_only_value(), value);

    let summary_balance = |spend_authority: &SpendAuthority<_>| {
        st.wallet()
            .get_wallet_summary(ConfirmationsPolicy::MIN, spend_authority)
            .unwrap()
            .expect("the wallet has a summary")
            .account_balances()
            .get(&account_id)
            .unwrap()
            .clone()
    };
    let restricted = summary_balance(&derived_only);
    assert_eq!(
        restricted.unshielded_regular_balance().spendable_value(),
        value
    );
    assert_eq!(
        restricted.unshielded_regular_balance().watch_only_value(),
        value
    );
    assert_eq!(
        restricted.script_balances()[&p2sh_addr].watch_only_value(),
        value
    );

    let full = summary_balance(&st.full_spend_authority());
    assert_eq!(
        full.unshielded_regular_balance().spendable_value(),
        (value + value).unwrap()
    );
    assert_eq!(full.script_balances()[&p2sh_addr].spendable_value(), value);
    assert_eq!(full.watch_only_value(), Zatoshis::ZERO);
    // The spend authority changes how value is classified, never how much there is.
    assert_eq!(restricted.total(), full.total());
    assert_eq!(
        summary_balance(&SpendAuthority::none()).total(),
        full.total()
    );
}

/// Tests that the wallet records the spending key custody of each standalone public key as
/// the import methods specify, and that [`StandalonePubkeys::ImportedAs`] follows it: a
/// watch-only public key becomes held when it is imported with its spending key held, and a held
/// public key never becomes watch-only.
#[cfg(feature = "transparent-key-import")]
pub fn standalone_pubkey_custody_follows_imports<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let birthday = st.test_account().unwrap().birthday().height();

    let pubkey_of = |secret_byte: u8| {
        SecretKey::from_secret_bytes([secret_byte; 32])
            .expect("valid secret key")
            .public_key()
    };
    let watch_only_pubkey = pubkey_of(2);
    let held_pubkey = pubkey_of(3);
    let address_only_pubkey = pubkey_of(4);
    let watch_only_addr = TransparentAddress::from_pubkey(&watch_only_pubkey);
    let held_addr = TransparentAddress::from_pubkey(&held_pubkey);
    let address_only_addr = TransparentAddress::from_pubkey(&address_only_pubkey);

    st.wallet_mut()
        .import_standalone_transparent_pubkey(
            account_id,
            watch_only_pubkey,
            SpendingKeyCustody::WatchOnly,
        )
        .unwrap();
    st.wallet_mut()
        .import_standalone_transparent_pubkeys(account_id, &[held_pubkey], SpendingKeyCustody::Held)
        .unwrap();
    st.wallet_mut()
        .import_standalone_transparent_address(account_id, address_only_addr)
        .unwrap();

    let height = birthday + 1000;
    st.wallet_mut().update_chain_tip(height).unwrap();

    let value = Zatoshis::const_from_u64(50_000);
    let addresses = [watch_only_addr, held_addr, address_only_addr];
    for (txid_byte, address) in (1u8..).zip(addresses) {
        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::new([txid_byte; 32], 0),
            TxOut::new(value, address.script().into()),
            Some(height),
            Some(account_id),
            None,
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    let target_height = TargetHeight::from(height + 1);
    let spendable_under = |wallet: &<DSF as DataStoreFactory>::DataStore,
                           pubkeys: StandalonePubkeys| {
        let authority = SpendAuthority::new(HashMap::from([(
            account_id,
            AccountSpendAuthority::new(BTreeSet::new(), pubkeys, BTreeSet::new()),
        )]));
        wallet
            .get_spendable_transparent_outputs_for_addresses(
                &addresses.map(TransparentReceiver::Legacy),
                target_height,
                ConfirmationsPolicy::MIN,
                SpendPurpose::Payment,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Policy(&LockedInputPolicy::Exclude),
                &authority,
            )
            .unwrap()
            .into_iter()
            .map(|output| *output.recipient_address())
            .collect::<BTreeSet<_>>()
    };
    let held = || StandalonePubkeys::ImportedAs(SpendingKeyCustody::Held);
    let watch_only = || StandalonePubkeys::ImportedAs(SpendingKeyCustody::WatchOnly);

    assert_eq!(
        spendable_under(st.wallet(), held()),
        BTreeSet::from([held_addr])
    );
    assert_eq!(
        spendable_under(st.wallet(), watch_only()),
        BTreeSet::from([watch_only_addr])
    );
    assert_eq!(
        spendable_under(st.wallet(), StandalonePubkeys::All),
        BTreeSet::from([watch_only_addr, held_addr])
    );
    // A listed public key is held whatever its recorded custody.
    assert_eq!(
        spendable_under(
            st.wallet(),
            StandalonePubkeys::Only(BTreeSet::from([watch_only_pubkey]))
        ),
        BTreeSet::from([watch_only_addr])
    );

    // Importing a public key again never records a held spending key as watch-only.
    st.wallet_mut()
        .import_standalone_transparent_pubkey(
            account_id,
            held_pubkey,
            SpendingKeyCustody::WatchOnly,
        )
        .unwrap();
    st.wallet_mut()
        .import_standalone_transparent_pubkey(
            account_id,
            watch_only_pubkey,
            SpendingKeyCustody::WatchOnly,
        )
        .unwrap();
    assert_eq!(
        spendable_under(st.wallet(), held()),
        BTreeSet::from([held_addr])
    );

    // An address-only import upgraded with a watch-only public key records it as watch-only.
    st.wallet_mut()
        .import_standalone_transparent_pubkey(
            account_id,
            address_only_pubkey,
            SpendingKeyCustody::WatchOnly,
        )
        .unwrap();
    assert_eq!(
        spendable_under(st.wallet(), watch_only()),
        BTreeSet::from([watch_only_addr, address_only_addr])
    );

    // Importing a watch-only public key with its spending key held records it as held.
    st.wallet_mut()
        .import_standalone_transparent_pubkeys(
            account_id,
            &[watch_only_pubkey, address_only_pubkey],
            SpendingKeyCustody::Held,
        )
        .unwrap();
    assert_eq!(
        spendable_under(st.wallet(), held()),
        BTreeSet::from(addresses)
    );
    assert_eq!(spendable_under(st.wallet(), watch_only()), BTreeSet::new());
}

/// Tests that importing key material for a previously address-only import upgrades the
/// address in place: the pubkey (P2PKH) or redeem script (P2SH) becomes the address's
/// source, without a duplicate receiver appearing.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_address_upgrade<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();

    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let pubkey = secret_key.public_key();
    let p2pkh_addr = TransparentAddress::from_pubkey(&pubkey);

    let (redeem_script, _) = build_test_redeem_script();
    let p2sh_addr = TransparentAddress::from_script_pubkey(
        &sh(&redeem_script).expect("1-of-1 redeem script fits P2SH"),
    )
    .expect("valid P2SH address");

    // Import both addresses without key material.
    st.wallet_mut()
        .import_standalone_transparent_address(account_id, p2pkh_addr)
        .unwrap();
    st.wallet_mut()
        .import_standalone_transparent_address(account_id, p2sh_addr)
        .unwrap();

    let receivers_before = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();

    // Import the key material for each address.
    st.wallet_mut()
        .import_standalone_transparent_pubkey(account_id, pubkey, SpendingKeyCustody::Held)
        .unwrap();
    st.wallet_mut()
        .import_standalone_transparent_script(account_id, redeem_script)
        .unwrap();

    // The addresses were upgraded in place: no new receivers, and each address's source
    // now reflects the imported key material.
    let receivers_after = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();
    assert_eq!(receivers_before.len(), receivers_after.len());

    let p2pkh_metadata = receivers_after
        .get(&p2pkh_addr.into())
        .expect("address should be present");
    assert!(matches!(
        p2pkh_metadata.source(),
        TransparentAddressSource::StandalonePubkey(_)
    ));

    let p2sh_metadata = receivers_after
        .get(&p2sh_addr.into())
        .expect("address should be present");
    assert!(matches!(
        p2sh_metadata.source(),
        TransparentAddressSource::StandaloneScript(_)
    ));
}

/// Tests that importing a standalone transparent public key succeeds.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_pubkey<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();

    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let pubkey = secret_key.public_key();
    assert_matches!(
        st.wallet_mut().import_standalone_transparent_pubkey(
            account_id,
            pubkey,
            SpendingKeyCustody::Held
        ),
        Ok(_)
    );
}

/// Tests that importing the same pubkey twice to the same account is idempotent.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_pubkey_idempotent<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();

    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let pubkey = secret_key.public_key();

    // First import
    assert_matches!(
        st.wallet_mut().import_standalone_transparent_pubkey(
            account_id,
            pubkey,
            SpendingKeyCustody::Held
        ),
        Ok(_)
    );

    // Snapshot state after first import
    let receivers_before = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();

    // Second import to same account should also succeed (idempotent)
    assert_matches!(
        st.wallet_mut().import_standalone_transparent_pubkey(
            account_id,
            pubkey,
            SpendingKeyCustody::Held
        ),
        Ok(_)
    );

    // Verify wallet state is unchanged
    let receivers_after = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();

    assert_eq!(receivers_before.len(), receivers_after.len());

    let taddr = TransparentAddress::from_pubkey(&pubkey);
    let metadata = receivers_after
        .get(&taddr.into())
        .expect("address should be present");
    assert!(matches!(
        metadata.source(),
        TransparentAddressSource::StandalonePubkey(_)
    ));
}

/// Tests that importing the same pubkey to a different account fails.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_pubkey_conflict<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account1_id = st.test_account().unwrap().id();

    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let pubkey = secret_key.public_key();

    // Import to first account
    assert_matches!(
        st.wallet_mut().import_standalone_transparent_pubkey(
            account1_id,
            pubkey,
            SpendingKeyCustody::Held
        ),
        Ok(_)
    );

    // Create a second account
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(
            st.network()
                .activation_height(NetworkUpgrade::Sapling)
                .unwrap()
                - 1,
            BlockHash([0; 32]),
        ),
        None,
    );
    let seed2 = Secret::new(vec![42u8; 32]);
    let (account2_id, _) = st
        .wallet_mut()
        .create_account("account2", &seed2, &birthday, None)
        .unwrap();

    // Import same pubkey to second account should fail
    assert_matches!(
        st.wallet_mut().import_standalone_transparent_pubkey(
            account2_id,
            pubkey,
            SpendingKeyCustody::Held
        ),
        Err(_)
    );
}

/// Tests that a UTXO received at a standalone P2PKH address is reflected in the wallet balance.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_pubkey_balance<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let birthday = st.test_account().unwrap().birthday().height();

    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let pubkey = secret_key.public_key();

    // Import the public key.
    st.wallet_mut()
        .import_standalone_transparent_pubkey(account_id, pubkey, SpendingKeyCustody::Held)
        .unwrap();

    // Derive the P2PKH address.
    let taddr = TransparentAddress::from_pubkey(&pubkey);

    let height = birthday + 1000;
    st.wallet_mut().update_chain_tip(height).unwrap();

    // Create a fake UTXO at the P2PKH address.
    let value = Zatoshis::const_from_u64(50_000);
    let outpoint = OutPoint::fake();
    let txout = TxOut::new(value, taddr.script().into());
    let utxo = WalletTransparentOutput::from_parts(
        outpoint,
        txout,
        Some(height),
        Some(account_id),
        None,
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // Verify the balance is reflected via get_transparent_balances.
    let target_height = TargetHeight::from(height + 1);
    let balances = st
        .wallet()
        .get_transparent_balances(
            account_id,
            target_height,
            ConfirmationsPolicy::MIN,
            &st.full_spend_authority(),
        )
        .unwrap();
    assert_eq!(
        balances
            .get(&taddr.into())
            .map(|(_, b)| b.spendable_value()),
        Some(value),
    );

    // Verify the UTXO is returned by get_spendable_transparent_outputs.
    let utxos = st
        .wallet()
        .get_spendable_transparent_outputs(
            &taddr.into(),
            target_height,
            ConfirmationsPolicy::MIN,
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            &st.full_spend_authority(),
        )
        .unwrap();
    assert_eq!(utxos.len(), 1);
    assert_eq!(utxos[0].value(), value);
}

/// Tests spending from a standalone P2PKH address by shielding its balance.
#[cfg(feature = "transparent-key-import")]
pub fn spend_from_standalone_pubkey<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();

    // Create a keypair and derive the P2PKH address.
    let secret_key = SecretKey::from_secret_bytes([1u8; 32]).expect("valid secret key");
    let pubkey = secret_key.public_key();

    // Import the public key.
    st.wallet_mut()
        .import_standalone_transparent_pubkey(account_id, pubkey, SpendingKeyCustody::Held)
        .unwrap();

    // Derive the P2PKH address.
    let taddr = TransparentAddress::from_pubkey(&pubkey);

    // Initialize chain data with blocks (needed for shielding transaction creation).
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // Create a fake UTXO at the P2PKH address.
    let value = Zatoshis::from_u64(100000).unwrap();
    let height = st.wallet().chain_height().unwrap().unwrap();
    let txout = TxOut::new(value, taddr.script().into());
    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        txout,
        Some(height),
        Some(account_id),
        None,
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // Build SpendingKeys with the standalone key for the P2PKH address.
    let mut standalone_keys = HashMap::new();
    standalone_keys.insert(taddr, vec![secret_key]);
    let spending_keys = SpendingKeys::new(
        account.usk().clone(),
        #[cfg(feature = "transparent-key-import")]
        standalone_keys,
    );

    // Shield the P2PKH UTXO.
    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);

    let prover = ::zcash_proofs::prover::LocalTxProver::bundled();
    let network = *st.network();
    let clock = st.clock().clone();
    let txids = wallet::shield_transparent_funds(
        st.wallet_mut(),
        &network,
        &clock,
        &mut UnwrapErr(SysRng),
        &prover,
        &prover,
        &input_selector,
        &change_strategy,
        value,
        &spending_keys,
        &[TransparentReceiver::from(taddr)],
        account_id,
        ConfirmationsPolicy::MIN,
        MaxTransactionSize::default(),
    )
    .unwrap();

    assert!(!txids.is_empty());

    // The wallet should have zero transparent balance after shielding.
    check_balance::<DSF>(
        &st,
        &account,
        &taddr,
        ConfirmationsPolicy::MIN,
        &Balance::ZERO,
    );

    // The shielded balance should now include the value minus the fee.
    let fee = st
        .get_tx_from_history(*txids.first())
        .unwrap()
        .unwrap()
        .fee_paid()
        .expect("fee should be known for wallet-created transactions");
    let summary = st
        .wallet()
        .get_wallet_summary(ConfirmationsPolicy::MIN, &st.full_spend_authority())
        .unwrap()
        .unwrap();
    let account_balance = summary.account_balances().get(&account_id).unwrap();
    assert_eq!(
        account_balance
            .sapling_balance()
            .change_pending_confirmation(),
        (value - fee).unwrap(),
    );
}

/// Tests that importing a standalone P2SH address succeeds and the address appears
/// in `get_transparent_receivers` with the correct `TransparentAddressSource`.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_p2sh<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let (redeem_script, _) = build_test_redeem_script();

    // Import should succeed
    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_script(account_id, redeem_script.clone()),
        Ok(_)
    );

    // Verify the address appears in get_transparent_receivers
    let receivers = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();

    // The P2SH address derived from the redeem script should be present
    let script_pubkey = sh(&redeem_script).expect("1-of-1 redeem script fits P2SH");
    let expected_addr =
        TransparentAddress::from_script_pubkey(&script_pubkey).expect("valid P2SH address");

    let metadata = receivers
        .get(&expected_addr.into())
        .expect("address should be present");
    assert!(matches!(
        metadata.source(),
        TransparentAddressSource::StandaloneScript(_)
    ));
}

/// Tests that importing the same P2SH address twice to the same account is idempotent.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_p2sh_idempotent<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let (redeem_script, _) = build_test_redeem_script();

    // First import
    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_script(account_id, redeem_script.clone()),
        Ok(_)
    );

    // Snapshot state after first import
    let receivers_before = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();

    // Second import to same account should also succeed (idempotent)
    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_script(account_id, redeem_script.clone()),
        Ok(_)
    );

    // Verify wallet state is unchanged
    let receivers_after = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap();

    assert_eq!(receivers_before.len(), receivers_after.len());

    let script_pubkey = sh(&redeem_script).expect("1-of-1 redeem script fits P2SH");
    let expected_addr =
        TransparentAddress::from_script_pubkey(&script_pubkey).expect("valid P2SH address");
    let metadata = receivers_after
        .get(&expected_addr.into())
        .expect("address should be present");
    assert!(matches!(
        metadata.source(),
        TransparentAddressSource::StandaloneScript(_)
    ));
}

/// Tests that importing the same P2SH address to a different account fails.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_p2sh_conflict<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account1_id = st.test_account().unwrap().id();
    let (redeem_script, _) = build_test_redeem_script();

    // Import to first account
    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_script(account1_id, redeem_script.clone()),
        Ok(_)
    );

    // Create a second account
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(
            st.network()
                .activation_height(NetworkUpgrade::Sapling)
                .unwrap()
                - 1,
            BlockHash([0; 32]),
        ),
        None,
    );
    let seed2 = Secret::new(vec![42u8; 32]);
    let (account2_id, _) = st
        .wallet_mut()
        .create_account("account2", &seed2, &birthday, None)
        .unwrap();

    // Import same redeem script to second account should fail
    assert_matches!(
        st.wallet_mut()
            .import_standalone_transparent_script(account2_id, redeem_script),
        Err(_)
    );
}

/// Tests that a UTXO received at a standalone P2SH address is reflected in the wallet balance.
#[cfg(feature = "transparent-key-import")]
pub fn import_standalone_transparent_p2sh_balance<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let birthday = st.test_account().unwrap().birthday().height();

    let (redeem_script, _) = build_test_redeem_script();

    // Import the P2SH address.
    st.wallet_mut()
        .import_standalone_transparent_script(account_id, redeem_script.clone())
        .unwrap();

    // Derive the expected transparent address from the redeem script.
    let script_pubkey = sh(&redeem_script).expect("1-of-1 redeem script fits P2SH");
    let taddr = TransparentAddress::from_script_pubkey(&script_pubkey).expect("valid P2SH address");

    let height = birthday + 1000;
    st.wallet_mut().update_chain_tip(height).unwrap();

    // Create a fake UTXO at the P2SH address.
    let value = Zatoshis::const_from_u64(50_000);
    let outpoint = OutPoint::fake();
    let txout = TxOut::new(value, taddr.script().into());
    let utxo = WalletTransparentOutput::from_parts(
        outpoint,
        txout,
        Some(height),
        Some(account_id),
        None,
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // Verify the balance is reflected via get_transparent_balances.
    let target_height = TargetHeight::from(height + 1);
    let balances = st
        .wallet()
        .get_transparent_balances(
            account_id,
            target_height,
            ConfirmationsPolicy::MIN,
            &st.full_spend_authority(),
        )
        .unwrap();
    assert_eq!(
        balances
            .get(&taddr.into())
            .map(|(_, b)| b.spendable_value()),
        Some(value),
    );

    // Verify the UTXO is returned by get_spendable_transparent_outputs.
    let utxos = st
        .wallet()
        .get_spendable_transparent_outputs(
            &taddr.into(),
            target_height,
            ConfirmationsPolicy::MIN,
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            &st.full_spend_authority(),
        )
        .unwrap();
    assert_eq!(utxos.len(), 1);
    assert_eq!(utxos[0].value(), value);

    // Account-wide transparent input selection reports the size of an input spending it.
    let tx_version =
        TxVersion::suggested_for_height(st.network(), BlockHeight::from(target_height));
    let selected = st
        .wallet()
        .select_spendable_transparent_outputs(
            account_id,
            target_height,
            tx_version,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            None,
            TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
            usize::MAX,
            &StandardFeeRule::Zip317,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            &st.full_spend_authority(),
        )
        .unwrap();
    let expected_size =
        p2sh_input_serialized_len(&redeem_script.weaken()).unwrap() + sighash_info_size(tx_version);
    assert_matches!(
        &selected[..],
        [utxo] if utxo.serialized_size(tx_version) == InputSize::Legacy(expected_size)
    );
}

/// Tests spending from a standalone P2SH (multisig) address by shielding its balance.
#[cfg(feature = "transparent-key-import")]
pub fn spend_from_standalone_p2sh<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    // Build the redeem script and get the signing key.
    let (redeem_script, secret_key) = build_test_redeem_script();

    // Import the P2SH address.
    st.wallet_mut()
        .import_standalone_transparent_script(account_id, redeem_script.clone())
        .unwrap();

    // Derive the P2SH address.
    let script_pubkey = sh(&redeem_script).expect("1-of-1 redeem script fits P2SH");
    let taddr = TransparentAddress::from_script_pubkey(&script_pubkey).expect("valid P2SH address");

    // Initialize chain data with blocks (needed for shielding transaction creation).
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // Create a fake UTXO at the P2SH address.
    let value = Zatoshis::from_u64(100000).unwrap();
    let height = st.wallet().chain_height().unwrap().unwrap();
    let txout = TxOut::new(value, taddr.script().into());
    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        txout,
        Some(height),
        Some(account_id),
        None,
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // Build SpendingKeys with the standalone key for the P2SH address.
    let mut standalone_keys = HashMap::new();
    standalone_keys.insert(taddr, vec![secret_key]);
    let spending_keys = SpendingKeys::new(
        account.usk().clone(),
        #[cfg(feature = "transparent-key-import")]
        standalone_keys,
    );

    // Shield the P2SH UTXO.
    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);

    let prover = ::zcash_proofs::prover::LocalTxProver::bundled();
    let network = *st.network();
    let clock = st.clock().clone();
    let txids = wallet::shield_transparent_funds(
        st.wallet_mut(),
        &network,
        &clock,
        &mut UnwrapErr(SysRng),
        &prover,
        &prover,
        &input_selector,
        &change_strategy,
        value,
        &spending_keys,
        &[TransparentReceiver::from(taddr)],
        account_id,
        ConfirmationsPolicy::MIN,
        MaxTransactionSize::default(),
    )
    .unwrap();

    assert!(!txids.is_empty());

    // The wallet should have zero transparent balance after shielding.
    check_balance::<DSF>(
        &st,
        &account,
        &taddr,
        ConfirmationsPolicy::MIN,
        &Balance::ZERO,
    );

    // The shielded balance should now include the value minus the fee.
    let fee = st
        .get_tx_from_history(*txids.first())
        .unwrap()
        .unwrap()
        .fee_paid()
        .expect("fee should be known for wallet-created transactions");
    let summary = st
        .wallet()
        .get_wallet_summary(ConfirmationsPolicy::MIN, &st.full_spend_authority())
        .unwrap()
        .unwrap();
    let account_balance = summary.account_balances().get(&account_id).unwrap();
    assert_eq!(
        account_balance
            .sapling_balance()
            .change_pending_confirmation(),
        (value - fee).unwrap(),
    );
}

/// Tests [`WalletWrite::mark_transparent_addresses_exposed`] by observing the effect on the
/// address's exposure metadata via
/// [`WalletRead::get_transparent_address_metadata`].
pub fn mark_transparent_addresses_exposed<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let taddr = *st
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

    let exposure_of = |st: &TestState<_, <DSF as DataStoreFactory>::DataStore, LocalNetwork>,
                       addr: &TransparentAddress|
     -> Exposure {
        st.wallet()
            .get_transparent_address_metadata(account_id, &(*addr).into())
            .unwrap()
            .unwrap()
            .exposure()
    };

    // Calling with a very high height does not raise an already-recorded exposure,
    // and records the provided height if no prior exposure was tracked.
    let initial = exposure_of(&st, &taddr);
    let very_high = BlockHeight::from(u32::MAX);
    st.wallet_mut()
        .mark_transparent_addresses_exposed(&[(taddr.into(), very_high)])
        .unwrap();
    match initial {
        Exposure::Exposed { at_height, .. } => assert_matches!(
            exposure_of(&st, &taddr),
            Exposure::Exposed { at_height: h, .. } if h == at_height
        ),
        Exposure::Unknown | Exposure::CannotKnow => assert_matches!(
            exposure_of(&st, &taddr),
            Exposure::Exposed { at_height: h, .. } if h == very_high
        ),
    }

    // Calling with a lower height lowers the recorded exposure.
    st.wallet_mut()
        .mark_transparent_addresses_exposed(&[(taddr.into(), BlockHeight::from(0))])
        .unwrap();
    assert_matches!(
        exposure_of(&st, &taddr),
        Exposure::Exposed { at_height, .. } if at_height == BlockHeight::from(0)
    );

    // Calling with a higher height does not raise the recorded exposure.
    st.wallet_mut()
        .mark_transparent_addresses_exposed(&[(taddr.into(), BlockHeight::from(100))])
        .unwrap();
    assert_matches!(
        exposure_of(&st, &taddr),
        Exposure::Exposed { at_height, .. } if at_height == BlockHeight::from(0)
    );

    // An address not tracked by the wallet must return an error.
    let unknown = TransparentAddress::PublicKeyHash([0u8; 20]);
    assert!(
        st.wallet_mut()
            .mark_transparent_addresses_exposed(&[(unknown.into(), BlockHeight::from(1))])
            .is_err()
    );

    // An empty input is a no-op.
    st.wallet_mut()
        .mark_transparent_addresses_exposed(&[])
        .unwrap();
}

/// Tests that [`WalletWrite::mark_transparent_addresses_exposed`] correctly handles bulk
/// input: all addresses in a successful call must be marked, and an unrecognized address
/// must cause the entire call to be rolled back.
pub fn mark_transparent_addresses_exposed_bulk<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();

    let mut receivers = st
        .wallet()
        .get_transparent_receivers(account_id, false, true)
        .unwrap()
        .into_iter()
        .filter_map(|(addr, meta)| {
            let exposure = meta.exposure();
            meta.address_index().and_then(|i| {
                addr.legacy()
                    .copied()
                    .map(|addr| (i.index(), addr, exposure))
            })
        })
        .collect::<Vec<_>>();
    receivers.sort_by_key(|(i, _, _)| *i);

    // Use known-unexposed receivers for the bulk-success test, so that the post-call
    // recorded height is exactly the one we pass in regardless of any default exposure
    // that address generation may set on other receivers.
    let unexposed = receivers
        .iter()
        .copied()
        .filter(|(_, _, exposure)| matches!(exposure, Exposure::Unknown))
        .collect::<Vec<_>>();
    assert!(
        unexposed.len() >= 2,
        "account should have at least 2 unexposed derived receivers"
    );

    // Mark two unexposed addresses at distinct heights in a single bulk call.
    let (_idx_a, addr_a, _) = unexposed[0];
    let (_idx_b, addr_b, _) = unexposed[1];
    let height_a = BlockHeight::from(10);
    let height_b = BlockHeight::from(20);
    st.wallet_mut()
        .mark_transparent_addresses_exposed(&[(addr_a.into(), height_a), (addr_b.into(), height_b)])
        .unwrap();

    let exposure_of = |st: &TestState<_, <DSF as DataStoreFactory>::DataStore, LocalNetwork>,
                       addr: &TransparentAddress|
     -> Exposure {
        st.wallet()
            .get_transparent_address_metadata(account_id, &(*addr).into())
            .unwrap()
            .unwrap()
            .exposure()
    };
    assert_matches!(
        exposure_of(&st, &addr_a),
        Exposure::Exposed { at_height, .. } if at_height == height_a
    );
    assert_matches!(
        exposure_of(&st, &addr_b),
        Exposure::Exposed { at_height, .. } if at_height == height_b
    );

    // Now attempt a bulk call where the second entry is unrecognized. The whole call must
    // fail, and the first entry must not have been partially applied. Pick a third
    // receiver distinct from `addr_a`/`addr_b` — its prior exposure state is irrelevant
    // since the assertion is preservation, not a specific height.
    let (idx_c, addr_c, _) = *receivers
        .iter()
        .find(|(_, addr, _)| *addr != addr_a && *addr != addr_b)
        .expect("account should have a third derived receiver");
    let before = exposure_of(&st, &addr_c);
    let unknown = TransparentAddress::PublicKeyHash([0x7u8; 20]);
    assert!(
        st.wallet_mut()
            .mark_transparent_addresses_exposed(&[
                (addr_c.into(), BlockHeight::from(5)),
                (unknown.into(), BlockHeight::from(5)),
            ])
            .is_err()
    );
    assert_eq!(
        exposure_of(&st, &addr_c),
        before,
        "exposure at index {idx_c} must not change when bulk call fails atomically"
    );
}

/// Tests that [`WalletWrite::mark_transparent_addresses_exposed`] returns an error when
/// asked to mark an address that the wallet does not track.
pub fn mark_transparent_addresses_exposed_unknown_address<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let unknown = TransparentAddress::PublicKeyHash([0u8; 20]);
    assert!(
        st.wallet_mut()
            .mark_transparent_addresses_exposed(&[(unknown.into(), BlockHeight::from(1))])
            .is_err()
    );
}

/// Constructs a fake transparent-only transaction spending `vin` and paying `value` to `taddr`.
///
/// When `vin` is empty the transaction spends one arbitrary outpoint, so that it is never
/// structurally a coinbase transaction. The `lock_time` parameter has no consensus meaning here;
/// distinct values may be used to give otherwise-identical transactions distinct txids.
fn fake_transparent_payment_tx(
    lock_time: u32,
    vin: &[OutPoint],
    value: Zatoshis,
    taddr: &TransparentAddress,
) -> Transaction {
    let bundle = Bundle::from_legacy_parts(
        if vin.is_empty() {
            vec![TxIn::from_parts(OutPoint::fake(), Script::default(), 0)]
        } else {
            vin.iter()
                .map(|outpoint| TxIn::from_parts(outpoint.clone(), Script::default(), 0))
                .collect()
        },
        vec![TxOut::new(value, taddr.script().into())],
        Authorized,
    );

    TransactionData::<zcash_primitives::transaction::Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        lock_time,
        BlockHeight::from(0),
        Some(bundle),
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap()
}

/// Scans a block that spends a wallet transparent output *before* scanning the block that created
/// it, and verifies that the spend is recognized once the output is discovered.
///
/// This is the out-of-order case the transparent spend map exists for: at the time the spending
/// block is scanned the wallet does not know it holds the output, so the spend cannot be matched
/// against anything. The spending transaction is recorded against the outpoint, and the spend must
/// be resolved when the earlier block brings the output into the wallet.
pub fn scan_detects_out_of_order_transparent_spend<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletRead>::AccountId:
        ConditionallySelectable + Default + Ord + std::hash::Hash + Send + Sync + 'static,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let taddr = wallet_taddr(st.wallet(), account_id);
    let value = Zatoshis::const_from_u64(100000);

    // The block that pays the wallet, followed by the block that spends what it paid.
    let (received_height, _, received_txid) =
        st.generate_next_block_transparent(&[], &[(taddr, value)]);
    let funded_outpoint = OutPoint::new(received_txid.into(), 0);
    let (spend_height, _, spend_txid) =
        st.generate_next_block_transparent(std::slice::from_ref(&funded_outpoint), &[]);

    st.scan_cached_blocks(spend_height, 1);

    // The wallet cannot recognize a spend of an output it has never seen, so at this point it
    // holds no record of the output at all.
    assert_matches!(
        st.wallet().get_transparent_output(&funded_outpoint, None),
        Ok(None),
        "the wallet must not know of the output before the block creating it is scanned",
    );

    // Scanning the earlier block brings the output into the wallet, at which point the
    // already-observed spend must be attached to it.
    st.scan_cached_blocks(received_height, 1);

    let target_height = TargetHeight::from(spend_height + 1);

    // The output is now known to the wallet. Asserting this separately is what keeps the
    // "not unspent" assertions below from being satisfied by an output that was never recorded
    // at all, which is indistinguishable from a spent one in every query that filters on
    // spendability.
    assert_matches!(
        st.wallet().get_transparent_output(&funded_outpoint, None),
        Ok(Some(utxo)) if utxo.txout().value() == value,
        "the output must have been recorded when the block creating it was scanned",
    );

    assert_matches!(
        st.wallet()
            .get_unspent_transparent_output(&funded_outpoint, target_height),
        Ok(None),
        "the spend observed before the output was discovered must have been resolved",
    );
    assert_matches!(
        st.wallet()
            .get_spendable_transparent_outputs(
                &taddr.into(),
                target_height,
                ConfirmationsPolicy::MIN,
                SpendPurpose::Shielding,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Policy(&LockedInputPolicy::Exclude),
                &st.full_spend_authority(),
            )
            .as_deref(),
        Ok(&[])
    );
    assert_matches!(
        st.wallet()
            .get_transparent_balances(account_id, target_height, ConfirmationsPolicy::MIN, &st.full_spend_authority()),
        Ok(balances) if balances.get(&taddr.into()).map(|(_, b)| b.total()) == Some(Zatoshis::ZERO)
            || balances.is_empty()
    );

    // The spend must be attributed to the transaction that actually effected it, which the wallet
    // had no other reason to store.
    let spending_txids = st
        .wallet()
        .get_tx_history()
        .unwrap()
        .into_iter()
        .map(|tx| tx.txid())
        .collect::<Vec<_>>();
    assert!(
        spending_txids.contains(&spend_txid),
        "the spending transaction {spend_txid} should have been recorded; history holds {spending_txids:?}",
    );
}

/// Scans a block that pays a wallet transparent address, then the block that spends the output,
/// and verifies that the spend is recognized directly during the scan of the later block.
///
/// This is the in-order counterpart of [`scan_detects_out_of_order_transparent_spend`]: here the
/// wallet already tracks the outpoint when the spending block is scanned, so the spend is matched
/// without consulting the spend map.
pub fn scan_detects_transparent_spend<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletRead>::AccountId:
        ConditionallySelectable + Default + Ord + std::hash::Hash + Send + Sync + 'static,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account_id = st.test_account().unwrap().id();
    let taddr = wallet_taddr(st.wallet(), account_id);
    let value = Zatoshis::const_from_u64(100000);

    let (received_height, _, received_txid) =
        st.generate_next_block_transparent(&[], &[(taddr, value)]);
    let funded_outpoint = OutPoint::new(received_txid.into(), 0);

    st.scan_cached_blocks(received_height, 1);

    // The scan of the paying block must have recorded the output as a wallet UTXO.
    assert_matches!(
        st.wallet().get_unspent_transparent_output(
            &funded_outpoint,
            TargetHeight::from(received_height + 1),
        ),
        Ok(Some(utxo)) if utxo.txout().value() == value
    );

    let (spend_height, _, _) =
        st.generate_next_block_transparent(std::slice::from_ref(&funded_outpoint), &[]);
    st.scan_cached_blocks(spend_height, 1);

    assert_matches!(
        st.wallet().get_transparent_output(&funded_outpoint, None),
        Ok(Some(_)),
        "the output must remain known to the wallet after being spent",
    );
    assert_matches!(
        st.wallet()
            .get_unspent_transparent_output(&funded_outpoint, TargetHeight::from(spend_height + 1)),
        Ok(None),
        "the output must be recorded as spent once its spend has been scanned",
    );
}

/// Returns the default external transparent receiver of the given account.
fn wallet_taddr<DbT>(wallet: &DbT, account_id: <DbT as WalletRead>::AccountId) -> TransparentAddress
where
    DbT: WalletRead,
    <DbT as WalletRead>::Error: std::fmt::Debug,
{
    *wallet
        .get_last_generated_address_matching(
            account_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap()
}

/// Builds a block at `height` whose coinbase transaction is followed by a transparent-only
/// transaction paying `value` to `taddr`, scans it, and returns the scanned block together with
/// the outpoint of the payment.
///
/// Placing the payment behind the coinbase keeps the output it creates out of the coinbase
/// maturity rule. `lock_time` has no consensus meaning here; distinct values give the payment
/// transactions of otherwise-identical blocks distinct txids.
///
/// The scan is performed against the wallet's current tracked spend identifiers, as
/// `scan_cached_blocks` does, so that a spend of an output the wallet already holds is detected.
#[allow(clippy::too_many_arguments)]
fn scan_transparent_payment_block<DbT>(
    wallet: &DbT,
    network: &LocalNetwork,
    account_id: <DbT as WalletRead>::AccountId,
    height: BlockHeight,
    lock_time: u32,
    vin: &[OutPoint],
    value: Zatoshis,
    taddr: &TransparentAddress,
) -> (ScannedBlock<<DbT as WalletRead>::AccountId>, OutPoint)
where
    DbT: WalletRead,
    <DbT as WalletRead>::Error: std::fmt::Debug,
    <DbT as WalletRead>::AccountId:
        ConditionallySelectable + Default + Ord + std::hash::Hash + Send + Sync + 'static,
{
    /// The block subsidy is immaterial to what is under test; any value the miner may claim
    /// will do.
    const MINER_REWARD: Zatoshis = Zatoshis::const_from_u64(625_000_000);
    const MINER_ADDR: TransparentAddress = TransparentAddress::PublicKeyHash([0xf5; 20]);

    let payment = fake_transparent_payment_tx(lock_time, vin, value, taddr);
    let outpoint = OutPoint::new(payment.txid().into(), 0);
    let block = Block::from_parts(
        BlockHeaderData {
            version: 4,
            prev_block: BlockHash([0; 32]),
            merkle_root: [0; 32],
            final_sapling_root: [0; 32],
            time: 0,
            bits: 0,
            nonce: [0; 32],
            solution: vec![],
        }
        .freeze()
        .unwrap(),
        NonEmpty::from((
            fake_transparent_coinbase_tx(lock_time, MINER_REWARD, &MINER_ADDR),
            vec![payment],
        )),
        height,
    );

    // The block is scanned in isolation, so the note commitment trees are treated as empty as
    // of the immediately preceding block. The block contains no shielded outputs, so they
    // remain empty afterwards.
    let prior_block_metadata = BlockMetadata::from_parts(
        height - 1,
        BlockHash([0; 32]),
        Some(0),
        #[cfg(feature = "orchard")]
        Some(0),
        #[cfg(feature = "orchard")]
        Some(0),
    );

    let scanning_keys =
        ScanningKeys::from_account_ufvks(wallet.get_unified_full_viewing_keys().unwrap());
    let (header, vtx) = decrypt_block(network, block, &scanning_keys);
    let scanned = scan_block(
        network,
        height,
        &header,
        vtx,
        &scanning_keys,
        &SpendIdentifiers::unspent(wallet).unwrap(),
        Some(&prior_block_metadata),
        |addr| {
            wallet
                .get_transparent_address_metadata(account_id, &(*addr).into())
                .map(|meta| meta.map(|m| (account_id, m.source().scope())))
        },
    )
    .expect("scanning the block succeeds");

    // The scanner must have detected the payment, and nothing from the coinbase.
    assert_matches!(
        scanned
            .transactions()
            .iter()
            .flat_map(|wtx| wtx.transparent_outputs())
            .collect::<Vec<_>>()
            .as_slice(),
        [output] if output.outpoint() == &outpoint && output.txout().value() == value
    );

    (scanned, outpoint)
}

/// Scans a full block containing a transparent output that pays a wallet address, and verifies
/// that persisting the scanned block via [`WalletWrite::put_blocks`] records that output as a
/// UTXO belonging to the wallet.
pub fn scan_full_block_persists_transparent_outputs<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletRead>::AccountId:
        ConditionallySelectable + Default + Ord + std::hash::Hash + Send + Sync + 'static,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().unwrap();
    let account_id = account.id();
    let h = account.birthday().height() + 1;
    let taddr = wallet_taddr(st.wallet(), account_id);

    st.wallet_mut().update_chain_tip(h).unwrap();

    // The wallet must not already know of any output at this address.
    assert_matches!(
        st.wallet().get_transparent_balances(
            account_id,
            TargetHeight::from(h + 1),
            ConfirmationsPolicy::MIN, &st.full_spend_authority(),
        ),
        Ok(balances) if balances.is_empty()
    );

    let value = Zatoshis::const_from_u64(100000);
    let network = *st.network();
    let (scanned, outpoint) =
        scan_transparent_payment_block(st.wallet(), &network, account_id, h, 1, &[], value, &taddr);

    st.wallet_mut()
        .put_blocks(&ChainState::empty(h - 1, BlockHash([0; 32])), vec![scanned])
        .unwrap();

    // The scanned output must now be a UTXO of the wallet.
    let target_height = TargetHeight::from(h + 1);
    assert_matches!(
        st.wallet()
            .get_unspent_transparent_output(&outpoint, target_height),
        Ok(Some(ret))
        if ret.txout().value() == value && ret.mined_height() == Some(h)
    );
    assert_matches!(
        st.wallet().get_spendable_transparent_outputs(
            &taddr.into(),
            target_height,
            ConfirmationsPolicy::MIN,
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Policy(&LockedInputPolicy::Exclude), &st.full_spend_authority(),
        ).as_deref(),
        Ok([ret]) if ret.outpoint() == &outpoint
    );
    assert_matches!(
        st.wallet().get_transparent_balances(
            account_id,
            target_height,
            ConfirmationsPolicy::MIN, &st.full_spend_authority(),
        ),
        Ok(balances) if balances.get(&taddr.into()).map(|(_, b)| b.spendable_value()) == Some(value)
    );
}

/// Scans a full block that pays a wallet transparent address, then a full block that spends the
/// resulting output, and verifies that the spend is detected.
///
/// The wallet already tracks the outpoint when the spending block is scanned, so the spend is
/// matched directly against its tracked outputs rather than resolved through the spend map.
pub fn scan_full_block_detects_transparent_spend<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletRead>::AccountId:
        ConditionallySelectable + Default + Ord + std::hash::Hash + Send + Sync + 'static,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().unwrap();
    let account_id = account.id();
    let h = account.birthday().height() + 1;
    let taddr = wallet_taddr(st.wallet(), account_id);
    let value = Zatoshis::const_from_u64(100000);
    let network = *st.network();

    st.wallet_mut().update_chain_tip(h + 1).unwrap();

    let (received, funded_outpoint) =
        scan_transparent_payment_block(st.wallet(), &network, account_id, h, 1, &[], value, &taddr);
    st.wallet_mut()
        .put_blocks(
            &ChainState::empty(h - 1, BlockHash([0; 32])),
            vec![received],
        )
        .unwrap();

    assert_matches!(
        st.wallet().get_transparent_output(&funded_outpoint, None),
        Ok(Some(utxo)) if utxo.txout().value() == value,
        "the output must be recorded when the block creating it is scanned",
    );

    // Scanning the spending block must now detect the spend directly.
    let (spending, _) = scan_transparent_payment_block(
        st.wallet(),
        &network,
        account_id,
        h + 1,
        2,
        std::slice::from_ref(&funded_outpoint),
        value,
        &taddr,
    );
    assert_matches!(
        spending
            .transactions()
            .iter()
            .flat_map(|wtx| wtx.transparent_spends())
            .collect::<Vec<_>>()
            .as_slice(),
        [spend] if spend.outpoint() == &funded_outpoint,
        "the scanner must report the spend of the wallet's output",
    );

    st.wallet_mut()
        .put_blocks(&ChainState::empty(h, BlockHash([0; 32])), vec![spending])
        .unwrap();

    assert_matches!(
        st.wallet().get_transparent_output(&funded_outpoint, None),
        Ok(Some(_)),
        "the output must remain known to the wallet after being spent",
    );
    assert_matches!(
        st.wallet()
            .get_unspent_transparent_output(&funded_outpoint, TargetHeight::from(h + 2)),
        Ok(None),
        "the output must be recorded as spent once its spend has been scanned",
    );
}

/// Scans a full block that spends a wallet transparent output *before* the block that created it,
/// and verifies that the spend is resolved once the output is discovered.
///
/// This is the out-of-order case: at the time the spending block is scanned the wallet does not
/// know it holds the output, so the spend must be recorded against the outpoint and applied when
/// the earlier block brings the output into the wallet.
pub fn scan_full_block_detects_out_of_order_transparent_spend<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletRead>::AccountId:
        ConditionallySelectable + Default + Ord + std::hash::Hash + Send + Sync + 'static,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().unwrap();
    let account_id = account.id();
    let h = account.birthday().height() + 1;
    let taddr = wallet_taddr(st.wallet(), account_id);
    let value = Zatoshis::const_from_u64(100000);
    let network = *st.network();

    st.wallet_mut().update_chain_tip(h + 1).unwrap();

    // Build the paying block first so that its outpoint is known, but do not scan it yet.
    let (received, funded_outpoint) =
        scan_transparent_payment_block(st.wallet(), &network, account_id, h, 1, &[], value, &taddr);

    // Scan and persist the block that spends it. The wallet cannot recognize the spend: it does
    // not yet know that it holds the output being spent.
    let (spending, _) = scan_transparent_payment_block(
        st.wallet(),
        &network,
        account_id,
        h + 1,
        2,
        std::slice::from_ref(&funded_outpoint),
        value,
        &taddr,
    );
    assert!(
        spending
            .transactions()
            .iter()
            .all(|wtx| wtx.transparent_spends().is_empty()),
        "the scanner cannot match a spend of an output the wallet has not yet seen",
    );
    st.wallet_mut()
        .put_blocks(&ChainState::empty(h, BlockHash([0; 32])), vec![spending])
        .unwrap();

    assert_matches!(
        st.wallet().get_transparent_output(&funded_outpoint, None),
        Ok(None),
        "the wallet must not know of the output before the block creating it is scanned",
    );

    // Persisting the earlier block brings the output into the wallet, at which point the
    // already-recorded spend must be applied to it.
    st.wallet_mut()
        .put_blocks(
            &ChainState::empty(h - 1, BlockHash([0; 32])),
            vec![received],
        )
        .unwrap();

    // As in the compact-block case, asserting that the output is known is what keeps the
    // "not unspent" assertion below from being satisfied by an output never recorded at all.
    assert_matches!(
        st.wallet().get_transparent_output(&funded_outpoint, None),
        Ok(Some(utxo)) if utxo.txout().value() == value,
        "the output must have been recorded when the block creating it was scanned",
    );
    assert_matches!(
        st.wallet()
            .get_unspent_transparent_output(&funded_outpoint, TargetHeight::from(h + 2)),
        Ok(None),
        "the spend observed before the output was discovered must have been resolved",
    );
}

/// Verifies that the transparent outputs written while persisting a batch of scanned blocks are
/// rolled back along with the rest of the batch when a later block in the batch is rejected.
///
/// The batch is made to fail by leaving a gap between its two blocks, which
/// [`WalletWrite::put_blocks`] rejects only after the first block has been written.
pub fn put_blocks_rolls_back_transparent_outputs<DSF>(dsf: DSF)
where
    DSF: DataStoreFactory,
    <<DSF as DataStoreFactory>::DataStore as WalletRead>::AccountId:
        ConditionallySelectable + Default + Ord + std::hash::Hash + Send + Sync + 'static,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().unwrap();
    let account_id = account.id();
    let h = account.birthday().height() + 1;
    let taddr = wallet_taddr(st.wallet(), account_id);

    st.wallet_mut().update_chain_tip(h + 2).unwrap();

    let value = Zatoshis::const_from_u64(100000);
    let network = *st.network();
    let (first, first_outpoint) =
        scan_transparent_payment_block(st.wallet(), &network, account_id, h, 1, &[], value, &taddr);
    let (discontinuous, discontinuous_outpoint) = scan_transparent_payment_block(
        st.wallet(),
        &network,
        account_id,
        h + 2,
        2,
        &[],
        value,
        &taddr,
    );

    assert_matches!(
        st.wallet_mut().put_blocks(
            &ChainState::empty(h - 1, BlockHash([0; 32])),
            vec![first, discontinuous],
        ),
        Err(_)
    );

    // Neither block's output may have been committed: the first block's writes must have been
    // rolled back along with the failure of the second.
    let target_height = TargetHeight::from(h + 3);
    for outpoint in [&first_outpoint, &discontinuous_outpoint] {
        assert_matches!(
            st.wallet()
                .get_unspent_transparent_output(outpoint, target_height),
            Ok(None)
        );
    }
    assert_matches!(
        st.wallet().get_transparent_balances(
            account_id,
            target_height,
            ConfirmationsPolicy::MIN, &st.full_spend_authority(),
        ),
        Ok(balances) if balances.is_empty()
    );
}

/// Sets up a wallet whose account holds no shielded notes and a single spendable
/// transparent UTXO at its default external transparent receiver, returning the test
/// state, the account, the funding outpoint, and the UTXO value.
///
/// The chain is seeded with blocks containing notes that do *not* belong to the wallet,
/// so that target/anchor heights resolve while the account remains shielded-empty. This
/// isolates the transparent-UTXO selection path.
#[allow(clippy::type_complexity)]
fn setup_transparent_only_account<DSF>(
    dsf: DSF,
    cache: impl TestCache,
    utxo_value: Zatoshis,
) -> (
    TestState<impl TestCache, <DSF as DataStoreFactory>::DataStore, LocalNetwork>,
    TestAccount<<DSF as DataStoreFactory>::Account>,
    OutPoint,
)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Seed the chain with notes that do not belong to us so that heights resolve while
    // the account remains without any shielded notes.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // Fund the account with a single transparent UTXO well above the marginal fee.
    let txout = TxOut::new(utxo_value, taddr.script().into());
    let height = st.wallet().chain_height().unwrap().unwrap();
    let outpoint = OutPoint::fake();
    let utxo = WalletTransparentOutput::from_parts(
        outpoint.clone(),
        txout,
        Some(height),
        Some(account.id()),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    (st, account, outpoint)
}

/// Builds a single-payment t->t [`TransactionRequest`] paying `amount` to a fixed
/// external transparent recipient.
fn t2t_request(network: &LocalNetwork, amount: Zatoshis) -> TransactionRequest {
    let recipient = TransparentAddress::PublicKeyHash([7u8; 20]);
    TransactionRequest::new(vec![Payment::without_memo(
        Address::Transparent(recipient).to_zcash_address(network),
        amount,
    )])
    .unwrap()
}

/// Regression test enforcing the privacy invariant: with the default
/// default spend policy (which permits no transparent spending), a transfer must NOT silently spend
/// the account's transparent UTXOs as a fallback. An account holding only transparent
/// funds must fail with [`InsufficientFunds`] rather than producing a t->t proposal.
///
/// [`InsufficientFunds`]: crate::data_api::error::Error::InsufficientFunds
pub fn propose_t2t_shielded_only_is_insufficient<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let utxo_value = Zatoshis::const_from_u64(100_000);
    let (mut st, account, _outpoint) = setup_transparent_only_account(dsf, cache, utxo_value);

    let network = *st.network();
    let request = t2t_request(&network, Zatoshis::const_from_u64(40_000));

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);

    let result = st.propose_transfer_with_policy(
        account.id(),
        &input_selector,
        &change_strategy,
        request,
        ConfirmationsPolicy::MIN,
        &SpendPolicy::default(),
    );

    assert_matches!(
        result,
        Err(crate::data_api::error::Error::InsufficientFunds { .. }),
        "shielded-only policy must not spend transparent UTXOs as a fallback",
    );
}

/// With `TransparentSpendPolicy::any_account_addr` (the legacy `ANY_TADDR` behavior), a
/// transfer may spend the account's transparent UTXOs. Verifies that the funding UTXO is
/// selected as a transparent input and that the proposal balance is consistent.
pub fn propose_t2t_any_account_taddr<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let utxo_value = Zatoshis::const_from_u64(100_000);
    let transfer_amount = Zatoshis::const_from_u64(40_000);
    let (mut st, account, outpoint) = setup_transparent_only_account(dsf, cache, utxo_value);

    let network = *st.network();
    let request = t2t_request(&network, transfer_amount);

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);

    let proposal = st
        .propose_transfer_with_policy(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
            &SpendPolicy::default().with_transparent(TransparentSpendPolicy::any_account_addr()),
        )
        .expect("transparent spend must succeed under any-account-address transparent spending");

    // A pure t->t transfer is a single step (no ZIP-320 ephemeral roundtrip).
    assert_eq!(proposal.steps().len(), 1);
    let step = &proposal.steps().head;

    assert_eq!(
        step.transparent_inputs().len(),
        1,
        "expected exactly one transparent input selected from the account's UTXOs",
    );
    assert_eq!(step.transparent_inputs()[0].outpoint(), &outpoint);
    assert_eq!(step.transparent_inputs()[0].txout().value(), utxo_value);

    // `TransactionBalance::total()` is `change + fee`, which by the balance equation equals
    // input total minus the explicit payment.
    assert_eq!(
        step.balance().total(),
        (utxo_value - transfer_amount).unwrap(),
    );
    assert!(step.balance().fee_required() > Zatoshis::ZERO);
    assert!(!step.balance().proposed_change().is_empty());
}

/// Verifies that `GreedyInputSelector::propose_transaction` successfully re-gathers
/// transparent inputs when the initial fee-aware gather's estimate (which accounts only
/// for the transparent side of the transaction) turns out to be insufficient once the
/// real change strategy accounts for the additional shielded action required by a
/// shielded payment recipient.
///
/// This exercises the `ChangeError::InsufficientFunds` fallback path in
/// `GreedyInputSelector::propose_transaction`, which re-invokes
/// `InputSource::select_spendable_transparent_outputs` with a corrected `TargetValue`
/// when the first gather's reservation proves too small. Funding many small transparent
/// UTXOs forces the initial gather to stop with just enough inputs to cover the payment
/// under its own (transparent-only) fee estimate; the shielded payment output then pushes
/// the real required fee higher, so satisfying the request is only possible by gathering
/// additional inputs beyond that initial estimate.
pub fn propose_t2shielded_requires_transparent_regather<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = *uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Seed the chain with notes that do not belong to us so that heights resolve.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10_000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // Fund the account with many small transparent UTXOs, none of which alone are
    // remotely close to the payment amount, so that gathering enough of them to satisfy
    // the (larger, corrected) real requirement remains possible.
    let dust_value = Zatoshis::const_from_u64(10_000);
    let n_dust = 30;
    let height = st.wallet().chain_height().unwrap().unwrap();
    for i in 0..n_dust {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&(i as u32).to_le_bytes());
        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::new(hash, 0),
            TxOut::new(dust_value, taddr.script().into()),
            Some(height),
            Some(account.id()),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    // Pay a shielded recipient. The initial transparent gather's fee estimate accounts
    // only for the transparent inputs it selects; it does not (and cannot, since the
    // shielded payment output isn't known to `InputSource::select_spendable_transparent_outputs`)
    // account for the additional sapling action this payment requires, so the first pass
    // undershoots and a re-gather is required to actually satisfy the request.
    let network = *st.network();
    let recipient = ExtendedSpendingKey::master(&[1u8; 32])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key()
        .default_address()
        .1;
    let payment_amount = Zatoshis::const_from_u64(50_000);
    let request = TransactionRequest::new(vec![Payment::without_memo(
        Address::Sapling(Box::new(recipient)).to_zcash_address(&network),
        payment_amount,
    )])
    .unwrap();

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);

    // Independently reproduce the initial gather that `GreedyInputSelector` will perform
    // (bounded only by the payment amount, since that's the only information available
    // before the shielded payment output's fee contribution is known). Comparing this to
    // the transparent inputs actually used by the successful proposal below demonstrates
    // that the proposal could only have succeeded via the re-gather fallback: the initial
    // gather's own reservation ignores the extra sapling action the payment requires, so
    // it cannot by itself have covered the real, higher requirement.
    let initial_gather = st
        .wallet()
        .select_spendable_transparent_outputs(
            account.id(),
            TargetHeight::from(height + 1),
            TxVersion::suggested_for_height(
                st.network(),
                BlockHeight::from(TargetHeight::from(height + 1)),
            ),
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::NonCoinbaseOnly,
            None,
            TargetValue::AtLeast(payment_amount),
            usize::MAX,
            &StandardFeeRule::Zip317,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            &st.full_spend_authority(),
        )
        .expect("initial gather should succeed");
    let initial_gather_value: Zatoshis = initial_gather
        .iter()
        .map(|u| u.value())
        .fold(Zatoshis::ZERO, |acc, v| (acc + v).unwrap());

    let proposal = st
        .propose_transfer_with_policy(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
            &SpendPolicy::default().with_transparent(TransparentSpendPolicy::any_account_addr()),
        )
        .expect(
            "transparent spend should succeed via the re-gather fallback despite the \
             initial gather's fee estimate being insufficient",
        );

    let step = &proposal.steps().head;
    let gathered_value: Zatoshis = step
        .transparent_inputs()
        .iter()
        .map(|i| i.txout().value())
        .fold(Zatoshis::ZERO, |acc, v| (acc + v).unwrap());
    assert!(
        gathered_value > initial_gather_value,
        "the successful proposal should have gathered more transparent value ({}) than \
         the insufficient initial gather ({})",
        u64::from(gathered_value),
        u64::from(initial_gather_value),
    );
    assert!(step.balance().fee_required() > Zatoshis::ZERO);
}

/// Verifies that `GreedyInputSelector::with_shielding_block_space_percent` also bounds the
/// transparent gather performed for general (non-shielding) transfers, not just shielding.
///
/// Funds more dust UTXOs than fit within a 1%-of-block-space cap, and requests a payment
/// whose post-fee cost can only be met by exceeding that cap. The gather must stop at the
/// cap rather than consuming every eligible UTXO, so the proposal fails with
/// [`InsufficientFunds`] instead of succeeding with an uncapped number of transparent inputs.
///
/// [`InsufficientFunds`]: crate::data_api::error::Error::InsufficientFunds
pub fn propose_transfer_transparent_input_cap<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    // At 1% of block space the cap is (2_000_000 * 1 / 100) / 150 = 133 inputs.
    const BLOCK_SPACE_PERCENT: u32 = 1;
    const CAP: usize = 133;
    const NUM_UTXOS: usize = CAP + 7; // 140; more than enough to exceed the cap.
    const DUST_VALUE: u64 = 10_000;

    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = *uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Seed the chain with notes that do not belong to us so that heights resolve.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10_000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // Fund the account with more dust UTXOs than fit within the cap.
    let height = st.wallet().chain_height().unwrap().unwrap();
    for i in 0..NUM_UTXOS {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&(i as u32).to_le_bytes());
        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::new(hash, 0),
            TxOut::new(Zatoshis::const_from_u64(DUST_VALUE), taddr.script().into()),
            Some(height),
            Some(account.id()),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    // Request a post-fee amount that is only reachable by gathering more than `CAP` inputs
    // (with the cap, `CAP` inputs net `DUST_VALUE * CAP - 5_000 * CAP = 5_000 * CAP`
    // post-fee; requesting exactly that much would succeed, so request more).
    let payment_amount = Zatoshis::const_from_u64(5_000 * (CAP as u64) + DUST_VALUE);

    let network = *st.network();
    let request = t2t_request(&network, payment_amount);

    let input_selector =
        GreedyInputSelector::new().with_shielding_block_space_percent(BLOCK_SPACE_PERCENT);
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);

    let result = st.propose_transfer_with_policy(
        account.id(),
        &input_selector,
        &change_strategy,
        request,
        ConfirmationsPolicy::MIN,
        &SpendPolicy::default().with_transparent(TransparentSpendPolicy::any_account_addr()),
    );

    // The gather stops at `CAP` inputs, whose value the error reports as available; the
    // request needs the payment plus one logical action per gathered input.
    let expected_available = Zatoshis::const_from_u64(DUST_VALUE * (CAP as u64));
    let expected_required = (payment_amount
        + (zip317::marginal_fee(st.network(), height + 1) * (CAP as u64)).unwrap())
    .unwrap();
    assert_matches!(
        result,
        Err(crate::data_api::error::Error::InsufficientFunds { available, required })
            if available == expected_available && required == expected_required,
        "the transparent gather should stop at the input cap rather than consuming every \
         eligible dust UTXO, so the request should fail with the capped inputs reported as \
         available rather than succeed with an uncapped number of inputs",
    );
}

/// With a `TransparentSource::FromAddresses` transparent source, only the explicitly named transparent
/// addresses are eligible. Funds two of the account's external receivers but names only
/// one; the proposal must select solely from the named address.
pub fn propose_t2t_from_addresses<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();

    // Seed the chain with notes that do not belong to us so heights resolve.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // Enumerate two distinct external transparent receivers belonging to the account.
    let external_taddrs = st
        .wallet()
        .get_transparent_receivers(account.id(), false, true)
        .unwrap();
    let mut taddrs_by_index = external_taddrs
        .into_iter()
        .filter_map(|(addr, meta)| {
            meta.address_index()
                .and_then(|i| addr.legacy().copied().map(|addr| (i, addr)))
        })
        .collect::<BTreeMap<_, _>>()
        .into_values();
    let addr_named = taddrs_by_index.next().expect("at least one external taddr");
    let addr_other = taddrs_by_index
        .next()
        .expect("at least two external taddrs");

    // Fund both receivers with a spendable UTXO each. The unnamed address's UTXO is
    // inserted first AND holds strictly more value than the named address's, so that if
    // the address filter were not enforced, the value-descending gather would select the
    // unnamed address's UTXO (which alone covers the payment) and stop -- making this test
    // fail. The named UTXO must be selected by policy, not merely by gather order.
    let named_value = Zatoshis::const_from_u64(100_000);
    let other_value = Zatoshis::const_from_u64(150_000);
    let height = st.wallet().chain_height().unwrap().unwrap();
    let named_outpoint = OutPoint::new([1u8; 32], 0);
    let other_outpoint = OutPoint::new([2u8; 32], 0);
    for (addr, outpoint, value) in [
        (addr_other, other_outpoint.clone(), other_value),
        (addr_named, named_outpoint.clone(), named_value),
    ] {
        let utxo = WalletTransparentOutput::from_parts(
            outpoint,
            TxOut::new(value, addr.script().into()),
            Some(height),
            Some(account.id()),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    let network = *st.network();
    let request = t2t_request(&network, Zatoshis::const_from_u64(40_000));

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);

    let proposal = st
        .propose_transfer_with_policy(
            account.id(),
            &input_selector,
            &change_strategy,
            request.clone(),
            ConfirmationsPolicy::MIN,
            &SpendPolicy::default()
                .with_transparent(TransparentSpendPolicy::from_one_address(addr_named)),
        )
        .expect("transparent spend from named address must succeed");

    let step = &proposal.steps().head;
    let selected: Vec<&OutPoint> = step
        .transparent_inputs()
        .iter()
        .map(|i| i.outpoint())
        .collect();
    assert!(
        selected.contains(&&named_outpoint),
        "the named address's UTXO must be selected",
    );
    assert!(
        !selected.contains(&&other_outpoint),
        "an unnamed address's UTXO must not be selected",
    );

    let pq = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [3; 32]);
    let pq_receiver = TransparentReceiver::from(pq);
    let pq_only = TransparentSpendPolicy::from_receivers(NonEmpty::singleton(pq_receiver));
    let result = st.propose_transfer_with_policy(
        account.id(),
        &input_selector,
        &change_strategy,
        request.clone(),
        ConfirmationsPolicy::MIN,
        &SpendPolicy::shielded_pools([]).with_transparent(pq_only),
    );
    assert_matches!(
        result,
        Err(crate::data_api::error::Error::InsufficientFunds { available, .. })
            if available == Zatoshis::ZERO
    );

    let named_receiver = TransparentReceiver::from(addr_named);
    let mixed = TransparentSpendPolicy::from_receivers(NonEmpty {
        head: pq_receiver,
        tail: vec![named_receiver],
    });
    let mixed_proposal = st
        .propose_transfer_with_policy(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
            &SpendPolicy::shielded_pools([]).with_transparent(mixed),
        )
        .expect("the mixed restriction permits the named legacy address");
    let selected = mixed_proposal.steps().head.transparent_inputs();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].outpoint(), &named_outpoint);
}

/// Verifies that the value-bounded `select_spendable_transparent_outputs` gather returns
/// only enough UTXOs to cover the requested `TargetValue`, rather than every spendable
/// output held by the account. This is the behavior that prevents wallets with large
/// numbers of small transparent UTXOs (e.g. recovered `zcashd` imports) from falling over
/// when a small transfer is requested.
pub fn value_bounded_transparent_gather<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = *uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Seed the chain with notes that do not belong to us so that heights resolve.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10_000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..10 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }
    st.scan_cached_blocks(start_height, 10);

    // Fund the account with many small dust UTXOs. Each is well above the marginal fee
    // (1_000 zats) so it's spendable, but tiny relative to the total. A naive "return
    // everything" gather would load all of these into memory; the value-bounded gather
    // should only return enough to cover the request.
    let dust_value = Zatoshis::const_from_u64(10_000);
    let n_dust = 50;
    let height = st.wallet().chain_height().unwrap().unwrap();
    for i in 0..n_dust {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&(i as u32).to_le_bytes());
        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::new(hash, 0),
            TxOut::new(dust_value, taddr.script().into()),
            Some(height),
            Some(account.id()),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();
    }

    // Request 30_000 zats — 3x a single dust UTXO, but a small fraction of the total.
    let target = Zatoshis::const_from_u64(30_000);
    let target_height = TargetHeight::from(height + 1);

    let bound = st
        .wallet()
        .select_spendable_transparent_outputs(
            account.id(),
            target_height,
            TxVersion::suggested_for_height(st.network(), BlockHeight::from(target_height)),
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            None,
            TargetValue::AtLeast(target),
            usize::MAX,
            &StandardFeeRule::Zip317,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            &st.full_spend_authority(),
        )
        .expect("value-bounded gather should succeed");

    // The gather should return enough UTXOs to cover the target post-fee, not all 50.
    // Each UTXO is 10_000 zats. Under ZIP 317, `k` P2PKH inputs cost
    // `5_000 * max(2, k)` zats in marginal fee, so the post-fee value of the first `k`
    // gathered UTXOs is `10_000 * k - 5_000 * max(2, k)`. This first reaches the
    // 30_000-zat target at `k = 6` (60_000 - 30_000 = 30_000), one more than the 5
    // UTXOs (50_000 - 25_000 = 25_000) that would still fall short.
    assert!(
        !bound.is_empty(),
        "value-bounded gather should return at least one UTXO",
    );
    assert_eq!(
        bound.len(),
        6,
        "value-bounded gather should return exactly 6 UTXOs (10_000 zats each) to cover \
         30_000 zats net of the ZIP 317 marginal fee for 6 P2PKH inputs",
    );
    assert!(
        bound.len() < n_dust,
        "value-bounded gather should not return all {n_dust} UTXOs (returned {})",
        bound.len(),
    );
    // The summed value should meet the target.
    let total: Zatoshis = bound
        .iter()
        .map(|u| u.value())
        .fold(Zatoshis::ZERO, |acc, v| (acc + v).unwrap());
    assert!(
        total >= target,
        "value-bounded gather should cover the target (got {}, want >= {})",
        u64::from(total),
        u64::from(target),
    );

    // AllFunds should return all eligible UTXOs.
    let all = st
        .wallet()
        .select_spendable_transparent_outputs(
            account.id(),
            target_height,
            TxVersion::suggested_for_height(st.network(), BlockHeight::from(target_height)),
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            None,
            TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
            usize::MAX,
            &StandardFeeRule::Zip317,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            &st.full_spend_authority(),
        )
        .expect("AllFunds gather should succeed");
    assert_eq!(all.len(), n_dust);
}

/// Tests that [`WalletWrite::reserve_next_n_internal_addresses`] reserves sequential
/// internal-scope (change) addresses, that reservation observes the internal-scope gap
/// limit, and that internal-scope reservations are accounted independently of
/// ephemeral-scope reservations.
///
/// This test expects the data store to be configured with the default gap limits, under
/// which the internal-scope gap limit is 5.
///
/// The `is_reached_gap_limit` predicate must return `true` if and only if the provided
/// error is the backend's exact "reached gap limit" error variant, the scope reported by
/// that error is [`TransparentKeyScope::INTERNAL`], and the address index reported by that
/// error equals the provided expected index. It must not match any other error. (A
/// predicate is used because this test cannot name the backend's concrete error type
/// without inverting the crate dependency.)
///
/// `first_batch` is the number of addresses of the first reservation, in `1..W` where `W` is the
/// default internal gap limit; the second reservation takes the remaining `W - first_batch`.
pub fn reserve_next_n_internal_addresses_gap_limit<DSF>(
    dsf: DSF,
    cache: impl TestCache,
    is_reached_gap_limit: impl Fn(
        &<DSF::DataStore as crate::data_api::WalletRead>::Error,
        DSF::AccountId,
        u32,
    ) -> bool,
    first_batch: usize,
) where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let account_id = st.test_account().cloned().unwrap().id();

    // Seed the chain so that a chain height is known; address reservation records the
    // exposure height of each reserved address.
    let not_our_key = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .to_diversifiable_full_viewing_key();
    let not_our_value = Zatoshis::const_from_u64(10000);
    let (start_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    st.scan_cached_blocks(start_height, 1);

    // Reserving internal addresses yields distinct, sequentially-indexed addresses derived
    // under the internal (change) key scope.
    let internal = GapLimits::default().internal().get();
    let window_len = usize::try_from(internal).unwrap();
    assert!((1..window_len).contains(&first_batch));
    let reserved = st
        .wallet_mut()
        .reserve_next_n_internal_addresses(account_id, first_batch, TransactionExpiry::NEVER)
        .unwrap();
    assert_eq!(reserved.len(), first_batch);
    for (i, (_, meta)) in reserved.iter().enumerate() {
        assert_eq!(meta.scope(), Some(TransparentKeyScope::INTERNAL));
        assert_eq!(
            meta.address_index(),
            Some(NonHardenedChildIndex::const_from_index(
                u32::try_from(i).unwrap()
            )),
        );
    }
    // None of the reserved addresses have received funds, so the gap cannot advance: only the
    // rest of the internal window may be reserved. Reservation continues at the next
    // sequential indices, so the returned addresses are distinct from those of the first
    // batch.
    let second_batch = window_len - first_batch;
    let more = st
        .wallet_mut()
        .reserve_next_n_internal_addresses(account_id, second_batch, TransactionExpiry::NEVER)
        .unwrap();
    assert_eq!(more.len(), second_batch);
    for (i, (_, meta)) in more.iter().enumerate() {
        assert_eq!(meta.scope(), Some(TransparentKeyScope::INTERNAL));
        assert_eq!(
            meta.address_index(),
            Some(NonHardenedChildIndex::const_from_index(
                u32::try_from(reserved.len() + i).unwrap()
            )),
        );
    }
    let unique_addrs = reserved
        .iter()
        .chain(more.iter())
        .map(|(a, _)| *a)
        .collect::<HashSet<_>>();
    assert_eq!(unique_addrs.len(), reserved.len() + more.len());

    assert_matches!(
        st.wallet_mut().reserve_next_n_internal_addresses(account_id, 1, TransactionExpiry::NEVER),
        Err(e) if is_reached_gap_limit(&e, account_id, internal)
    );

    // Internal-scope reservations must not consume ephemeral-scope gap space.
    let ephemeral = st
        .wallet_mut()
        .reserve_next_n_ephemeral_addresses(account_id, 1, TransactionExpiry::NEVER)
        .unwrap();
    assert_eq!(ephemeral[0].1.scope(), Some(TransparentKeyScope::EPHEMERAL),);
    assert_eq!(
        ephemeral[0].1.address_index(),
        Some(NonHardenedChildIndex::const_from_index(0)),
    );
}

/// Tests that a reserved internal address becomes available again exactly when the block at
/// the expiry height of its reserving transaction gets [`SETTLEMENT_DEPTH`] confirmations, and
/// that a reservation without an expiry height is never released.
///
/// `is_reached_gap_limit` must hold exactly when the error is the backend's "reached gap
/// limit" error for [`TransparentKeyScope::INTERNAL`] at the given address index. The
/// expiring reservation is for a transaction whose expiry height lies `expiry_delta` blocks
/// above the chain tip.
pub fn internal_reservation_is_released_after_expiry<DSF>(
    dsf: DSF,
    cache: impl TestCache,
    is_reached_gap_limit: impl Fn(&<DSF::DataStore as WalletRead>::Error, DSF::AccountId, u32) -> bool,
    expiry_delta: NonZeroU32,
) where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let account_id = st.test_account().cloned().unwrap().id();
    let internal = GapLimits::default().internal().get();
    let (h0, _) = st.generate_empty_block();
    st.scan_cached_blocks(h0, 1);

    // W - 1 reservations that never expire, then one for a transaction that expires
    // `expiry_delta` blocks above the tip.
    let held = st
        .wallet_mut()
        .reserve_next_n_internal_addresses(
            account_id,
            usize::try_from(internal - 1).unwrap(),
            TransactionExpiry::NEVER,
        )
        .unwrap();
    assert_eq!(u32::try_from(held.len()).unwrap(), internal - 1);
    let expiry = h0 + expiry_delta.get();
    let released = st
        .wallet_mut()
        .reserve_next_n_internal_addresses(
            account_id,
            1,
            TransactionExpiry::from_expiry_height(expiry),
        )
        .unwrap();
    let released_index = released[0].1.address_index().unwrap();
    assert_matches!(
        st.wallet_mut().reserve_next_n_internal_addresses(account_id, 1, TransactionExpiry::NEVER),
        Err(e) if is_reached_gap_limit(&e, account_id, internal)
    );

    // The reservation is released at tip `expiry + SETTLEMENT_DEPTH - 1`, where the block at
    // `expiry` has SETTLEMENT_DEPTH confirmations. Mine to one block short of that tip.
    let release_tip = expiry + (SETTLEMENT_DEPTH - 1);
    settle_payment_at::<DSF>(&mut st, expiry - 1);
    assert_eq!(st.wallet().chain_height().unwrap(), Some(release_tip - 1));
    assert_matches!(
        st.wallet_mut().reserve_next_n_internal_addresses(account_id, 1, TransactionExpiry::NEVER),
        Err(e) if is_reached_gap_limit(&e, account_id, internal)
    );

    // One more block releases exactly the expiring reservation.
    settle_payment_at::<DSF>(&mut st, expiry);
    assert_eq!(st.wallet().chain_height().unwrap(), Some(release_tip));
    let again = st
        .wallet_mut()
        .reserve_next_n_internal_addresses(account_id, 1, TransactionExpiry::NEVER)
        .unwrap();
    assert_eq!(again[0].1.address_index(), Some(released_index));
    assert_matches!(
        st.wallet_mut().reserve_next_n_internal_addresses(account_id, 1, TransactionExpiry::NEVER),
        Err(e) if is_reached_gap_limit(&e, account_id, internal)
    );
}

/// Tests that a reserved ephemeral address is released once the block at the expiry height of
/// its reserving transaction gets [`SETTLEMENT_DEPTH`] confirmations, and not before, so that
/// the wallet then reserves the same index again. The reserving transaction expires
/// `expiry_delta` blocks above the chain tip.
pub fn ephemeral_reservation_is_released_after_expiry<DSF>(
    dsf: DSF,
    cache: impl TestCache,
    expiry_delta: NonZeroU32,
) where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let account_id = st.test_account().cloned().unwrap().id();
    let (h0, _) = st.generate_empty_block();
    st.scan_cached_blocks(h0, 1);

    let expiry = h0 + expiry_delta.get();
    let first = st
        .wallet_mut()
        .reserve_next_n_ephemeral_addresses(
            account_id,
            1,
            TransactionExpiry::from_expiry_height(expiry),
        )
        .unwrap();
    let first_index = first[0].1.address_index();
    let release_tip = expiry + (SETTLEMENT_DEPTH - 1);

    // One block short of the release, the next reservation takes the following index.
    settle_payment_at::<DSF>(&mut st, expiry - 1);
    assert_eq!(st.wallet().chain_height().unwrap(), Some(release_tip - 1));
    let held = st
        .wallet_mut()
        .reserve_next_n_ephemeral_addresses(account_id, 1, TransactionExpiry::NEVER)
        .unwrap();
    assert_ne!(held[0].1.address_index(), first_index);

    // At the release tip, the first index is available again.
    settle_payment_at::<DSF>(&mut st, expiry);
    assert_eq!(st.wallet().chain_height().unwrap(), Some(release_tip));
    let again = st
        .wallet_mut()
        .reserve_next_n_ephemeral_addresses(account_id, 1, TransactionExpiry::NEVER)
        .unwrap();
    assert_eq!(again[0].1.address_index(), first_index);

    // The wallet reports the lower of the stored exposure height and the chain tip, so the
    // re-reserved address keeps the height of its first exposure.
    let first_exposure = assert_matches!(
        first[0].1.exposure(),
        Exposure::Exposed { at_height, .. } => at_height
    );
    assert_matches!(
        again[0].1.exposure(),
        Exposure::Exposed { at_height, .. } if at_height == first_exposure
    );
}

/// Tests the full lifecycle of a t->t transfer with transparent change: a change strategy
/// configured with [`TransparentChangePolicy::TransparentChangeAllowed`] must propose a
/// non-ephemeral transparent change output, and transaction creation must send that change
/// to a previously-unexposed internal-scope (change) transparent address of the spending
/// account, where it is recorded as received and becomes spendable once mined.
///
/// [`TransparentChangePolicy::TransparentChangeAllowed`]: crate::fees::TransparentChangePolicy::TransparentChangeAllowed
pub fn propose_t2t_with_transparent_change<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let utxo_value = Zatoshis::const_from_u64(100_000);
    let transfer_amount = Zatoshis::const_from_u64(40_000);
    let (mut st, account, outpoint) = setup_transparent_only_account(dsf, cache, utxo_value);

    let network = *st.network();
    let request = t2t_request(&network, transfer_amount);

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling)
            .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

    let proposal = st
        .propose_transfer_with_policy(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
            &SpendPolicy::default().with_transparent(TransparentSpendPolicy::any_account_addr()),
        )
        .expect("t->t proposal with transparent change must succeed");

    // A t->t transfer with non-ephemeral transparent change is a single step.
    assert_eq!(proposal.steps().len(), 1);
    let step = &proposal.steps().head;
    assert_eq!(step.transparent_inputs().len(), 1);
    assert_eq!(step.transparent_inputs()[0].outpoint(), &outpoint);
    assert!(step.shielded_inputs().is_none());

    // Under ZIP 317, one P2PKH input and two P2PKH outputs (the payment plus the change
    // output) require `5_000 * max(1, 2) = 10_000` zats in fees.
    let expected_fee = Zatoshis::const_from_u64(10_000);
    let expected_change = ((utxo_value - transfer_amount).unwrap() - expected_fee).unwrap();
    assert_eq!(step.balance().fee_required(), expected_fee);
    assert_eq!(
        step.balance().proposed_change(),
        [ChangeValue::legacy_transparent(expected_change)],
    );
    assert!(!step.balance().proposed_change()[0].is_ephemeral());

    // A proposal containing a transparent change output must survive a serialization
    // round trip.
    super::check_proposal_serialization_roundtrip(&network, st.wallet(), &proposal);

    // Creating the transaction should reserve an internal-scope address for the change.
    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .expect("transaction creation must succeed");
    assert_eq!(txids.len(), 1);
    let txid = txids.head;

    // The transaction must be fully transparent, with exactly the payment and change outputs.
    let tx = st
        .wallet()
        .get_transaction(txid)
        .unwrap()
        .expect("the created transaction is retrievable");
    assert!(tx.sapling_bundle().is_none());
    #[cfg(feature = "orchard")]
    assert!(tx.orchard_bundle().is_none());
    let bundle = tx
        .transparent_bundle()
        .expect("the transaction has a transparent bundle");
    assert_eq!(bundle.vin().len(), 1);
    assert_eq!(bundle.vout().len(), 2);

    // Identify the change output as the output that does not pay the external recipient.
    let payment_recipient = TransparentAddress::PublicKeyHash([7u8; 20]);
    let change_outputs: Vec<_> = bundle
        .vout()
        .iter()
        .filter(|out| out.recipient_address() != Some(payment_recipient))
        .collect();
    assert_eq!(change_outputs.len(), 1);
    let change_output = change_outputs[0];
    assert_eq!(change_output.value(), expected_change);
    let change_address = change_output
        .recipient_address()
        .expect("the change output pays a standard P2PKH address");

    // The change address must be an internal-scope (change) address of the spending account,
    // exposed at the current chain height by having been reserved for change.
    let receivers = st
        .wallet()
        .get_transparent_receivers(account.id(), true, false)
        .unwrap();
    let change_meta = receivers
        .get(&change_address.into())
        .expect("the change address belongs to the spending account");
    assert_eq!(change_meta.scope(), Some(TransparentKeyScope::INTERNAL));
    let cur_height = st.wallet().chain_height().unwrap().unwrap();
    assert_matches!(
        change_meta.exposure(),
        Exposure::Exposed { at_height, .. } if at_height == cur_height
    );

    // Mine the transaction; the change output should then be spendable at the change address.
    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);
    // Scanning the block does not record this transparent-only transaction as mined, so the test
    // sets its status; a payment spends the change only once it is mined.
    st.wallet_mut()
        .set_transaction_status(txid, TransactionStatus::Mined(h))
        .unwrap();

    let mut expected_balance = Balance::ZERO;
    expected_balance
        .add_spendable_value(expected_change)
        .unwrap();
    check_balance::<DSF>(
        &st,
        &account,
        &change_address,
        ConfirmationsPolicy::MIN,
        &expected_balance,
    );
}

/// Tests that when a fully-transparent transaction balances exactly (input value equals
/// payments plus the minimum fee), no transparent change output is produced even when the
/// change strategy is configured with [`TransparentChangePolicy::TransparentChangeAllowed`].
///
/// [`TransparentChangePolicy::TransparentChangeAllowed`]: crate::fees::TransparentChangePolicy::TransparentChangeAllowed
pub fn propose_t2t_transparent_change_exact_match<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    // Under ZIP 317, one P2PKH input and one P2PKH output require the minimum fee of
    // 10_000 zats, so a 50_000-zat UTXO exactly covers a 40_000-zat payment.
    let utxo_value = Zatoshis::const_from_u64(50_000);
    let transfer_amount = Zatoshis::const_from_u64(40_000);
    let (mut st, account, _outpoint) = setup_transparent_only_account(dsf, cache, utxo_value);

    let network = *st.network();
    let request = t2t_request(&network, transfer_amount);

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling)
            .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

    let proposal = st
        .propose_transfer_with_policy(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
            &SpendPolicy::default().with_transparent(TransparentSpendPolicy::any_account_addr()),
        )
        .expect("exactly-balanced t->t proposal must succeed");

    assert_eq!(proposal.steps().len(), 1);
    let step = &proposal.steps().head;
    assert_eq!(
        step.balance().fee_required(),
        Zatoshis::const_from_u64(10_000),
    );
    assert_eq!(step.balance().proposed_change(), []);
}

/// A transparent output of the wallet that [`setup_confirmations_test_wallet`] builds, together
/// with the facts of the output that decide the confirmations it requires.
#[derive(Clone, Debug)]
struct ConfirmationsTestCoin {
    name: &'static str,
    outpoint: OutPoint,
    value: Zatoshis,
    receiver: TransparentReceiver,
    receiving_key_scope: zip32::Scope,
    mined_height: Option<BlockHeight>,
    tx_trusted: bool,
    sent_by_wallet_to_self: bool,
}

impl ConfirmationsTestCoin {
    /// Returns whether `confirmations_policy` permits spending this coin at `target_height` in
    /// a transaction of the kind `spend_purpose`.
    fn spendable(
        &self,
        confirmations_policy: ConfirmationsPolicy,
        target_height: TargetHeight,
        spend_purpose: SpendPurpose,
    ) -> bool {
        confirmations_policy.confirmations_until_spendable(
            target_height,
            spend_purpose,
            PoolType::LEGACY_TRANSPARENT,
            Some(self.receiving_key_scope),
            self.mined_height,
            self.tx_trusted,
            self.sent_by_wallet_to_self,
            None,
            false,
        ) == 0
    }

    /// Returns whether this coin is change: the wallet sent it to itself, or received it at an
    /// internal receiver. An explicit trust mark does not make a coin change.
    fn is_change(&self) -> bool {
        self.sent_by_wallet_to_self || self.receiving_key_scope == zip32::Scope::Internal
    }

    /// Adds the value of this coin to the field of `balance` that a balance at `target_height`
    /// under `confirmations_policy` reports it in: spendable once a payment may spend it; until
    /// then, change pending confirmation if it is change, and pending spendability otherwise.
    fn add_expected_value(
        &self,
        balance: &mut Balance,
        confirmations_policy: ConfirmationsPolicy,
        target_height: TargetHeight,
    ) {
        if self.spendable(confirmations_policy, target_height, SpendPurpose::Payment) {
            balance.add_spendable_value(self.value).unwrap();
        } else if self.is_change() {
            balance.add_pending_change_value(self.value).unwrap();
        } else {
            balance.add_pending_spendable_value(self.value).unwrap();
        }
    }
}

/// Builds a wallet with a single account that holds one transparent coin of each kind that the
/// confirmations rule distinguishes.
///
/// Inputs: the data store factory and the block cache.
///
/// Outputs: the test state, the account, its external and internal receivers, and its coins:
/// - `self-sent`: an output at an external receiver of a transaction that spends an output of the
///   account, which is trusted change;
/// - `internal`: an output at an internal receiver, which is trusted change;
/// - `marked`: an output of a transaction that the user marked as trusted, which is not change;
/// - `third-party`: the most valuable output, at an external receiver and mined last, which is
///   untrusted;
/// - `early third-party`: an untrusted output mined first;
/// - `unmined`: an untrusted output of an unmined transaction that never expires.
///
/// The third-party coin's block is the chain tip. The account holds no other unspent transparent
/// output, and every coin is worth more than the ZIP 317 marginal fee.
///
/// Side effects: None outside the returned test state.
#[allow(clippy::type_complexity)]
fn setup_confirmations_test_wallet<DSF>(
    dsf: DSF,
    cache: impl TestCache,
) -> (
    TestState<impl TestCache, <DSF as DataStoreFactory>::DataStore, LocalNetwork>,
    <DSF as DataStoreFactory>::AccountId,
    [TransparentReceiver; 2],
    [ConfirmationsTestCoin; 6],
)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let account_id = st.test_account().cloned().unwrap().id();
    let external = wallet_taddr(st.wallet(), account_id);

    let receive = |st: &mut TestState<_, DSF::DataStore, LocalNetwork>,
                   vin: &[OutPoint],
                   taddr: TransparentAddress,
                   value: Zatoshis| {
        let (height, _, txid) = st.generate_next_block_transparent(vin, &[(taddr, value)]);
        st.scan_cached_blocks(height, 1);
        (OutPoint::new(txid.into(), 0), height, txid)
    };
    let coin =
        |name, outpoint, value, receiver: TransparentAddress, receiving_key_scope, mined_height| {
            ConfirmationsTestCoin {
                name,
                outpoint,
                value,
                receiver: receiver.into(),
                receiving_key_scope,
                mined_height,
                tx_trusted: false,
                sent_by_wallet_to_self: false,
            }
        };

    let early_value = Zatoshis::const_from_u64(50_000);
    let (early_outpoint, early_height, _) = receive(&mut st, &[], external, early_value);
    let funding_value = Zatoshis::const_from_u64(300_000);
    let (funding_outpoint, _, _) = receive(&mut st, &[], external, funding_value);

    let self_sent_value = Zatoshis::const_from_u64(200_000);
    let (self_sent_outpoint, self_sent_height, _) =
        receive(&mut st, &[funding_outpoint], external, self_sent_value);

    let internal = st
        .wallet_mut()
        .reserve_next_n_internal_addresses(account_id, 1, TransactionExpiry::NEVER)
        .unwrap()[0]
        .0;
    let internal_value = Zatoshis::const_from_u64(150_000);
    let (internal_outpoint, internal_height, _) = receive(&mut st, &[], internal, internal_value);

    let marked_value = Zatoshis::const_from_u64(100_000);
    let (marked_outpoint, marked_height, marked_txid) =
        receive(&mut st, &[], external, marked_value);
    st.wallet_mut().set_tx_trust(marked_txid, true).unwrap();

    let third_party_value = Zatoshis::const_from_u64(500_000);
    let (third_party_outpoint, third_party_height, _) =
        receive(&mut st, &[], external, third_party_value);

    // A transaction that never expires, which the wallet holds as unmined.
    let unmined_value = Zatoshis::const_from_u64(70_000);
    let unmined_tx = fake_transparent_payment_tx(1, &[], unmined_value, &external);
    let unmined_outpoint = OutPoint::new(unmined_tx.txid().into(), 0);
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &unmined_tx, None).unwrap();

    let coins = [
        coin(
            "early third-party",
            early_outpoint,
            early_value,
            external,
            zip32::Scope::External,
            Some(early_height),
        ),
        ConfirmationsTestCoin {
            sent_by_wallet_to_self: true,
            ..coin(
                "self-sent",
                self_sent_outpoint,
                self_sent_value,
                external,
                zip32::Scope::External,
                Some(self_sent_height),
            )
        },
        coin(
            "internal",
            internal_outpoint,
            internal_value,
            internal,
            zip32::Scope::Internal,
            Some(internal_height),
        ),
        ConfirmationsTestCoin {
            tx_trusted: true,
            ..coin(
                "marked",
                marked_outpoint,
                marked_value,
                external,
                zip32::Scope::External,
                Some(marked_height),
            )
        },
        coin(
            "third-party",
            third_party_outpoint,
            third_party_value,
            external,
            zip32::Scope::External,
            Some(third_party_height),
        ),
        coin(
            "unmined",
            unmined_outpoint,
            unmined_value,
            external,
            zip32::Scope::External,
            None,
        ),
    ];
    let receivers = [
        TransparentReceiver::from(external),
        TransparentReceiver::from(internal),
    ];

    (st, account_id, receivers, coins)
}

/// Returns the policies under which the confirmations tests run: the default policy, and the same
/// policy without the zero-confirmation shielding allowance.
fn confirmations_test_policies() -> [ConfirmationsPolicy; 2] {
    let default_policy = ConfirmationsPolicy::default();
    assert!(default_policy.allow_zero_conf_shielding());
    let no_allowance_policy =
        ConfirmationsPolicy::new(default_policy.trusted(), default_policy.untrusted(), false)
            .unwrap();
    [default_policy, no_allowance_policy]
}

/// Verifies that the transparent selectors apply the confirmations rule of
/// [`ConfirmationsPolicy::confirmations_until_spendable`] to each output, from the facts of that
/// output, for payments and for shielding.
///
/// The wallet holds the coins of `setup_confirmations_test_wallet`. At each depth from the last
/// coin's block through past the untrusted requirement, under the default policy and under the
/// same policy without the zero-confirmation shielding allowance, the test checks that each
/// selector returns exactly the outputs that the rule permits, and that a value-targeted payment
/// gather returns the most valuable permitted output, so that a more valuable output that the rule
/// excludes neither counts toward the target nor displaces it.
pub fn transparent_confirmations_apply_per_output<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let (mut st, account_id, receivers, coins) = setup_confirmations_test_wallet(dsf, cache);
    let policies = confirmations_test_policies();
    let untrusted = u32::from(policies[0].untrusted());
    let lock_filter = LockFilter::Policy(&LockedInputPolicy::Exclude);
    let names = |outputs: &[WalletTransparentOutput<_>]| {
        let mut names = outputs
            .iter()
            .map(|output| {
                coins
                    .iter()
                    .find(|coin| &coin.outpoint == output.outpoint())
                    .map_or("unknown", |coin| coin.name)
            })
            .collect::<Vec<_>>();
        names.sort_unstable();
        names
    };

    // The third-party coin's block is the chain tip, so the first target height gives it one
    // confirmation; the loop ends past the depth at which every mined coin is spendable.
    for _ in 0..=untrusted {
        let target_height = TargetHeight::from(st.wallet().chain_height().unwrap().unwrap() + 1);
        let tx_version =
            TxVersion::suggested_for_height(st.network(), BlockHeight::from(target_height));
        for policy in policies {
            let expected = |spend_purpose| {
                let mut expected = coins
                    .iter()
                    .filter(|coin| coin.spendable(policy, target_height, spend_purpose))
                    .map(|coin| coin.name)
                    .collect::<Vec<_>>();
                expected.sort_unstable();
                expected
            };
            let context = format!(
                "target height {target_height:?}, allowance {}",
                policy.allow_zero_conf_shielding()
            );

            // The payment gather of `propose_transaction`.
            let gather = |target_value, max_inputs| {
                st.wallet()
                    .select_spendable_transparent_outputs(
                        account_id,
                        target_height,
                        tx_version,
                        policy,
                        CoinbaseFilter::AllTransparentOutputs,
                        None,
                        target_value,
                        max_inputs,
                        &StandardFeeRule::Zip317,
                        lock_filter,
                        &st.full_spend_authority(),
                    )
                    .unwrap()
            };
            let payment = expected(SpendPurpose::Payment);
            assert_eq!(
                names(&gather(
                    TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                    usize::MAX
                )),
                payment,
                "payment gather, {context}",
            );

            // The most valuable output that the rule permits for a payment.
            let most_valuable = coins
                .iter()
                .filter(|coin| coin.spendable(policy, target_height, SpendPurpose::Payment))
                .max_by_key(|coin| coin.value)
                .map(|coin| coin.name);
            assert_eq!(
                names(&gather(
                    TargetValue::AtLeast(Zatoshis::const_from_u64(1)),
                    usize::MAX
                )),
                Vec::from_iter(most_valuable),
                "value-targeted payment gather, {context}",
            );
            assert_eq!(
                names(&gather(
                    TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                    1
                )),
                Vec::from_iter(most_valuable),
                "single-input payment gather, {context}",
            );

            for spend_purpose in [SpendPurpose::Payment, SpendPurpose::Shielding] {
                let outputs = st
                    .wallet()
                    .get_spendable_transparent_outputs_for_addresses(
                        &receivers,
                        target_height,
                        policy,
                        spend_purpose,
                        CoinbaseFilter::AllTransparentOutputs,
                        lock_filter,
                        &st.full_spend_authority(),
                    )
                    .unwrap();
                assert_eq!(
                    names(&outputs),
                    expected(spend_purpose),
                    "{spend_purpose:?} read, {context}",
                );
            }
        }
        st.generate_and_scan_empty_blocks(1);
    }
}

/// Verifies that the wallet summary and [`WalletRead::get_transparent_balances`] report a
/// transparent coin as spendable exactly when a payment may spend it under the confirmations
/// rule of [`ConfirmationsPolicy::confirmations_until_spendable`], whatever the zero-confirmation
/// shielding allowance.
///
/// The wallet holds the coins of `setup_confirmations_test_wallet`. At each depth from the last
/// coin's block through past the untrusted requirement, under the default policy and under the
/// same policy without the zero-confirmation shielding allowance, the test checks that:
/// - the regular transparent balance of the account in the summary reports the value of each coin
///   that a payment may spend as spendable; the value of each other change coin as change pending
///   confirmation; and the value of each other coin as pending spendability;
/// - [`WalletRead::get_transparent_balances`] reports the same classification for each receiver,
///   so that its balances sum to the summary's balance.
///
/// Under the default policy, a third-party coin is therefore pending until it has the untrusted
/// confirmations, and without the allowance, a trusted coin is spendable at the trusted depth.
pub fn transparent_balances_follow_payment_rule<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let (mut st, account_id, receivers, coins) = setup_confirmations_test_wallet(dsf, cache);
    let policies = confirmations_test_policies();
    let trusted = u32::from(policies[0].trusted());
    let untrusted = u32::from(policies[0].untrusted());
    assert!(trusted < untrusted);
    let third_party = coins.iter().find(|c| c.name == "third-party").unwrap();
    let self_sent = coins.iter().find(|c| c.name == "self-sent").unwrap();
    let third_party_height = third_party.mined_height.unwrap();
    let self_sent_height = self_sent.mined_height.unwrap();

    let mut checked_pending_third_party = false;
    let mut checked_trusted_depth = false;
    for _ in 0..=untrusted {
        let target_height = TargetHeight::from(st.wallet().chain_height().unwrap().unwrap() + 1);
        for policy in policies {
            let context = format!(
                "target height {target_height:?}, allowance {}",
                policy.allow_zero_conf_shielding()
            );
            let expected_for = |receiver: Option<&TransparentReceiver>| {
                let mut balance = Balance::ZERO;
                for coin in coins
                    .iter()
                    .filter(|coin| receiver.is_none_or(|r| &coin.receiver == r))
                {
                    coin.add_expected_value(&mut balance, policy, target_height);
                }
                balance
            };

            let summary = st
                .wallet()
                .get_wallet_summary(policy, &st.full_spend_authority())
                .unwrap()
                .unwrap();
            let account_balance = summary.account_balances().get(&account_id).unwrap();
            assert_eq!(
                account_balance.unshielded_regular_balance(),
                &expected_for(None),
                "summary, {context}",
            );
            assert_eq!(
                account_balance.unshielded_coinbase_balance(),
                &Balance::ZERO,
                "{context}"
            );

            let per_receiver = st
                .wallet()
                .get_transparent_balances(
                    account_id,
                    target_height,
                    policy,
                    &st.full_spend_authority(),
                )
                .unwrap();
            let mut total = Balance::ZERO;
            for receiver in &receivers {
                let balance = per_receiver
                    .get(receiver)
                    .map_or(Balance::ZERO, |(_, balance)| *balance);
                assert_eq!(
                    balance,
                    expected_for(Some(receiver)),
                    "{receiver:?}, {context}"
                );
                total = (total + balance).unwrap();
            }
            assert_eq!(
                &total,
                account_balance.unshielded_regular_balance(),
                "{context}"
            );

            // The cases that the rule distinguishes from the reduction of the policy to a single
            // minimum, which the balances previously applied.
            let depth = |mined: BlockHeight| u32::from(target_height) - u32::from(mined);
            if policy.allow_zero_conf_shielding() && depth(third_party_height) < untrusted {
                assert!(
                    !third_party.spendable(policy, target_height, SpendPurpose::Payment),
                    "{context}"
                );
                checked_pending_third_party = true;
            }
            if !policy.allow_zero_conf_shielding()
                && (trusted..untrusted).contains(&depth(self_sent_height))
            {
                assert!(
                    self_sent.spendable(policy, target_height, SpendPurpose::Payment),
                    "{context}"
                );
                checked_trusted_depth = true;
            }
        }
        st.generate_and_scan_empty_blocks(1);
    }
    assert!(checked_pending_third_party && checked_trusted_depth);
}

/// Under [`ConfirmationsPolicy::default`], a payment whose [`SpendPolicy`] permits transparent
/// spending selects a third-party transparent coin only once the coin has
/// [`ConfirmationsPolicy::untrusted`] confirmations. Shielding spends the same coin with a single
/// confirmation, as [`ConfirmationsPolicy::allow_zero_conf_shielding`] permits.
pub fn payment_requires_untrusted_transparent_confirmations<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let utxo_value = Zatoshis::const_from_u64(100_000);
    let (mut st, account, outpoint) = setup_transparent_only_account(dsf, cache, utxo_value);
    let taddr = *st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    let confirmations_policy = ConfirmationsPolicy::default();
    assert!(confirmations_policy.allow_zero_conf_shielding());
    let untrusted = u32::from(confirmations_policy.untrusted());
    assert!(untrusted > 2);

    let network = *st.network();
    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling);
    let spend_policy =
        SpendPolicy::default().with_transparent(TransparentSpendPolicy::any_account_addr());
    macro_rules! pay {
        () => {
            st.propose_transfer_with_policy(
                account.id(),
                &input_selector,
                &change_strategy,
                t2t_request(&network, Zatoshis::const_from_u64(40_000)),
                confirmations_policy,
                &spend_policy,
            )
        };
    }
    // `setup_transparent_only_account` mines the coin at the chain tip.
    let mined_height = st.wallet().chain_height().unwrap().unwrap();
    let confirmations = |chain_height: BlockHeight| chain_height + 1 - mined_height;

    // With one confirmation, the payment does not select the coin.
    assert_eq!(
        confirmations(st.wallet().chain_height().unwrap().unwrap()),
        1
    );
    assert_matches!(
        pay!(),
        Err(crate::data_api::error::Error::InsufficientFunds { .. })
    );

    // Shielding selects the coin at the same height.
    let shielding = st
        .propose_shielding(
            &input_selector,
            &change_strategy,
            Zatoshis::const_from_u64(10_000),
            &[TransparentReceiver::from(taddr)],
            account.id(),
            confirmations_policy,
            CoinbaseFilter::NonCoinbaseOnly,
        )
        .expect("shielding may spend a coin with one confirmation");
    assert_eq!(
        shielding
            .steps()
            .head
            .transparent_inputs()
            .iter()
            .map(WalletTransparentOutput::outpoint)
            .collect::<Vec<_>>(),
        [&outpoint]
    );

    // With one confirmation fewer than required, the payment still does not select the coin.
    let tip = st.generate_and_scan_empty_blocks(usize::try_from(untrusted - 2).unwrap());
    assert_eq!(confirmations(tip), untrusted - 1);
    assert_matches!(
        pay!(),
        Err(crate::data_api::error::Error::InsufficientFunds { .. })
    );

    // With the required confirmations, the payment selects the coin.
    let tip = st.generate_and_scan_empty_blocks(1);
    assert_eq!(confirmations(tip), untrusted);
    let payment = pay!().expect("the coin has the required confirmations");
    assert_eq!(
        payment
            .steps()
            .head
            .transparent_inputs()
            .iter()
            .map(WalletTransparentOutput::outpoint)
            .collect::<Vec<_>>(),
        [&outpoint]
    );
}

/// Returns the confirmations that `wallet` reports, through [`WalletRead::get_received_outputs`],
/// that the transparent output at `outpoint` requires before it can be spent at `target_height`
/// in a transaction of the kind `spend_purpose`.
///
/// Panics if the wallet reports no transparent output at `outpoint`.
fn reported_confirmations_until_spendable<DbT: WalletRead>(
    wallet: &DbT,
    outpoint: &OutPoint,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    spend_purpose: SpendPurpose,
) -> u32
where
    DbT::Error: core::fmt::Debug,
{
    let output_index = usize::try_from(outpoint.n()).unwrap();
    wallet
        .get_received_outputs(
            zcash_protocol::TxId::from_bytes(*outpoint.hash()),
            target_height,
            confirmations_policy,
            spend_purpose,
        )
        .unwrap()
        .into_iter()
        .find(|output| {
            output.pool_type() == PoolType::LEGACY_TRANSPARENT
                && output.output_index() == output_index
        })
        .expect("the wallet received the output")
        .confirmations_until_spendable()
}

/// Verifies that [`WalletRead::get_received_outputs`] reports, for each transparent output and
/// each [`SpendPurpose`], the confirmations that
/// [`ConfirmationsPolicy::confirmations_until_spendable`] requires of the output, and that the
/// payment gather of `propose_transaction` returns an output exactly when the report for
/// [`SpendPurpose::Payment`] is zero.
///
/// The wallet holds a third-party output, which is untrusted, and, mined last, an output at an
/// external receiver of a transaction that spends an output of the account, which the wallet
/// sent to itself and which is therefore trusted. From one confirmation of the last output
/// through the untrusted requirement, under the default policy and under the same policy without
/// the zero-confirmation shielding allowance, the test checks that:
/// - for a payment, the third-party output requires the untrusted confirmations, and the
///   self-sent output requires the trusted confirmations;
/// - for shielding, each output requires no confirmations under the allowance, and the same
///   confirmations as for a payment without it;
/// - each report equals the value of `confirmations_until_spendable` for the facts of the output.
pub fn received_outputs_report_confirmations_for_spend_purpose<DSF>(dsf: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(dsf)
        .with_block_cache(cache)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let account_id = st.test_account().cloned().unwrap().id();
    let external = wallet_taddr(st.wallet(), account_id);

    let receive =
        |st: &mut TestState<_, DSF::DataStore, LocalNetwork>, vin: &[OutPoint], value: Zatoshis| {
            let (height, _, txid) = st.generate_next_block_transparent(vin, &[(external, value)]);
            st.scan_cached_blocks(height, 1);
            (OutPoint::new(txid.into(), 0), height)
        };
    let (funding_outpoint, _) = receive(&mut st, &[], Zatoshis::const_from_u64(300_000));
    let (third_party_outpoint, third_party_height) =
        receive(&mut st, &[], Zatoshis::const_from_u64(500_000));
    let (self_sent_outpoint, self_sent_height) = receive(
        &mut st,
        &[funding_outpoint],
        Zatoshis::const_from_u64(200_000),
    );
    // (name, outpoint, mined height, whether the wallet sent the output to itself)
    let coins = [
        (
            "third-party",
            &third_party_outpoint,
            third_party_height,
            false,
        ),
        ("self-sent", &self_sent_outpoint, self_sent_height, true),
    ];

    let default_policy = ConfirmationsPolicy::default();
    assert!(default_policy.allow_zero_conf_shielding());
    let no_allowance_policy =
        ConfirmationsPolicy::new(default_policy.trusted(), default_policy.untrusted(), false)
            .unwrap();
    let trusted = u32::from(default_policy.trusted());
    let untrusted = u32::from(default_policy.untrusted());
    assert!(trusted < untrusted);
    let lock_filter = LockFilter::Policy(&LockedInputPolicy::Exclude);

    // The self-sent output's block is the chain tip, so the first target height gives it one
    // confirmation; the loop ends at the depth at which both outputs are spendable.
    for _ in 0..untrusted {
        let target_height = TargetHeight::from(st.wallet().chain_height().unwrap().unwrap() + 1);
        let tx_version =
            TxVersion::suggested_for_height(st.network(), BlockHeight::from(target_height));
        let depth = |mined_height: BlockHeight| u32::from(target_height) - u32::from(mined_height);
        for policy in [default_policy, no_allowance_policy] {
            let context = format!(
                "target height {target_height:?}, allowance {}",
                policy.allow_zero_conf_shielding()
            );
            let report = |outpoint, spend_purpose| {
                reported_confirmations_until_spendable(
                    st.wallet(),
                    outpoint,
                    target_height,
                    policy,
                    spend_purpose,
                )
            };
            let gathered = st
                .wallet()
                .select_spendable_transparent_outputs(
                    account_id,
                    target_height,
                    tx_version,
                    policy,
                    CoinbaseFilter::AllTransparentOutputs,
                    None,
                    TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                    usize::MAX,
                    &StandardFeeRule::Zip317,
                    lock_filter,
                    &st.full_spend_authority(),
                )
                .unwrap();

            for (name, outpoint, mined_height, sent_by_wallet_to_self) in coins {
                let payment_confirmations = if sent_by_wallet_to_self {
                    trusted
                } else {
                    untrusted
                }
                .saturating_sub(depth(mined_height));
                for spend_purpose in [SpendPurpose::Payment, SpendPurpose::Shielding] {
                    let reported = report(outpoint, spend_purpose);
                    let expected = if spend_purpose == SpendPurpose::Shielding
                        && policy.allow_zero_conf_shielding()
                    {
                        0
                    } else {
                        payment_confirmations
                    };
                    assert_eq!(reported, expected, "{name} {spend_purpose:?}, {context}");
                    assert_eq!(
                        reported,
                        policy.confirmations_until_spendable(
                            target_height,
                            spend_purpose,
                            PoolType::LEGACY_TRANSPARENT,
                            Some(zip32::Scope::External),
                            Some(mined_height),
                            false,
                            sent_by_wallet_to_self,
                            None,
                            false,
                        ),
                        "{name} {spend_purpose:?} against the rule, {context}",
                    );
                }
                assert_eq!(
                    gathered.iter().any(|output| output.outpoint() == outpoint),
                    payment_confirmations == 0,
                    "{name} payment gather, {context}",
                );
            }
        }
        st.generate_and_scan_empty_blocks(1);
    }
}
