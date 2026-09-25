//! Proposals and fee quotes for moving account funds to a post-quantum P2SH receiver.

use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
};

use nonempty::NonEmpty;
use sapling::builder::BundleType;
use transparent::bundle::pq;
use zcash_address::unified::Zip273Receiver;
use zcash_keys::{
    address::{Receiver, TransparentReceiver},
    keys::zip273::PqKeyIndex,
};
use zcash_primitives::transaction::{
    TxVersion,
    builder::BundlePadding,
    coinbase::is_coinbase,
    fees::{FeeRule, transparent::InputView},
};
use zcash_protocol::{
    PoolType, ShieldedPool, TxId,
    consensus::{BlockHeight, BranchId, Parameters},
    value::{BalanceError, Zatoshis},
    zip218,
};
use zip321::{Payment, TransactionRequest};

use crate::{
    data_api::{
        CoinbaseFilter, InputSource, MaxSpendMode, ReceivedNotes, SimpleNoteRetention, TargetValue,
        WalletRead, error::Error, spend_authority::SpendAuthority,
    },
    fees::{
        ChangeError, StandardFeeRule, TransactionBalance,
        common::{OutputManifest, check_for_uneconomic_inputs},
        zip317::Zip317FeeRule,
    },
    proposal::{
        BundleSizeEstimate, MaxTransactionSize, Proposal, ProposalError, ShieldedInputs, Step,
        TransactionSizeEstimate,
    },
    wallet::{ReceivedNote, WalletTransparentOutput},
};

use super::{
    ConfirmationsPolicy, ProposeSendMaxErrT, SpendPurpose, TargetHeight, check_shielding_complete,
    check_shielding_inputs_owned,
    input_selection::{
        DEFAULT_SHIELDING_BLOCK_SPACE_PERCENT, LockFilter, LockedInputPolicy, PoolCounts,
        ReplacementSearch, SHIELDED_POOLS, TransparentPayment, cap_transparent_inputs,
        check_ephemeral_input_linkability, check_pq_payment_dust, pool_index,
        positive_payment_after_fee, pq_receivers_supported, select_within_action_limits,
        shielded_fee_counts, shielding_max_inputs, transparent_input_bytes,
    },
    transparent_spend_candidates,
};

#[cfg(feature = "orchard")]
use {
    super::input_selection::{
        ironwood_bundle_version_for_height, orchard_bundle_version_for_height,
    },
    crate::fees::ChangeValue,
};

const VERSION: TxVersion = TxVersion::V7;
const FEE_RULE: StandardFeeRule = StandardFeeRule::Zip317;

/// The amount to take from a source pool before deducting the transaction fee.
#[derive(Clone, Copy, Debug)]
pub enum PqTransferAmount {
    /// Take all funds according to the specified [`MaxSpendMode`].
    All(MaxSpendMode),
    /// Take exactly this amount. Any excess value of selected notes is returned as change.
    Exact(Zatoshis),
}

/// The pools to use as sources for a post-quantum transfer. Omitted pools are untouched.
#[derive(Clone, Copy, Debug)]
pub struct PqTransferSources {
    legacy_transparent: Option<PqTransferAmount>,
    sapling: Option<PqTransferAmount>,
    orchard: Option<PqTransferAmount>,
    ironwood: Option<PqTransferAmount>,
}

impl PqTransferSources {
    /// Specifies the amount to take from each pool. Pass `None` to omit a pool.
    ///
    /// An exact legacy transparent amount is rejected when selecting inputs.
    pub const fn new(
        legacy_transparent: Option<PqTransferAmount>,
        sapling: Option<PqTransferAmount>,
        orchard: Option<PqTransferAmount>,
        ironwood: Option<PqTransferAmount>,
    ) -> Self {
        Self {
            legacy_transparent,
            sapling,
            orchard,
            ironwood,
        }
    }
}

/// Errors from selecting, pricing, or proposing a transfer to an account's post-quantum receiver.
pub type PqTransferError<DbT> = ProposeSendMaxErrT<DbT, Infallible, StandardFeeRule>;

/// Proposes one version 7 transaction that pays the post-quantum P2SH receiver at external key
/// index zero of `account`.
///
/// Each selected shielded pool supplies its requested amount independently. Excess note value
/// from exact requests is returned in one internal Ironwood note. The fee is deducted from the
/// post-quantum payment, which must meet the post-quantum relay dust threshold.
///
/// Legacy transparent inputs must meet the untrusted confirmation requirement and be known to be
/// non-coinbase. Locked inputs are excluded. Transparent inputs are selected highest-value first
/// within the shielding input cap and the space left by the shielded bundles. Spending from
/// multiple transparent addresses links them on chain. An ephemeral address cannot be combined
/// with another address or with shielded inputs. The proposal does not modify the wallet.
///
/// Only inputs that `spend_authority` authorizes are selected, and value that it does not
/// authorize is never counted as left behind; see [`SpendAuthority`].
///
/// # Errors
///
/// Returns [`ProposalError::IncompatibleTxVersion`] before NU8,
/// [`ProposalError::PqTransferNoReceiver`] if the receiver at index zero is not provisioned, and
/// [`ProposalError::PqTransferNoIronwoodReceiver`] if there is change but no Ironwood receiver.
/// See [`quote_move_to_pq_receiver`] for selection errors. Insufficient value to cover the fee and
/// make a positive payment returns [`Error::InsufficientFunds`]; a positive payment below the
/// relay dust threshold returns [`ProposalError::PqPaymentBelowDustThreshold`]. Returns
/// [`ProposalError::TransactionTooLarge`] if the proposed transaction would exceed
/// `max_transaction_size` bytes, as [`Proposal::check_transaction_size`] decides; pass
/// [`MaxTransactionSize::ZIP_273_DEFAULT`] for the
/// default relay limit.
pub fn propose_move_to_pq_receiver<DbT>(
    wallet_db: &DbT,
    params: &impl Parameters,
    account: <DbT as InputSource>::AccountId,
    sources: PqTransferSources,
    confirmations_policy: ConfirmationsPolicy,
    max_transaction_size: MaxTransactionSize,
    spend_authority: &SpendAuthority<<DbT as InputSource>::AccountId>,
) -> Result<Proposal<StandardFeeRule, DbT::NoteRef>, PqTransferError<DbT>>
where
    DbT: WalletRead
        + InputSource<Error = <DbT as WalletRead>::Error, AccountId = <DbT as WalletRead>::AccountId>,
{
    let selection = select_pq_transfer(
        wallet_db,
        params,
        account,
        sources,
        confirmations_policy,
        max_transaction_size,
        spend_authority,
    )?;
    let payment_amount = positive_payment_after_fee(selection.requested_value, selection.fee)
        .map_err(|required| Error::InsufficientFunds {
            available: selection.requested_value,
            required,
        })?;
    check_pq_payment_dust(0, payment_amount)?;

    #[cfg(feature = "orchard")]
    let change = (selection.change > Zatoshis::ZERO)
        .then(|| ChangeValue::ironwood(selection.change, None))
        .into_iter()
        .collect();
    #[cfg(not(feature = "orchard"))]
    let change = vec![];
    let balance = TransactionBalance::new(change, selection.fee).map_err(Error::BalanceError)?;
    let retention = SimpleNoteRetention {
        sapling: true,
        #[cfg(feature = "orchard")]
        orchard: true,
        #[cfg(feature = "orchard")]
        ironwood: true,
    };
    let shielded_inputs =
        NonEmpty::from_vec(selection.shielded.into_vec(&retention)).map(ShieldedInputs::from_parts);

    let recipient = Receiver::Zip273(selection.receiver).to_zcash_address(params.network_type());
    let payment = Payment::without_memo(recipient, payment_amount);
    let request = TransactionRequest::new(vec![payment]).map_err(ProposalError::Zip321)?;
    let payment_pools = BTreeMap::from([(0, PoolType::ZIP273_TRANSPARENT)]);
    let proposal = Proposal::single_step(
        request,
        payment_pools,
        selection.transparent,
        shielded_inputs,
        selection.anchor_height,
        balance,
        FEE_RULE,
        selection.target_height,
        confirmations_policy,
        false,
        #[cfg(feature = "orchard")]
        true,
    )?
    .with_proposed_version(Some(VERSION));
    proposal.check_transaction_size(params, max_transaction_size)?;
    Ok(proposal)
}

/// Quotes the fee for [`propose_move_to_pq_receiver`] without modifying the wallet.
///
/// The quote is returned even if the selected value would pay only fees or result in a dust
/// payment.
///
/// Only inputs that `spend_authority` authorizes are selected, as for the proposal.
///
/// # Errors
///
/// Selection can fail if the wallet needs to scan, or if the backend cannot supply the inputs
/// required by [`MaxSpendMode::Everything`]. If legacy transparent funds would be left behind in
/// that mode, returns [`ProposalError::ShieldingIncomplete`] with their total economic value.
/// Returns [`ProposalError::TransactionTooLarge`], in place of a fee, if the transaction of the
/// transfer would exceed `max_transaction_size` bytes.
/// An exact legacy request returns [`ProposalError::PqTransferExactLegacyUnsupported`].
/// [`ProposalError::PqTransferInsufficientSource`] reports a shortfall in a shielded pool when
/// an exact amount is requested or the selection leaves economic notes behind in `Everything`
/// mode. Other errors include exceeding a shielded action limit, insufficient block space,
/// an unsupported source pool, an ephemeral address link, and the consensus and receiver checks
/// of [`propose_move_to_pq_receiver`].
pub fn quote_move_to_pq_receiver<DbT>(
    wallet_db: &DbT,
    params: &impl Parameters,
    account: <DbT as InputSource>::AccountId,
    sources: PqTransferSources,
    confirmations_policy: ConfirmationsPolicy,
    max_transaction_size: MaxTransactionSize,
    spend_authority: &SpendAuthority<<DbT as InputSource>::AccountId>,
) -> Result<Zatoshis, PqTransferError<DbT>>
where
    DbT: WalletRead
        + InputSource<Error = <DbT as WalletRead>::Error, AccountId = <DbT as WalletRead>::AccountId>,
{
    select_pq_transfer(
        wallet_db,
        params,
        account,
        sources,
        confirmations_policy,
        max_transaction_size,
        spend_authority,
    )
    .map(|s| s.fee)
}

struct PqTransferSelection<NoteRef> {
    receiver: Zip273Receiver,
    transparent: Vec<WalletTransparentOutput<()>>,
    shielded: ReceivedNotes<NoteRef>,
    target_height: TargetHeight,
    anchor_height: BlockHeight,
    requested_value: Zatoshis,
    #[cfg(feature = "orchard")]
    change: Zatoshis,
    fee: Zatoshis,
}

#[allow(clippy::type_complexity)]
fn select_pq_transfer<DbT>(
    wallet_db: &DbT,
    params: &impl Parameters,
    account: <DbT as InputSource>::AccountId,
    sources: PqTransferSources,
    confirmations_policy: ConfirmationsPolicy,
    max_transaction_size: MaxTransactionSize,
    spend_authority: &SpendAuthority<<DbT as InputSource>::AccountId>,
) -> Result<PqTransferSelection<DbT::NoteRef>, PqTransferError<DbT>>
where
    DbT: WalletRead
        + InputSource<Error = <DbT as WalletRead>::Error, AccountId = <DbT as WalletRead>::AccountId>,
{
    let legacy_mode = match sources.legacy_transparent {
        Some(PqTransferAmount::All(mode)) => Some(mode),
        Some(PqTransferAmount::Exact(_)) => {
            return Err(ProposalError::PqTransferExactLegacyUnsupported.into());
        }
        None => None,
    };
    let (target_height, anchor_height) = wallet_db
        .get_target_and_anchor_heights(confirmations_policy.trusted())
        .map_err(Error::DataSource)?
        .ok_or(Error::ScanRequired)?;
    let height = BlockHeight::from(target_height);
    if !pq_receivers_supported(params, target_height) {
        return Err(
            ProposalError::IncompatibleTxVersion(BranchId::for_height(params, height)).into(),
        );
    }
    let receiver = wallet_db
        .get_pq_receiver_for_index(account, PqKeyIndex::ZERO)
        .map_err(Error::DataSource)?
        .ok_or(ProposalError::PqTransferNoReceiver)?;

    let marginal_fee = FEE_RULE.marginal_fee(params, target_height);
    let select_pool = |pool, amount| {
        select_shielded_source(
            wallet_db,
            account,
            pool,
            amount,
            target_height,
            confirmations_policy,
            marginal_fee,
            spend_authority,
        )
    };
    #[cfg(not(feature = "orchard"))]
    for (pool, amount) in [
        (ShieldedPool::Orchard, sources.orchard),
        (ShieldedPool::Ironwood, sources.ironwood),
    ] {
        if amount.is_some() {
            return Err(ProposalError::PqTransferSourceUnsupported(pool).into());
        }
    }
    let source_amounts = [sources.sapling, sources.orchard, sources.ironwood];
    let mut selected = [
        select_pool(ShieldedPool::Sapling, sources.sapling)?,
        select_pool(ShieldedPool::Orchard, sources.orchard)?,
        select_pool(ShieldedPool::Ironwood, sources.ironwood)?,
    ];
    let note_count = |pool, notes: &ReceivedNotes<DbT::NoteRef>| match pool {
        ShieldedPool::Sapling => notes.sapling().len(),
        #[cfg(feature = "orchard")]
        ShieldedPool::Orchard => notes.orchard().len(),
        #[cfg(feature = "orchard")]
        ShieldedPool::Ironwood => notes.ironwood().len(),
        #[cfg(not(feature = "orchard"))]
        ShieldedPool::Orchard | ShieldedPool::Ironwood => 0,
    };
    // The transaction: the post-quantum payment, the spends of each pool, and an Ironwood
    // change output if there is change. Legacy transparent inputs are added within the bytes
    // that it leaves.
    let size_shape = |spends: &PoolCounts, has_change: bool| {
        let bundle = |pool| BundleSizeEstimate {
            spends: spends[pool_index(pool)],
            outputs: usize::from(has_change && pool == ShieldedPool::Ironwood),
            dummy: 0,
        };
        TransactionSizeEstimate {
            transparent_input_bytes: 0,
            transparent_output_bytes: pq::OUTPUT_BYTES,
            transparent_present: true,
            sapling: bundle(ShieldedPool::Sapling),
            #[cfg(feature = "orchard")]
            orchard: bundle(ShieldedPool::Orchard),
            #[cfg(feature = "orchard")]
            ironwood: bundle(ShieldedPool::Ironwood),
        }
    };
    {
        let action_limits_apply = zip218::action_limits_apply(params, height);
        let branch_id = BranchId::for_height(params, height);
        // Checks the ZIP 218 action limits, where they apply, and then the transaction size
        // bound. The outer error is a failure to count; the inner one, the limit exceeded.
        let check_counts = |spends: &PoolCounts, has_change| {
            let within_action_limits = if action_limits_apply {
                Step::<DbT::NoteRef>::shielded_counts_for_shape(
                    branch_id,
                    |pool| spends[pool_index(pool)],
                    |pool| usize::from(has_change && pool == ShieldedPool::Ironwood),
                    BundlePadding::DEFAULT,
                    BundlePadding::DEFAULT,
                )?
                .check_transaction_limits()
                .map_err(ProposalError::ShieldedActionLimitExceeded)
            } else {
                Ok(())
            };
            Ok::<_, ProposalError>(within_action_limits.and_then(|()| {
                size_shape(spends, has_change)
                    .remaining_bytes(VERSION, max_transaction_size)
                    .map(|_| ())
            }))
        };
        let check_selection = |selection: &[(ReceivedNotes<DbT::NoteRef>, Zatoshis)]| {
            check_counts(
                &SHIELDED_POOLS.map(|pool| note_count(pool, &selection[pool_index(pool)].0)),
                selection.iter().any(|(_, change)| change.is_positive()),
            )
        };
        if let Err(exceeded) = check_selection(&selected)? {
            // Keep all notes from All sources. For each Exact source, use the largest notes
            // first to minimize spends, then look for less change at the same spend count.
            // Allow for the possibility of zero change when selecting; check the combined
            // budget again with every source and the actual change output before pricing.
            let fixed_spends = SHIELDED_POOLS.map(|pool| {
                let index = pool_index(pool);
                if matches!(source_amounts[index], Some(PqTransferAmount::All(_))) {
                    note_count(pool, &selected[index].0)
                } else {
                    0
                }
            });
            for (pool, amount) in SHIELDED_POOLS.into_iter().zip(source_amounts) {
                if let Some(PqTransferAmount::Exact(required)) = amount
                    && required.is_positive()
                {
                    let candidates = wallet_db
                        .select_spendable_notes(
                            account,
                            TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                            &[pool],
                            target_height,
                            confirmations_policy,
                            &[],
                            LockFilter::Policy(&LockedInputPolicy::Exclude),
                            spend_authority,
                        )
                        .map_err(Error::DataSource)?;
                    let (notes, reached) = select_within_action_limits::<_, PqTransferError<DbT>>(
                        &candidates,
                        |_| false,
                        &[pool],
                        None,
                        required,
                        ReplacementSearch::MinimizeChange,
                        |spends| {
                            let budgeted = std::array::from_fn(|i| fixed_spends[i] + spends[i]);
                            Ok(check_counts(&budgeted, false)?.is_ok())
                        },
                    )?;
                    if !reached {
                        return Err(exceeded.clone().into());
                    }
                    let value = notes.total_value().map_err(Error::BalanceError)?;
                    selected[pool_index(pool)] = (
                        notes,
                        (value - required).ok_or(Error::BalanceError(BalanceError::Underflow))?,
                    );
                }
            }
            check_selection(&selected)??;
        }
    }
    let change = selected
        .iter()
        .map(|(_, change)| *change)
        .sum::<Option<_>>()
        .ok_or(Error::BalanceError(BalanceError::Overflow))?;
    let has_change = change > Zatoshis::ZERO;
    if has_change {
        let can_receive = cfg!(feature = "orchard")
            && wallet_db
                .get_change_receivers(account)
                .map_err(Error::DataSource)?
                .can_receive(PoolType::IRONWOOD);
        if !can_receive {
            return Err(ProposalError::PqTransferNoIronwoodReceiver.into());
        }
    }
    let [(sapling, _), (orchard, _), (ironwood, _)] = selected;
    #[cfg(not(feature = "orchard"))]
    let _ = (orchard, ironwood);
    let shielded = ReceivedNotes::new(
        sapling.take_sapling(),
        #[cfg(feature = "orchard")]
        orchard.take_orchard(),
        #[cfg(feature = "orchard")]
        ironwood.take_ironwood(),
    );
    let spends = SHIELDED_POOLS.map(|pool| note_count(pool, &shielded));
    let shape = size_shape(&spends, has_change);
    // The size check shared by the quote and the proposal: a selection whose shielded bundles
    // alone exceed the transaction size bound is refused, and legacy inputs are selected
    // only within the bytes that the shielded bundles leave.
    let remaining_bytes = shape.remaining_bytes(VERSION, max_transaction_size)?;
    let transparent = match legacy_mode {
        Some(mode) => select_legacy_source(
            wallet_db,
            params,
            account,
            target_height,
            confirmations_policy,
            mode,
            max_transaction_size,
            remaining_bytes,
            &shielded,
            change,
            anchor_height,
            marginal_fee,
            spend_authority,
        )?,
        None => vec![],
    };

    let counts = shielded_fee_counts(
        params,
        target_height,
        &shielded,
        0,
        0,
        usize::from(has_change),
    )
    .map_err(|e| Error::Change(ChangeError::BundleError(e)))?;
    let input_sizes = transparent
        .iter()
        .map(|input| input.serialized_size(VERSION));
    let fee = FEE_RULE
        .fee_required(
            params,
            height,
            input_sizes,
            [pq::OUTPUT_BYTES],
            shielded.sapling().len(),
            counts.sapling_outputs,
            counts.orchard_actions,
            counts.ironwood_actions,
        )
        .map_err(|e| Error::Change(ChangeError::StrategyError(e)))?;
    let input_total = transparent
        .iter()
        .map(|utxo| utxo.value())
        .try_fold(
            shielded.total_value().map_err(Error::BalanceError)?,
            |acc, value| acc + value,
        )
        .ok_or(Error::BalanceError(BalanceError::Overflow))?;
    let requested_value =
        (input_total - change).ok_or(Error::BalanceError(BalanceError::Underflow))?;
    Ok(PqTransferSelection {
        receiver,
        transparent,
        shielded,
        target_height,
        anchor_height,
        requested_value,
        #[cfg(feature = "orchard")]
        change,
        fee,
    })
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn select_shielded_source<DbT>(
    wallet_db: &DbT,
    account: <DbT as InputSource>::AccountId,
    pool: ShieldedPool,
    amount: Option<PqTransferAmount>,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    marginal_fee: Zatoshis,
    spend_authority: &SpendAuthority<<DbT as InputSource>::AccountId>,
) -> Result<(ReceivedNotes<DbT::NoteRef>, Zatoshis), PqTransferError<DbT>>
where
    DbT: WalletRead
        + InputSource<Error = <DbT as WalletRead>::Error, AccountId = <DbT as WalletRead>::AccountId>,
{
    let target = match amount {
        None | Some(PqTransferAmount::Exact(Zatoshis::ZERO)) => {
            return Ok((ReceivedNotes::empty(), Zatoshis::ZERO));
        }
        Some(PqTransferAmount::All(mode)) => TargetValue::AllFunds(mode),
        Some(PqTransferAmount::Exact(amount)) => TargetValue::AtLeast(amount),
    };
    let unspent = if matches!(target, TargetValue::AllFunds(MaxSpendMode::Everything))
        && spend_authority.authorizes_account_pool(&account, PoolType::Shielded(pool))
    {
        Some(
            wallet_db
                .select_unspent_notes(account, &[pool], target_height, &[], LockFilter::Unfiltered)
                .map_err(Error::DataSource)?,
        )
    } else {
        None
    };
    let notes = wallet_db
        .select_spendable_notes(
            account,
            target,
            &[pool],
            target_height,
            confirmations_policy,
            &[],
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            spend_authority,
        )
        .map_err(Error::DataSource)?;
    if let Some(unspent) = unspent {
        let missing = match pool {
            ShieldedPool::Sapling => missing_note_value(
                unspent.sapling(),
                notes.sapling(),
                marginal_fee,
                ReceivedNote::<_, sapling::Note>::note_value,
            ),
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard => missing_note_value(
                unspent.orchard(),
                notes.orchard(),
                marginal_fee,
                ReceivedNote::<_, orchard::Note>::note_value,
            ),
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood => missing_note_value(
                unspent.ironwood(),
                notes.ironwood(),
                marginal_fee,
                ReceivedNote::<_, orchard::Note>::note_value,
            ),
            #[cfg(not(feature = "orchard"))]
            ShieldedPool::Orchard | ShieldedPool::Ironwood => {
                return Err(ProposalError::PqTransferSourceUnsupported(pool).into());
            }
        }
        .map_err(Error::BalanceError)?;
        if missing > Zatoshis::ZERO {
            let available = notes.total_value().map_err(Error::BalanceError)?;
            let required =
                (available + missing).ok_or(Error::BalanceError(BalanceError::Overflow))?;
            return Err(ProposalError::PqTransferInsufficientSource {
                pool,
                available,
                required,
            }
            .into());
        }
    }
    let change = match target {
        TargetValue::AllFunds(_) => Zatoshis::ZERO,
        TargetValue::AtLeast(required) => {
            let available = notes.total_value().map_err(Error::BalanceError)?;
            (available - required).ok_or(ProposalError::PqTransferInsufficientSource {
                pool,
                available,
                required,
            })?
        }
    };
    Ok((notes, change))
}

fn missing_note_value<NoteRef: Ord, NoteT>(
    unspent: &[ReceivedNote<NoteRef, NoteT>],
    selected: &[ReceivedNote<NoteRef, NoteT>],
    marginal_fee: Zatoshis,
    value: impl Fn(&ReceivedNote<NoteRef, NoteT>) -> Result<Zatoshis, BalanceError>,
) -> Result<Zatoshis, BalanceError> {
    let covered: BTreeSet<_> = selected
        .iter()
        .map(|note| note.internal_note_id())
        .collect();
    unspent
        .iter()
        .filter(|note| !covered.contains(note.internal_note_id()))
        .try_fold(Zatoshis::ZERO, |total, note| {
            let value = value(note)?;
            if value > marginal_fee {
                (total + value).ok_or(BalanceError::Overflow)
            } else {
                Ok(total)
            }
        })
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn select_legacy_source<DbT>(
    wallet_db: &DbT,
    params: &impl Parameters,
    account: <DbT as InputSource>::AccountId,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    mode: MaxSpendMode,
    max_transaction_size: MaxTransactionSize,
    remaining_bytes: usize,
    shielded: &ReceivedNotes<DbT::NoteRef>,
    change: Zatoshis,
    _anchor_height: BlockHeight,
    marginal_fee: Zatoshis,
    spend_authority: &SpendAuthority<<DbT as InputSource>::AccountId>,
) -> Result<Vec<WalletTransparentOutput<()>>, PqTransferError<DbT>>
where
    DbT: WalletRead
        + InputSource<Error = <DbT as WalletRead>::Error, AccountId = <DbT as WalletRead>::AccountId>,
{
    let from_receivers: Vec<_> = wallet_db
        .get_transparent_receivers(account, true, true)
        .map_err(Error::DataSource)?
        .into_keys()
        .filter(|receiver| matches!(receiver, TransparentReceiver::Legacy(_)))
        .chain(
            wallet_db
                .get_ephemeral_transparent_receivers(account, u32::MAX, false)
                .map_err(Error::DataSource)?
                .into_keys()
                .map(TransparentReceiver::from),
        )
        .collect();
    let output_filter = CoinbaseFilter::NonCoinbaseOnly;
    // Include unconfirmed outputs in the completeness check; selection applies the caller's
    // confirmation requirements.
    let candidate_policy =
        ConfirmationsPolicy::new_symmetrical(ConfirmationsPolicy::MIN.trusted(), true);
    let candidates = transparent_spend_candidates(
        wallet_db,
        &from_receivers,
        target_height,
        &account,
        output_filter,
        candidate_policy,
        spend_authority,
    )?;
    // A transfer to a post-quantum receiver is not a shielding transaction, so the
    // zero-confirmation shielding allowance does not apply to its inputs.
    let spendable = wallet_db
        .get_spendable_transparent_outputs_for_addresses(
            &from_receivers,
            target_height,
            confirmations_policy,
            SpendPurpose::Payment,
            output_filter,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
            spend_authority,
        )
        .map_err(Error::DataSource)?;
    let mut selected = Vec::new();
    for utxo in spendable {
        if matches!(utxo.recipient(), TransparentReceiver::Zip273(_)) {
            return Err(Error::ProposalNotSupported);
        }
        if utxo.is_known_non_coinbase()
            || wallet_db
                .get_transaction(TxId::from_bytes(*utxo.outpoint().hash()))
                .map_err(Error::DataSource)?
                .is_some_and(|tx| !is_coinbase(&tx))
        {
            selected.push(utxo.redact_account_data());
        }
    }
    let max_inputs = shielding_max_inputs(
        transparent_input_bytes(DEFAULT_SHIELDING_BLOCK_SPACE_PERCENT, max_transaction_size),
        VERSION,
    );
    cap_transparent_inputs(&mut selected, max_inputs, Some((VERSION, remaining_bytes)));

    if !selected.is_empty() {
        let pq_output = TransparentPayment::pq(Zatoshis::ZERO);
        let change_manifest =
            OutputManifest::for_pool(ShieldedPool::Ironwood, usize::from(change > Zatoshis::ZERO));
        match check_for_uneconomic_inputs(
            params,
            &FEE_RULE,
            target_height.into(),
            VERSION,
            &selected,
            &[pq_output],
            &(BundleType::DEFAULT, shielded.sapling(), &[] as &[Zatoshis]),
            #[cfg(feature = "orchard")]
            &(
                orchard_bundle_version_for_height(params, target_height),
                shielded.orchard(),
                &[] as &[Zatoshis],
            ),
            #[cfg(feature = "orchard")]
            &(
                ironwood_bundle_version_for_height(params, target_height),
                shielded.ironwood(),
                &[] as &[Zatoshis],
            ),
            #[cfg(feature = "orchard")]
            BundlePadding::DEFAULT,
            #[cfg(feature = "orchard")]
            _anchor_height,
            #[cfg(feature = "orchard")]
            &wallet_db.pool_migration_params(params),
            marginal_fee,
            FEE_RULE.grace_actions(),
            &[change_manifest],
            None,
        ) {
            Ok(()) => {}
            Err(ChangeError::DustInputs {
                transparent,
                sapling,
                #[cfg(feature = "orchard")]
                orchard,
                #[cfg(feature = "orchard")]
                ironwood,
            }) => {
                #[cfg(feature = "orchard")]
                let has_shielded_dust = !orchard.is_empty() || !ironwood.is_empty();
                #[cfg(not(feature = "orchard"))]
                let has_shielded_dust = false;
                if !sapling.is_empty() || has_shielded_dust {
                    return Err(Error::Change(ChangeError::DustInputs {
                        transparent,
                        sapling,
                        #[cfg(feature = "orchard")]
                        orchard,
                        #[cfg(feature = "orchard")]
                        ironwood,
                    }));
                }
                let uneconomic: BTreeSet<_> = transparent.into_iter().collect();
                selected.retain(|input| !uneconomic.contains(input.outpoint()));
            }
            Err(error) => return Err(Error::Change(error)),
        }
    }

    check_ephemeral_input_linkability(&selected, !shielded.is_empty())?;
    check_shielding_inputs_owned(wallet_db, &candidates, &selected, &account, target_height)?;
    if let MaxSpendMode::Everything = mode {
        check_shielding_complete(&candidates, &selected, |utxo| {
            Ok(utxo.value() > marginal_fee)
        })?;
    }
    Ok(selected)
}
