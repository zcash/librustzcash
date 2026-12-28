//! Send-max proposals that spend the notes that fit in one transaction.
//!
//! Use [`propose_send_max_within_size`] to propose sending the most that one transaction can
//! pay from an account whose spendable notes do not all fit within a transaction size bound and
//! the [ZIP 218] shielded action limits. It returns the proposal together with the notes that
//! the proposal leaves unspent.
//!
//! [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits

use std::{cmp::Reverse, collections::BTreeSet};

use incrementalmerkletree::Position;
use zcash_address::ZcashAddress;
use zcash_keys::address::Address;
use zcash_primitives::transaction::{
    TxVersion,
    builder::BundlePadding,
    fees::{FeeRule, transparent::standard_output_size},
};
use zcash_protocol::{
    ShieldedPool, TransparentPool,
    consensus::{self, BlockHeight, BranchId},
    memo::MemoBytes,
    value::{BalanceError, Zatoshis},
    zip218,
};

use super::{
    GreedyInputSelectorError, InputSelectorError, LockFilter, LockedInputPolicy, PoolCounts,
    SHIELDED_POOLS, SendMaxDelivery, SendMaxErrT, check_pq_payment_dust, note_ids, pool_index,
    positive_payment_after_fee, propose_send_max_from_notes,
};
use crate::{
    data_api::{
        InputSource, MaxSpendMode, PoolMeta, ReceivedNotes, TargetValue,
        wallet::{ConfirmationsPolicy, SendMaxProposal, SendMaxRemainder, TargetHeight},
    },
    proposal::{BundleSizeEstimate, MaxTransactionSize, Step, TransactionSizeEstimate},
};

#[cfg(feature = "orchard")]
use crate::wallet::ReceivedNote;

/// Proposes sending to `recipient` the most that one transaction within `max_transaction_size`
/// and the [ZIP 218] shielded action limits can pay from the spendable notes of the account's
/// `spend_pools`.
///
/// Under a `locked_input_policy` that prefers one lock tier, the proposal spends the selection
/// that pays most from the preferred tier alone, and adds to it the notes that raise the payment
/// most, taking each pool's remaining notes of the preferred tier before its other notes.
///
/// If no selection that fits pays the recipient, this returns the error of the proposal that
/// spends every note: the limit that it exceeds if it could pay, and otherwise
/// [`InputSelectorError::InsufficientFunds`].
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub(crate) fn propose_send_max_within_size<ParamsT, InputSourceT, FeeRuleT>(
    params: &ParamsT,
    wallet_db: &InputSourceT,
    fee_rule: &FeeRuleT,
    source_account: InputSourceT::AccountId,
    spend_pools: &[ShieldedPool],
    target_height: TargetHeight,
    anchor_height: BlockHeight,
    confirmations_policy: ConfirmationsPolicy,
    recipient: ZcashAddress,
    memo: Option<MemoBytes>,
    locked_input_policy: &LockedInputPolicy,
    max_transaction_size: MaxTransactionSize,
) -> Result<
    SendMaxProposal<FeeRuleT, InputSourceT::NoteRef>,
    SendMaxErrT<InputSourceT::Error, FeeRuleT, InputSourceT::NoteRef>,
>
where
    ParamsT: consensus::Parameters,
    InputSourceT: InputSource,
    InputSourceT::NoteRef: Clone + Ord,
    FeeRuleT: FeeRule + Clone,
{
    let read_spendable = |policy: &LockedInputPolicy| {
        wallet_db
            .select_spendable_notes(
                source_account,
                TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                spend_pools,
                target_height,
                confirmations_policy,
                &[],
                LockFilter::Policy(policy),
            )
            .map_err(InputSelectorError::DataSource)
    };
    let spendable_notes = read_spendable(locked_input_policy)?;
    // The data source does not report the lock state of a note, so the unlocked notes are read
    // separately to tell the tiers apart.
    let outside_preferred_tier = if locked_input_policy.admits_locked() {
        let unlocked_ids = note_ids(&read_spendable(&LockedInputPolicy::Exclude)?);
        note_ids(&spendable_notes)
            .into_iter()
            .filter(|id| unlocked_ids.contains(id) == locked_input_policy.prefers_locked())
            .collect()
    } else {
        BTreeSet::new()
    };

    propose_send_max_within_size_from_notes(
        params,
        fee_rule,
        spendable_notes,
        &outside_preferred_tier,
        target_height,
        anchor_height,
        confirmations_policy,
        recipient,
        memo,
        max_transaction_size,
    )
}

/// One pool's notes in the order in which a selection spends them.
struct SpendOrder {
    /// The indices of the pool's notes: those of the preferred lock tier first, and within a
    /// tier by descending value, then by note commitment tree position.
    indices: Vec<usize>,
    /// `gross[k]` is the total value of the first `k` notes in that order.
    gross: Vec<Zatoshis>,
    /// The number of the pool's notes in the preferred lock tier.
    preferred: usize,
}

impl SpendOrder {
    /// Orders the notes of a pool, given for each note whether it is outside the preferred
    /// lock tier, its value, and its note commitment tree position.
    fn new(
        notes: impl Iterator<Item = Result<(bool, Zatoshis, Position), BalanceError>>,
    ) -> Result<Self, BalanceError> {
        let mut keyed = notes
            .enumerate()
            .map(|(index, note)| {
                let (outside, value, position) = note?;
                Ok(((outside, Reverse(value), position), index))
            })
            .collect::<Result<Vec<_>, BalanceError>>()?;
        keyed.sort();

        let mut gross = Vec::with_capacity(keyed.len() + 1);
        let mut total = Zatoshis::ZERO;
        gross.push(total);
        for ((_, Reverse(value), _), _) in &keyed {
            total = (total + *value).ok_or(BalanceError::Overflow)?;
            gross.push(total);
        }

        Ok(Self {
            preferred: keyed.iter().filter(|((outside, _, _), _)| !outside).count(),
            indices: keyed.into_iter().map(|(_, index)| index).collect(),
            gross,
        })
    }

    /// Splits `notes` into the first `count` notes of this order and the rest, each in the
    /// order of `notes`.
    fn split<T>(&self, notes: Vec<T>, count: usize) -> (Vec<T>, Vec<T>) {
        let spent = self.indices[..count].iter().collect::<BTreeSet<_>>();
        let (selected, rest): (Vec<_>, Vec<_>) = notes
            .into_iter()
            .enumerate()
            .partition(|(index, _)| spent.contains(index));
        let strip = |notes: Vec<(usize, T)>| notes.into_iter().map(|(_, note)| note).collect();
        (strip(selected), strip(rest))
    }

    /// Returns the count and value of the notes after the first `count` notes of this order.
    fn left_behind(&self, count: usize) -> PoolMeta {
        let total = self.gross[self.indices.len()];
        PoolMeta::new(
            self.indices.len() - count,
            (total - self.gross[count]).expect("a prefix is worth no more than the whole"),
        )
    }
}

/// Proposes sending to `recipient` the most that one transaction within the limits can pay from
/// `spendable_notes`, as [`propose_send_max_within_size`] does for the notes that it reads.
#[allow(clippy::too_many_arguments)]
fn propose_send_max_within_size_from_notes<ParamsT, FeeRuleT, NoteRef, DbErrT>(
    params: &ParamsT,
    fee_rule: &FeeRuleT,
    spendable_notes: ReceivedNotes<NoteRef>,
    outside_preferred_tier: &BTreeSet<NoteRef>,
    target_height: TargetHeight,
    anchor_height: BlockHeight,
    confirmations_policy: ConfirmationsPolicy,
    recipient: ZcashAddress,
    memo: Option<MemoBytes>,
    max_transaction_size: MaxTransactionSize,
) -> Result<SendMaxProposal<FeeRuleT, NoteRef>, SendMaxErrT<DbErrT, FeeRuleT, NoteRef>>
where
    ParamsT: consensus::Parameters,
    FeeRuleT: FeeRule + Clone,
    NoteRef: Clone + Ord,
{
    let balance_error = |e| InputSelectorError::Selection(GreedyInputSelectorError::Balance(e));
    let delivery = SendMaxDelivery::new(params, target_height, &recipient)?;

    let sapling_order = SpendOrder::new(spendable_notes.sapling().iter().map(|note| {
        Ok((
            outside_preferred_tier.contains(note.internal_note_id()),
            note.note_value()?,
            note.note_commitment_tree_position(),
        ))
    }));
    #[cfg(feature = "orchard")]
    let orchard_style_order = |notes: &[ReceivedNote<NoteRef, ::orchard::note::Note>]| {
        SpendOrder::new(notes.iter().map(|note| {
            Ok((
                outside_preferred_tier.contains(note.internal_note_id()),
                note.note_value()?,
                note.note_commitment_tree_position(),
            ))
        }))
    };
    #[cfg(feature = "orchard")]
    let (orchard_order, ironwood_order) = (
        orchard_style_order(spendable_notes.orchard()),
        orchard_style_order(spendable_notes.ironwood()),
    );
    #[cfg(not(feature = "orchard"))]
    let (orchard_order, ironwood_order) = (
        SpendOrder::new(std::iter::empty()),
        SpendOrder::new(std::iter::empty()),
    );
    // In `SHIELDED_POOLS` order.
    let orders = [
        sapling_order.map_err(balance_error)?,
        orchard_order.map_err(balance_error)?,
        ironwood_order.map_err(balance_error)?,
    ];

    let height = BlockHeight::from(target_height);
    let version = if delivery.pays_pq_receiver() {
        TxVersion::V7
    } else {
        TxVersion::suggested_for_height(params, height)
    };
    // The transparent output of the first transaction: a direct payment, or the ephemeral
    // output that the second transaction of a TEX payment spends.
    let transparent_output_bytes = delivery
        .direct_transparent_pool
        .or(matches!(delivery.recipient_address, Address::Tex(_))
            .then_some(TransparentPool::Legacy))
        .map_or(0, standard_output_size);
    let action_limits_apply = zip218::action_limits_apply(params, height);
    let branch_id = BranchId::for_height(params, height);
    // Whether the first transaction of the proposal that spends the given number of notes of
    // each pool passes `Proposal::check_transaction_size` and
    // `Proposal::check_shielded_action_limits`. Both depend on the notes through these counts
    // only, and a transaction that spends more notes of a pool is no smaller in either.
    let fits = |spends: &PoolCounts| {
        let bundle = |pool| BundleSizeEstimate {
            spends: spends[pool_index(pool)],
            outputs: delivery.shielded_outputs[pool_index(pool)],
            dummy: 0,
        };
        let size = TransactionSizeEstimate {
            transparent_input_bytes: 0,
            transparent_output_bytes,
            transparent_present: transparent_output_bytes > 0,
            sapling: bundle(ShieldedPool::Sapling),
            #[cfg(feature = "orchard")]
            orchard: bundle(ShieldedPool::Orchard),
            #[cfg(feature = "orchard")]
            ironwood: bundle(ShieldedPool::Ironwood),
        };
        let within_action_limits = !action_limits_apply
            || Step::<NoteRef>::shielded_counts_for_shape(
                branch_id,
                |pool| spends[pool_index(pool)],
                |pool| delivery.shielded_outputs[pool_index(pool)],
                BundlePadding::DEFAULT,
                BundlePadding::DEFAULT,
            )
            .is_ok_and(|counts| counts.check_transaction_limits().is_ok());
        within_action_limits && size.remaining_bytes(version, max_transaction_size).is_ok()
    };
    // The payment of the proposal that spends the given number of notes of each pool, worth
    // `gross` in total, or `None` if it cannot pay the recipient.
    let payment = |spends: &PoolCounts,
                   gross: Zatoshis|
     -> Result<Option<Zatoshis>, SendMaxErrT<DbErrT, FeeRuleT, NoteRef>> {
        let total_fee = delivery
            .fees(params, fee_rule, target_height, spends)?
            .total()
            .ok_or_else(|| balance_error(BalanceError::Overflow))?;
        Ok(positive_payment_after_fee(gross, total_fee)
            .ok()
            .filter(|paid| !delivery.pays_pq_receiver() || check_pq_payment_dust(0, *paid).is_ok()))
    };

    let gross = orders.each_ref().map(|order| &order.gross[..]);
    let no_notes = PoolCounts::default();
    let all_notes = orders.each_ref().map(|order| order.indices.len());
    let preferred_notes = orders.each_ref().map(|order| order.preferred);
    // With one lock tier, the second search is the only one: it starts from no notes.
    let from_preferred_tier = if preferred_notes == all_notes || preferred_notes == no_notes {
        None
    } else {
        best_spend_counts(&gross, &no_notes, &preferred_notes, fits, payment)?
    };
    let spends = best_spend_counts(
        &gross,
        &from_preferred_tier.unwrap_or(no_notes),
        &all_notes,
        fits,
        payment,
    )?
    .unwrap_or(all_notes);
    // If no selection that fits can pay, `spends` is every note, and the checks below return
    // the error of the proposal that spends them all.

    let remainder = SendMaxRemainder::from_pools(
        SHIELDED_POOLS.map(|pool| orders[pool_index(pool)].left_behind(spends[pool_index(pool)])),
    );
    let count_of = |pool| spends[pool_index(pool)];
    #[cfg(feature = "orchard")]
    let (orchard, ironwood) = {
        let [_, orchard_order, ironwood_order] = &orders;
        (
            orchard_order
                .split(
                    spendable_notes.orchard().to_vec(),
                    count_of(ShieldedPool::Orchard),
                )
                .0,
            ironwood_order
                .split(
                    spendable_notes.ironwood().to_vec(),
                    count_of(ShieldedPool::Ironwood),
                )
                .0,
        )
    };
    let [sapling_order, _, _] = &orders;
    let (sapling, _) = sapling_order.split(
        spendable_notes.sapling().to_vec(),
        count_of(ShieldedPool::Sapling),
    );
    let selected = ReceivedNotes::new(
        sapling,
        #[cfg(feature = "orchard")]
        orchard,
        #[cfg(feature = "orchard")]
        ironwood,
    );

    let proposal = propose_send_max_from_notes(
        params,
        fee_rule,
        selected,
        target_height,
        anchor_height,
        confirmations_policy,
        recipient,
        memo,
    )?;
    proposal.check_transaction_size(params, max_transaction_size)?;
    proposal.check_shielded_action_limits(params)?;

    Ok(SendMaxProposal::from_parts(proposal, remainder))
}

/// A number of notes to spend from each pool, and what the proposal that spends them pays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Candidate {
    spends: PoolCounts,
    payment: Zatoshis,
}

impl Candidate {
    /// Orders candidates by preference: a higher payment, then fewer pools, then more notes,
    /// then the counts themselves, so that the order is total.
    fn rank(&self) -> (Zatoshis, Reverse<usize>, usize, PoolCounts) {
        (
            self.payment,
            Reverse(self.spends.iter().filter(|count| **count > 0).count()),
            self.spends.iter().sum(),
            self.spends,
        )
    }
}

/// Returns the largest `count` in `lower..=upper` for which `fits(count)` holds, or `None` if
/// there is none, given that `fits` does not hold for a count above one for which it fails.
fn largest_fitting(lower: usize, upper: usize, fits: impl Fn(usize) -> bool) -> Option<usize> {
    if !fits(lower) {
        return None;
    }
    // Invariant: `fits(low)` holds, and `high` is above `upper` or `fits(high)` does not hold.
    let (mut low, mut high) = (lower, upper + 1);
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if fits(mid) {
            low = mid;
        } else {
            high = mid;
        }
    }
    Some(low)
}

/// Returns the number of notes to spend from each pool, at least `lower` and at most `upper`,
/// for which a send-max proposal pays most, or `None` if no such counts both fit and pay.
///
/// A proposal that spends `k` notes of a pool spends the first `k` in the pool's spend order,
/// which are worth `gross[pool][k]`. Among proposals that spend the same number of notes of each
/// pool, those are the notes that pay most wherever the order is by descending value: the fee
/// and the limits depend on the counts only.
///
/// Inputs:
/// - `fits`: whether a proposal that spends the given counts is within the limits. It must not
///   hold for counts that are, pool by pool, at least counts for which it fails.
/// - `payment`: what a proposal that spends the given counts, worth the given total, pays its
///   recipient, or `None` if it cannot pay. It is at most that total.
///
/// The search is exhaustive over the counts that fit, except those whose total value is below
/// the best payment found. It does not assume that spending one more note pays more: the first
/// note of a pool opens a bundle, whose padding can cost more in fees than the note is worth.
fn best_spend_counts<E>(
    gross: &[&[Zatoshis]; SHIELDED_POOLS.len()],
    lower: &PoolCounts,
    upper: &PoolCounts,
    fits: impl Fn(&PoolCounts) -> bool,
    payment: impl Fn(&PoolCounts, Zatoshis) -> Result<Option<Zatoshis>, E>,
) -> Result<Option<PoolCounts>, E>
where
    E: From<BalanceError>,
{
    let [sapling, orchard, ironwood] = SHIELDED_POOLS.map(pool_index);
    let total = |spends: &PoolCounts| {
        (gross[sapling][spends[sapling]] + gross[orchard][spends[orchard]])
            .and_then(|sum| sum + gross[ironwood][spends[ironwood]])
            .ok_or(BalanceError::Overflow)
    };
    let with = |spends: &PoolCounts, pool: usize, count: usize| {
        let mut spends = *spends;
        spends[pool] = count;
        spends
    };

    let mut best: Option<Candidate> = None;
    // Counts worth less than the best payment cannot pay more, so each loop runs from its
    // largest count down and stops at the first count that is worth less even with the
    // largest counts of the loops inside it.
    let worth_less = |spends: &PoolCounts, best: &Option<Candidate>| {
        Ok::<_, E>(match best {
            Some(best) => total(spends)? < best.payment,
            None => false,
        })
    };

    let Some(max_ironwood) = largest_fitting(lower[ironwood], upper[ironwood], |count| {
        fits(&with(lower, ironwood, count))
    }) else {
        return Ok(None);
    };
    for ironwood_count in (lower[ironwood]..=max_ironwood).rev() {
        let fewest = with(lower, ironwood, ironwood_count);
        if worth_less(&with(upper, ironwood, ironwood_count), &best)? {
            break;
        }
        let Some(max_orchard) = largest_fitting(lower[orchard], upper[orchard], |count| {
            fits(&with(&fewest, orchard, count))
        }) else {
            continue;
        };
        for orchard_count in (lower[orchard]..=max_orchard).rev() {
            let fewest = with(&fewest, orchard, orchard_count);
            if worth_less(&with(&fewest, sapling, upper[sapling]), &best)? {
                break;
            }
            let Some(max_sapling) = largest_fitting(lower[sapling], upper[sapling], |count| {
                fits(&with(&fewest, sapling, count))
            }) else {
                continue;
            };
            for sapling_count in (lower[sapling]..=max_sapling).rev() {
                let spends = with(&fewest, sapling, sapling_count);
                if worth_less(&spends, &best)? {
                    break;
                }
                if let Some(payment) = payment(&spends, total(&spends)?)? {
                    let candidate = Candidate { spends, payment };
                    if best.is_none_or(|best| candidate.rank() > best.rank()) {
                        best = Some(candidate);
                    }
                }
            }
        }
    }

    Ok(best.map(|best| best.spends))
}

#[cfg(test)]
mod tests;
