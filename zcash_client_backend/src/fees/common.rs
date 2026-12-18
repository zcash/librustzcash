use core::{
    cmp::{Ordering, max, min},
    iter,
    ops::Add,
};
use std::num::{NonZeroU64, NonZeroUsize};

use zcash_primitives::transaction::TxVersion;
#[cfg(feature = "orchard")]
use zcash_primitives::transaction::builder::BundlePadding;
use zcash_primitives::transaction::fees::{
    FeeRule, transparent,
    zip317::{P2PKH_STANDARD_OUTPUT_SIZE, minimum_fee},
};
#[cfg(feature = "orchard")]
use zcash_protocol::zip318::PoolMigrationConstants;

use crate::data_api::anchor_retention::PoolMigrationParams;
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight, NetworkUpgrade},
    memo::MemoBytes,
    value::{BalanceError, Zatoshis},
};

use crate::data_api::{AccountMeta, ChangeReceivers, wallet::TargetHeight};

use super::{
    ChangeError, ChangeValue, DummyOutputCounts, DustAction, DustOutputPolicy, EphemeralBalance,
    SplitPolicy, TransactionBalance, sapling as sapling_fees,
};

#[cfg(feature = "orchard")]
use super::orchard::{self as orchard_fees, OutputView as _};
#[cfg(feature = "transparent-inputs")]
use {
    super::{TransparentChangePolicy, zip317::Zip317FeeRule},
    crate::{data_api::TransparentChangeKind, wallet::WalletTransparentOutput},
    core::fmt::Debug,
    zcash_keys::address::TransparentReceiver,
};

/// The most dust [`DustAction::AddDustToFee`] folds into the fee, as a multiple of the ZIP 317
/// minimum fee in effect at the target height; change above this cap is kept as a change output
/// so that a mis-set dust threshold cannot burn more than this as fee.
pub(crate) const DUST_TO_FEE_CAP_MINIMUM_FEES: u64 = 10;

pub(crate) struct NetFlows {
    t_in: Zatoshis,
    t_out: Zatoshis,
    sapling_in: Zatoshis,
    sapling_out: Zatoshis,
    orchard_in: Zatoshis,
    orchard_out: Zatoshis,
    // Value flowing through the Ironwood bundle, accounted separately from
    // Orchard because V6 transactions carry distinct Orchard and Ironwood
    // bundles. Splitting output value between the Orchard and Ironwood views
    // leaves `total_in`/`total_out` unchanged; the separate fields exist so each
    // bundle's action count can be derived from its own inputs and outputs.
    ironwood_in: Zatoshis,
    ironwood_out: Zatoshis,
}

impl NetFlows {
    fn total_in(&self) -> Result<Zatoshis, BalanceError> {
        (self.t_in + self.sapling_in + self.orchard_in + self.ironwood_in)
            .ok_or(BalanceError::Overflow)
    }
    fn total_out(&self) -> Result<Zatoshis, BalanceError> {
        (self.t_out + self.sapling_out + self.orchard_out + self.ironwood_out)
            .ok_or(BalanceError::Overflow)
    }
    /// Returns true iff the flows excluding change are fully transparent.
    fn is_transparent(&self) -> bool {
        !(self.has_shielded_inputs()
            || self.sapling_out.is_positive()
            || self.orchard_out.is_positive()
            || self.ironwood_out.is_positive())
    }
    /// Returns true iff any value flows in from a shielded pool.
    fn has_shielded_inputs(&self) -> bool {
        self.sapling_in.is_positive()
            || self.orchard_in.is_positive()
            || self.ironwood_in.is_positive()
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn calculate_net_flows<NoteRefT: Clone, F: FeeRule, E>(
    transparent_inputs: &[impl transparent::InputView],
    transparent_outputs: &[impl transparent::OutputView],
    sapling: &impl sapling_fees::BundleView<NoteRefT>,
    #[cfg(feature = "orchard")] orchard: &impl orchard_fees::BundleView<NoteRefT>,
    #[cfg(feature = "orchard")] ironwood: &impl orchard_fees::BundleView<NoteRefT>,
    ephemeral_balance: Option<EphemeralBalance>,
) -> Result<NetFlows, ChangeError<E, NoteRefT>>
where
    E: From<F::Error> + From<BalanceError>,
{
    let overflow = || ChangeError::StrategyError(E::from(BalanceError::Overflow));

    let t_in = transparent_inputs
        .iter()
        .map(|t_in| t_in.value())
        .chain(ephemeral_balance.and_then(|b| b.ephemeral_input_amount()))
        .sum::<Option<_>>()
        .ok_or_else(overflow)?;
    let t_out = transparent_outputs
        .iter()
        .map(|t_out| t_out.value())
        .chain(ephemeral_balance.and_then(|b| b.ephemeral_output_amount()))
        .sum::<Option<_>>()
        .ok_or_else(overflow)?;
    let sapling_in = sapling
        .inputs()
        .iter()
        .map(sapling_fees::InputView::<NoteRefT>::value)
        .sum::<Option<_>>()
        .ok_or_else(overflow)?;
    let sapling_out = sapling
        .outputs()
        .iter()
        .map(sapling_fees::OutputView::value)
        .sum::<Option<_>>()
        .ok_or_else(overflow)?;

    #[cfg(feature = "orchard")]
    let orchard_in = orchard
        .inputs()
        .iter()
        .map(orchard_fees::InputView::<NoteRefT>::value)
        .sum::<Option<_>>()
        .ok_or_else(overflow)?;
    #[cfg(not(feature = "orchard"))]
    let orchard_in = Zatoshis::ZERO;

    #[cfg(feature = "orchard")]
    let orchard_out = orchard
        .outputs()
        .iter()
        .map(orchard_fees::OutputView::value)
        .sum::<Option<_>>()
        .ok_or_else(overflow)?;
    #[cfg(not(feature = "orchard"))]
    let orchard_out = Zatoshis::ZERO;

    #[cfg(feature = "orchard")]
    let ironwood_in = ironwood
        .inputs()
        .iter()
        .map(orchard_fees::InputView::<NoteRefT>::value)
        .sum::<Option<_>>()
        .ok_or_else(overflow)?;
    #[cfg(not(feature = "orchard"))]
    let ironwood_in = Zatoshis::ZERO;

    #[cfg(feature = "orchard")]
    let ironwood_out = ironwood
        .outputs()
        .iter()
        .map(orchard_fees::OutputView::value)
        .sum::<Option<_>>()
        .ok_or_else(overflow)?;
    #[cfg(not(feature = "orchard"))]
    let ironwood_out = Zatoshis::ZERO;

    Ok(NetFlows {
        t_in,
        t_out,
        sapling_in,
        sapling_out,
        orchard_in,
        orchard_out,
        ironwood_in,
        ironwood_out,
    })
}

/// Decide which shielded pool change should go to if there is any.
///
/// Change goes to a pool in which the account can receive it, as given by
/// `change_receivers`. Among those pools, the pools that the transaction already uses
/// come first, so that change does not cross into another pool when this can be
/// avoided. The fallback pool comes next, and then any other pool. If the account cannot
/// receive change in any shielded pool, the result is the pool that the transaction's
/// flows indicate, and the caller rejects any change that it would place there.
///
/// `max_change_value` is an upper bound on the value of the change the transaction will
/// produce: the value that would remain if it paid only the minimum (changeless) fee.
/// After Ironwood activation it determines whether change may be returned to the Orchard
/// pool without violating the turnstile requirement that the pool's balance strictly
/// decrease.
pub(crate) fn select_change_pool(
    _net_flows: &NetFlows,
    _fallback_change_pool: ShieldedPool,
    _change_receivers: &ChangeReceivers,
    _ironwood_active: bool,
    _max_change_value: Zatoshis,
) -> ShieldedPool {
    // TODO: implement a less naive strategy for selecting the pool to which change will be sent.
    #[cfg(feature = "orchard")]
    {
        // The pools with flows in this transaction, in order of preference. Orchard comes
        // first. Ironwood comes before Sapling, so that change from an Ironwood spend stays
        // in the Ironwood pool rather than crossing the turnstile back into Orchard.
        let flow_pools = [
            (
                ShieldedPool::Orchard,
                _net_flows.orchard_in.is_positive() || _net_flows.orchard_out.is_positive(),
            ),
            (
                ShieldedPool::Ironwood,
                _net_flows.ironwood_in.is_positive() || _net_flows.ironwood_out.is_positive(),
            ),
            (
                ShieldedPool::Sapling,
                _net_flows.sapling_in.is_positive() || _net_flows.sapling_out.is_positive(),
            ),
        ]
        .into_iter()
        .filter_map(|(pool, has_flows)| has_flows.then_some(pool));

        // If the flows are transparent, there may not be change. If there is, the caller
        // gets to decide where to shield it.
        let flow_preferred = flow_pools.clone().next().unwrap_or(_fallback_change_pool);

        let preferred = flow_pools
            .chain([
                _fallback_change_pool,
                ShieldedPool::Orchard,
                ShieldedPool::Sapling,
            ])
            .find(|pool| _change_receivers.can_receive(PoolType::Shielded(*pool)))
            .unwrap_or(flow_preferred);

        // After Ironwood activation, the turnstile forbids value from entering the
        // Orchard pool: change may return to Orchard only when the transaction spends
        // Orchard notes, and only if strictly less value returns to the pool than the
        // notes remove from it. Change that cannot go to Orchard flows onward to the
        // Ironwood pool. An account that can receive change in one of these pools can
        // receive change in the other, as both use the account's Orchard key.
        if _ironwood_active
            && preferred == ShieldedPool::Orchard
            && (!_net_flows.orchard_in.is_positive() || _max_change_value >= _net_flows.orchard_in)
        {
            ShieldedPool::Ironwood
        } else {
            preferred
        }
    }
    #[cfg(not(feature = "orchard"))]
    ShieldedPool::Sapling
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OutputManifest {
    transparent: usize,
    sapling: usize,
    orchard: usize,
    ironwood: usize,
}

impl OutputManifest {
    const ZERO: OutputManifest = OutputManifest {
        transparent: 0,
        sapling: 0,
        orchard: 0,
        ironwood: 0,
    };

    pub(crate) fn sapling(&self) -> usize {
        self.sapling
    }

    pub(crate) fn orchard(&self) -> usize {
        self.orchard
    }

    pub(crate) fn ironwood(&self) -> usize {
        self.ironwood
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn transparent(&self) -> usize {
        self.transparent
    }

    pub(crate) fn total_shielded(&self) -> usize {
        self.sapling + self.orchard + self.ironwood
    }

    /// A manifest placing `count` change outputs in `pool` and none elsewhere.
    pub(crate) fn for_pool(pool: ShieldedPool, count: usize) -> Self {
        Self {
            transparent: 0,
            sapling: if pool == ShieldedPool::Sapling {
                count
            } else {
                0
            },
            orchard: if pool == ShieldedPool::Orchard {
                count
            } else {
                0
            },
            ironwood: if pool == ShieldedPool::Ironwood {
                count
            } else {
                0
            },
        }
    }
}

pub(crate) struct SinglePoolBalanceConfig<'a, P, F> {
    params: &'a P,
    fee_rule: &'a F,
    dust_output_policy: &'a DustOutputPolicy,
    default_dust_threshold: Zatoshis,
    split_policy: &'a SplitPolicy,
    fallback_change_pool: ShieldedPool,
    #[cfg(feature = "transparent-inputs")]
    transparent_change_policy: TransparentChangePolicy,
    marginal_fee: Zatoshis,
    grace_actions: usize,
}

impl<'a, P, F> SinglePoolBalanceConfig<'a, P, F> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        params: &'a P,
        fee_rule: &'a F,
        dust_output_policy: &'a DustOutputPolicy,
        default_dust_threshold: Zatoshis,
        split_policy: &'a SplitPolicy,
        fallback_change_pool: ShieldedPool,
        #[cfg(feature = "transparent-inputs")] transparent_change_policy: TransparentChangePolicy,
        marginal_fee: Zatoshis,
        grace_actions: usize,
    ) -> Self {
        Self {
            params,
            fee_rule,
            dust_output_policy,
            default_dust_threshold,
            split_policy,
            fallback_change_pool,
            #[cfg(feature = "transparent-inputs")]
            transparent_change_policy,
            marginal_fee,
            grace_actions,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn single_pool_output_balance<P: consensus::Parameters, NoteRefT: Clone, F: FeeRule, E>(
    cfg: SinglePoolBalanceConfig<P, F>,
    wallet_meta: Option<&AccountMeta>,
    change_receivers: &ChangeReceivers,
    target_height: TargetHeight,
    tx_version: TxVersion,
    transparent_inputs: &[impl transparent::InputView],
    transparent_outputs: &[impl transparent::OutputView],
    sapling: &impl sapling_fees::BundleView<NoteRefT>,
    #[cfg(feature = "orchard")] orchard: &impl orchard_fees::BundleView<NoteRefT>,
    #[cfg(feature = "orchard")] ironwood: &impl orchard_fees::BundleView<NoteRefT>,
    // The transactional bundle padding the transaction builder will use for the Orchard and
    // Ironwood bundles respectively; the action counts computed here must match them so the
    // builder's exact-balance check succeeds (see `orchard_fees::transactional_action_count`).
    //
    // This is `BundlePadding` rather than `BundleType` deliberately: coinbase construction is a
    // property of the whole transaction, never of one pool, and a fee is never computed for a
    // coinbase transaction at all. Carrying padding keeps a per-pool coinbase unrepresentable, as
    // `BuildConfig::Standard` does for the builder.
    //
    // There is no matching Ironwood parameter. That bundle's padding is DERIVED from the
    // transaction's shape (see `ironwood_is_canonical_crossing` below), not chosen by the caller.
    #[cfg(feature = "orchard")] orchard_padding: BundlePadding,
    // The anchor the shielded bundles will be proved against, and the ZIP 318 parameters in force
    // for the wallet proposing the transaction. A canonical crossing must be anchored to a
    // boundary of the bucket grid, so the padding decision depends on both. The grid comes from
    // the wallet rather than the network defaults: the wallet is the side that retains the
    // checkpoints, so its grid is the only one a crossing can actually be proved against.
    _anchor_height: BlockHeight,
    _zip318: &PoolMigrationParams,
    change_memo: Option<&MemoBytes>,
    ephemeral_balance: Option<EphemeralBalance>,
) -> Result<TransactionBalance, ChangeError<E, NoteRefT>>
where
    E: From<F::Error> + From<BalanceError>,
{
    // The change memo, if any, must be attached to the change in the intermediate step that
    // produces the ephemeral output, and so it should be discarded in the ultimate step; this is
    // distinguished by identifying that this transaction has ephemeral inputs.
    let change_memo = change_memo.filter(|_| ephemeral_balance.is_none_or(|b| !b.is_input()));

    let overflow = || ChangeError::StrategyError(E::from(BalanceError::Overflow));
    let underflow = || ChangeError::StrategyError(E::from(BalanceError::Underflow));

    let net_flows = calculate_net_flows::<NoteRefT, F, E>(
        transparent_inputs,
        transparent_outputs,
        sapling,
        #[cfg(feature = "orchard")]
        orchard,
        #[cfg(feature = "orchard")]
        ironwood,
        ephemeral_balance,
    )?;

    // We don't create a fully-transparent transaction if a change memo is used.
    let fully_transparent = net_flows.is_transparent() && change_memo.is_none();

    // Whether change should be returned to the transparent pool instead of being shielded.
    // Transparent change is never produced for a transaction with shielded inputs, so that
    // shielded value never flows to the transparent pool as change, nor when a change memo is
    // given, which only a shielded output can carry.
    //
    // `TransparentChangeFromTransparentInputs` exists for ZIP 48 multisig accounts. Such an
    // account has no shielded keys, so it cannot receive shielded change, and without this
    // policy it cannot pay a shielded recipient.
    #[cfg(feature = "transparent-inputs")]
    let wants_transparent_change = match (cfg.transparent_change_policy, change_memo) {
        (TransparentChangePolicy::ShieldChange, _) | (_, Some(_)) => false,
        (TransparentChangePolicy::TransparentChangeAllowed, None) => fully_transparent,
        (TransparentChangePolicy::TransparentChangeFromTransparentInputs, None) => {
            !net_flows.has_shielded_inputs()
        }
    };
    #[cfg(not(feature = "transparent-inputs"))]
    let wants_transparent_change = false;

    // The size of the transparent change output, which depends on the kind of address the
    // account receives it at. An account with no transparent receiver has no size here. Any
    // transparent change proposed for such an account is rejected below, when the change is
    // known. An earlier rejection would hide insufficient funds and changeless transactions.
    #[cfg(feature = "transparent-inputs")]
    let transparent_change_size = wants_transparent_change
        .then(|| {
            if transparent_inputs.iter().any(|input| {
                matches!(
                    input.serialized_size(tx_version),
                    transparent::InputSize::Pq(_)
                )
            }) {
                Some(::transparent::bundle::pq::OUTPUT_BYTES)
            } else {
                change_receivers
                    .transparent()
                    .map(|kind| kind.output_size())
            }
        })
        .flatten();
    #[cfg(not(feature = "transparent-inputs"))]
    let transparent_change_size = None;

    let total_in = net_flows
        .total_in()
        .map_err(|e| ChangeError::StrategyError(E::from(e)))?;
    let subtotal_out = net_flows
        .total_out()
        .map_err(|e| ChangeError::StrategyError(E::from(e)))?;

    let sapling_input_count = sapling
        .bundle_type()
        .num_spends(sapling.inputs().len())
        .map_err(ChangeError::BundleError)?;
    let sapling_output_count = |change_count| {
        sapling
            .bundle_type()
            .num_outputs(
                sapling.inputs().len(),
                sapling.outputs().len() + change_count,
            )
            .map_err(ChangeError::BundleError)
    };

    #[cfg(feature = "orchard")]
    let orchard_action_count = |change_count| {
        orchard_fees::transactional_action_count(
            orchard_padding.bundle_type(),
            orchard.bundle_version(),
            orchard.inputs().len(),
            orchard.outputs().len() + change_count,
        )
        .map_err(ChangeError::BundleError)
    };
    #[cfg(not(feature = "orchard"))]
    let orchard_action_count = |change_count: usize| -> Result<usize, ChangeError<E, NoteRefT>> {
        if change_count != 0 {
            Err(ChangeError::BundleError(
                "Nonzero Orchard change requested but the `orchard` feature is not enabled.",
            ))
        } else {
            Ok(0)
        }
    };

    // The Ironwood bundle is accounted separately from Orchard: a V6 transaction
    // carries distinct Orchard and Ironwood bundles, each padded to its own
    // action floor. Callers route Ironwood inputs/outputs into the `ironwood`
    // view; it is empty (contributing no actions) when nothing targets the
    // Ironwood pool.
    //
    // A CANONICAL CROSSING drops the default padding: no Ironwood spends and a single Ironwood
    // output whose value is a canonical ZIP 318 denomination, which is exactly the shape of a
    // ZIP 318 migration transfer. Building it unpadded puts an ordinary turnstile-crossing
    // payment into that anonymity set rather than leaving it distinguishable by action count.
    // The resulting dummy-output count is recorded below. `Step::ironwood_bundle_padding`
    // reconstructs the builder's action target from that finished transaction shape.
    //
    // The value is only known here when the sole output is a PAYMENT, i.e. `change_count == 0`;
    // an Ironwood change value is what this function is in the middle of solving for. That costs
    // nothing: with a change output there are two real Ironwood outputs, so the bundle is at or
    // above the default floor and the padding is irrelevant.
    #[cfg(feature = "orchard")]
    let ironwood_is_canonical_crossing = |change: OutputManifest| {
        let constants = _zip318;
        orchard.inputs().len() == 1
            && ironwood.inputs().is_empty()
            && change.ironwood() == 0
            // The Orchard bundle must be exactly two actions, and from NU6.3 a spend and an output
            // no longer share one; a second Orchard change output would make three. Change in any
            // other pool adds a bundle no migration transfer carries. `Step::is_canonical_crossing`
            // applies the identical bounds, and the two must agree or the builder's exact-balance
            // check rejects the transaction.
            && change.orchard() <= 1
            && change.sapling() == 0
            && change.transparent() == 0
            && match ironwood.outputs() {
                [output] => constants.is_canonical_denomination(output.value()),
                _ => false,
            }
            && constants
                .anchor_grid().is_boundary(_anchor_height)
    };
    #[cfg(feature = "orchard")]
    let ironwood_action_count = |change: OutputManifest| {
        // The Ironwood bundle drops its padding exactly when doing so makes the transaction look
        // like a migration transfer, and is padded otherwise. This is not the caller's to choose.
        let padding = if ironwood_is_canonical_crossing(change) {
            BundlePadding::UNPADDED
        } else {
            BundlePadding::DEFAULT
        };
        orchard_fees::transactional_action_count(
            padding.bundle_type(),
            ironwood.bundle_version(),
            ironwood.inputs().len(),
            ironwood.outputs().len() + change.ironwood(),
        )
        .map_err(ChangeError::BundleError)
    };
    #[cfg(not(feature = "orchard"))]
    let ironwood_action_count =
        |change: OutputManifest| -> Result<usize, ChangeError<E, NoteRefT>> {
            if change.ironwood() != 0 {
                Err(ChangeError::BundleError(
                    "Nonzero Ironwood change requested but the `orchard` feature is not enabled.",
                ))
            } else {
                Ok(0)
            }
        };

    let transparent_input_sizes = transparent_inputs
        .iter()
        .map(|i| i.serialized_size(tx_version))
        .chain(
            ephemeral_balance
                .and_then(|b| b.ephemeral_input_amount())
                .map(|_| {
                    transparent::InputSize::Legacy(transparent::standard_p2pkh_input_size(
                        tx_version,
                    ))
                }),
        );
    let transparent_output_sizes = transparent_outputs
        .iter()
        .map(|i| i.serialized_size())
        .chain(
            ephemeral_balance
                .and_then(|b| b.ephemeral_output_amount())
                .map(|_| P2PKH_STANDARD_OUTPUT_SIZE),
        );

    // Once we calculate the balance with minimum fee (i.e. with no change),
    // there are three cases:
    //
    // 1. Insufficient funds even with minimum fee.
    // 2. The minimum fee exactly cancels out the net flow balance.
    // 3. The minimum fee is smaller than the change.
    //
    // If case 2 happens for a transaction with any shielded flows, we want there
    // to be a zero-value shielded change output anyway (i.e. treat this like case 3),
    // because:
    // * being able to distinguish these cases potentially leaks too much
    //   information (an adversary that knows the number of external recipients
    //   and the sum of their outputs learns the sum of the inputs if no change
    //   output is present); and
    // * we will then always have an shielded output in which to put change_memo,
    //   if one is used.
    //
    // Note that using the `DustAction::AddDustToFee` policy inherently leaks
    // more information.

    let min_fee = cfg
        .fee_rule
        .fee_required(
            cfg.params,
            BlockHeight::from(target_height),
            transparent_input_sizes.clone(),
            transparent_output_sizes.clone(),
            sapling_input_count,
            sapling_output_count(0)?,
            orchard_action_count(0)?,
            ironwood_action_count(OutputManifest::ZERO)?,
        )
        .map_err(|fee_error| ChangeError::StrategyError(E::from(fee_error)))?;

    let total_out_with_min_fee = (subtotal_out + min_fee).ok_or_else(overflow)?;

    // The value that would remain if the transaction paid only the minimum (changeless)
    // fee is an upper bound on the change value: the fee never falls below `min_fee`.
    let change_pool = select_change_pool(
        &net_flows,
        cfg.fallback_change_pool,
        change_receivers,
        cfg.params
            .is_nu_active(NetworkUpgrade::Nu6_3, target_height.into()),
        (total_in - total_out_with_min_fee).unwrap_or(Zatoshis::ZERO),
    );

    let (target_change_count, target_change_counts) = if wants_transparent_change {
        // Transparent change is always emitted as a single output; the note-splitting policy
        // exists to improve the spendability of shielded notes and does not apply to
        // transparent outputs.
        (
            1,
            OutputManifest {
                transparent: 1,
                sapling: 0,
                orchard: 0,
                ironwood: 0,
            },
        )
    } else {
        let target_change_count = wallet_meta.map_or(1, |m| {
            usize::from(cfg.split_policy.target_output_count)
                // If we cannot determine a total note count, fall back to a single output
                .saturating_sub(m.total_note_count().unwrap_or(usize::MAX))
                .max(1)
        });
        let target_change_counts = OutputManifest {
            transparent: 0,
            sapling: if change_pool == ShieldedPool::Sapling {
                target_change_count
            } else {
                0
            },
            orchard: if change_pool == ShieldedPool::Orchard {
                target_change_count
            } else {
                0
            },
            ironwood: if change_pool == ShieldedPool::Ironwood {
                target_change_count
            } else {
                0
            },
        };
        assert!(target_change_counts.total_shielded() == target_change_count);
        (target_change_count, target_change_counts)
    };

    // If we have a non-zero marginal fee, we need to check for uneconomic inputs.
    // This is basically assuming that fee rules with non-zero marginal fee are
    // "ZIP 317-like", but we can generalize later if needed.
    if cfg.marginal_fee.is_positive() {
        // Is it certain that there will be a change output? If it is not certain,
        // we should call `check_for_uneconomic_inputs` with `possible_change`
        // including both possibilities.
        let possible_change = {
            // These are the situations where we might not have a change output.
            if fully_transparent
                || wants_transparent_change
                || (cfg.dust_output_policy.action() == DustAction::AddDustToFee
                    && change_memo.is_none())
            {
                vec![OutputManifest::ZERO, target_change_counts]
            } else {
                vec![target_change_counts]
            }
        };

        check_for_uneconomic_inputs(
            cfg.params,
            cfg.fee_rule,
            target_height.into(),
            tx_version,
            transparent_inputs,
            transparent_outputs,
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
            #[cfg(feature = "orchard")]
            ironwood,
            #[cfg(feature = "orchard")]
            orchard_padding,
            #[cfg(feature = "orchard")]
            _anchor_height,
            #[cfg(feature = "orchard")]
            _zip318,
            cfg.marginal_fee,
            cfg.grace_actions,
            &possible_change[..],
            ephemeral_balance,
        )?;
    }

    #[allow(unused_mut)]
    let (mut change, fee) = match total_in.cmp(&total_out_with_min_fee) {
        Ordering::Less => {
            // Case 1. Insufficient input value exists to pay the minimum fee; there's no way
            // we can construct the transaction.
            return Err(ChangeError::InsufficientFunds {
                available: total_in,
                required: total_out_with_min_fee,
            });
        }
        Ordering::Equal if fully_transparent || wants_transparent_change => {
            // Case 2 for a tx with all transparent flows and no change memo, such as the
            // second transaction of a ZIP 320 pair, or whose change would be transparent
            // (a ZIP 48 account paying a shielded recipient): omitting a zero-valued
            // transparent output reveals nothing.
            (vec![], min_fee)
        }
        _ => {
            let max_fee = max(
                min_fee,
                cfg.fee_rule
                    .fee_required(
                        cfg.params,
                        BlockHeight::from(target_height),
                        transparent_input_sizes.clone(),
                        transparent_output_sizes
                            .clone()
                            // Count the change output when change is to be returned to the
                            // transparent pool.
                            .chain(transparent_change_size),
                        sapling_input_count,
                        sapling_output_count(target_change_counts.sapling())?,
                        orchard_action_count(target_change_counts.orchard())?,
                        ironwood_action_count(target_change_counts)?,
                    )
                    .map_err(|fee_error| ChangeError::StrategyError(E::from(fee_error)))?,
            );

            let total_out_with_max_fee = (subtotal_out + max_fee).ok_or_else(overflow)?;

            // We obtain a split count based on the total number of notes of sufficient size
            // available in the wallet, irrespective of pool. If we don't have any wallet metadata
            // available, we fall back to generating a single change output. Transparent change is
            // always emitted as a single output.
            let split_count = if wants_transparent_change {
                1
            } else {
                usize::from(wallet_meta.map_or(NonZeroUsize::MIN, |wm| {
                    cfg.split_policy.split_count(
                        wm.total_note_count(),
                        wm.total_value(),
                        // We use a saturating subtraction here because there may be insufficient funds to pay
                        // the fee, *if* the requested number of split outputs are created. If there is no
                        // proposed change, the split policy should recommend only a single change output.
                        (total_in - total_out_with_max_fee).unwrap_or(Zatoshis::ZERO),
                    )
                }))
            };

            // If we don't have as many change outputs as we expected, recompute the fee.
            let total_fee = if split_count < target_change_count {
                cfg.fee_rule
                    .fee_required(
                        cfg.params,
                        BlockHeight::from(target_height),
                        transparent_input_sizes,
                        transparent_output_sizes,
                        sapling_input_count,
                        sapling_output_count(if change_pool == ShieldedPool::Sapling {
                            split_count
                        } else {
                            0
                        })?,
                        orchard_action_count(if change_pool == ShieldedPool::Orchard {
                            split_count
                        } else {
                            0
                        })?,
                        ironwood_action_count(OutputManifest::for_pool(change_pool, split_count))?,
                    )
                    .map_err(|fee_error| ChangeError::StrategyError(E::from(fee_error)))?
            } else {
                max_fee
            };

            let total_out = (subtotal_out + total_fee).ok_or_else(overflow)?;
            let total_change =
                (total_in - total_out).ok_or_else(|| ChangeError::InsufficientFunds {
                    available: total_in,
                    required: total_out,
                })?;

            let per_output_change = total_change.div_with_remainder(
                NonZeroU64::new(u64::try_from(split_count).expect("usize fits into u64")).unwrap(),
            );
            let simple_case = || {
                #[cfg(feature = "transparent-inputs")]
                if wants_transparent_change {
                    return (
                        if total_change.is_zero() {
                            // A zero-valued transparent output would be unspendable, so we omit
                            // it. Unlike the shielded change case, omitting the output does not
                            // reveal additional information, because transparent output values
                            // are already publicly visible.
                            vec![]
                        } else {
                            vec![ChangeValue::transparent(total_change)]
                        },
                        total_fee,
                    );
                }

                (
                    (0usize..split_count)
                        .map(|i| {
                            ChangeValue::shielded(
                                change_pool,
                                if i == 0 {
                                    // Add any remainder to the first output only
                                    (*per_output_change.quotient() + *per_output_change.remainder())
                                        .unwrap()
                                } else {
                                    // For any other output, the change value will just be the
                                    // quotient.
                                    *per_output_change.quotient()
                                },
                                change_memo.cloned(),
                            )
                        })
                        .collect(),
                    total_fee,
                )
            };

            let change_dust_threshold = cfg
                .dust_output_policy
                .dust_threshold()
                .unwrap_or(cfg.default_dust_threshold);

            if total_change < change_dust_threshold {
                match cfg.dust_output_policy.action() {
                    DustAction::Reject => {
                        // Always allow zero-valued change even for the `Reject` policy:
                        // * it should be allowed in order to record change memos and to improve
                        //   indistinguishability;
                        // * this case occurs in practice when sending all funds from an account;
                        // * zero-valued notes do not require witness tracking;
                        // * the effect on trial decryption overhead is small.
                        if total_change.is_zero() {
                            simple_case()
                        } else {
                            let shortfall =
                                (change_dust_threshold - total_change).ok_or_else(underflow)?;

                            return Err(ChangeError::InsufficientFunds {
                                available: total_in,
                                required: (total_in + shortfall).ok_or_else(overflow)?,
                            });
                        }
                    }
                    DustAction::AllowDustChange => simple_case(),
                    DustAction::AddDustToFee => {
                        // Zero-valued change is also always allowed for this policy, but when
                        // no change memo is given, we might omit the change output instead.
                        let fee_with_dust = (total_change + total_fee).ok_or_else(overflow)?;

                        let dust_cap = (minimum_fee(cfg.params, target_height.into())
                            * DUST_TO_FEE_CAP_MINIMUM_FEES)
                            .ok_or_else(overflow)?;
                        let reasonable_fee = (total_fee + dust_cap).ok_or_else(overflow)?;

                        if fee_with_dust > reasonable_fee {
                            // Defend against losing money by using AddDustToFee with a too-high
                            // dust threshold.
                            simple_case()
                        } else if change_memo.is_some() {
                            (
                                vec![ChangeValue::shielded(
                                    change_pool,
                                    Zatoshis::ZERO,
                                    change_memo.cloned(),
                                )],
                                fee_with_dust,
                            )
                        } else {
                            (vec![], fee_with_dust)
                        }
                    }
                }
            } else {
                simple_case()
            }
        }
    };

    #[cfg(feature = "transparent-inputs")]
    change.extend(
        ephemeral_balance
            .and_then(|b| b.ephemeral_output_amount())
            .map(ChangeValue::ephemeral_transparent),
    );

    for change_value in &change {
        if !can_receive_change(change_receivers, change_value, transparent_change_size) {
            return Err(ChangeError::UnsupportedChangePool(
                change_value.output_pool(),
            ));
        }
    }

    // Record the exact number of dummy outputs in each shielded bundle. This is transaction
    // shape, rather than a builder policy; it can therefore be serialized in a proposal and
    // reproduced by every construction path without re-running the fee model.
    let final_change = OutputManifest {
        transparent: change
            .iter()
            .filter(|c| c.output_pool() == PoolType::TRANSPARENT)
            .count(),
        sapling: change
            .iter()
            .filter(|c| c.output_pool() == PoolType::SAPLING)
            .count(),
        orchard: change
            .iter()
            .filter(|c| c.output_pool() == PoolType::ORCHARD)
            .count(),
        ironwood: change
            .iter()
            .filter(|c| c.output_pool() == PoolType::IRONWOOD)
            .count(),
    };
    let sapling_real_outputs = sapling.outputs().len() + final_change.sapling();
    let sapling_dummy_outputs = sapling_output_count(final_change.sapling())?
        .checked_sub(sapling_real_outputs)
        .expect("the Sapling action count includes every real output");
    #[cfg(feature = "orchard")]
    let orchard_dummy_outputs = orchard_action_count(final_change.orchard())?
        .checked_sub(orchard.outputs().len() + final_change.orchard())
        .expect("the Orchard action count includes every real output");
    #[cfg(feature = "orchard")]
    let ironwood_dummy_outputs = ironwood_action_count(final_change)?
        .checked_sub(ironwood.outputs().len() + final_change.ironwood())
        .expect("the Ironwood action count includes every real output");

    TransactionBalance::new(change, fee)
        .map(|balance| {
            balance.with_dummy_outputs(DummyOutputCounts::new(
                sapling_dummy_outputs,
                #[cfg(feature = "orchard")]
                orchard_dummy_outputs,
                #[cfg(feature = "orchard")]
                ironwood_dummy_outputs,
            ))
        })
        .map_err(|_| overflow())
}

/// Returns whether an account that can receive change in `change_receivers` can receive
/// `change`. Ephemeral outputs are sent to P2PKH addresses.
fn can_receive_change(
    change_receivers: &ChangeReceivers,
    change: &ChangeValue,
    transparent_change_size: Option<usize>,
) -> bool {
    #[cfg(feature = "transparent-inputs")]
    if change.is_ephemeral() {
        return matches!(
            change_receivers.transparent(),
            Some(TransparentChangeKind::P2pkh)
        );
    }
    match change.output_pool() {
        PoolType::Transparent => transparent_change_size.is_some(),
        pool @ PoolType::Shielded(_) => change_receivers.can_receive(pool),
    }
}

/// The total serialized sizes of a set of transparent inputs, by the kind of input.
#[derive(Clone, Copy, Debug, Default)]
struct TransparentInputBytes {
    legacy: usize,
    pq: usize,
}

impl TransparentInputBytes {
    /// Returns the size of one input, or `None` if the size is unknown.
    fn of_input(size: transparent::InputSize) -> Option<Self> {
        match size {
            transparent::InputSize::Legacy(legacy) => Some(Self { legacy, pq: 0 }),
            transparent::InputSize::Pq(pq) => Some(Self { legacy: 0, pq }),
            transparent::InputSize::Unknown(_) => None,
        }
    }
}

/// Returns the number of logical actions that `fee_rule` charges for transparent inputs and
/// outputs of the given total sizes, in a transaction expected to be mined at `target_height`.
///
/// The fee rule decides how input bytes convert to actions, by the kind of input and by the
/// target height. This function charges the grace actions as shielded actions, so that the
/// minimum fee of the rule does not hide the transparent count. The count is the fee divided by
/// `marginal_fee`, rounded down, less the grace actions; the ZIP 317 rule always charges a whole
/// number of marginal fees.
fn transparent_logical_actions<P, F, E, NoteRefT>(
    params: &P,
    fee_rule: &F,
    target_height: BlockHeight,
    marginal_fee: Zatoshis,
    grace_actions: usize,
    input_bytes: TransparentInputBytes,
    output_bytes: usize,
) -> Result<usize, ChangeError<E, NoteRefT>>
where
    P: consensus::Parameters,
    F: FeeRule,
    E: From<F::Error> + From<BalanceError>,
{
    let fee = fee_rule
        .fee_required(
            params,
            target_height,
            [
                transparent::InputSize::Legacy(input_bytes.legacy),
                transparent::InputSize::Pq(input_bytes.pq),
            ],
            [output_bytes],
            0,
            0,
            grace_actions,
            0,
        )
        .map_err(|e| ChangeError::StrategyError(E::from(e)))?;
    u64::from(fee)
        .checked_div(u64::from(marginal_fee))
        .and_then(|actions| usize::try_from(actions).ok())
        .and_then(|actions| actions.checked_sub(grace_actions))
        .ok_or(ChangeError::StrategyError(E::from(BalanceError::Underflow)))
}

/// Returns the fee that `fee_rule` charges for spending `input` on its own: the marginal fee
/// times the number of logical actions that `input` adds to a transaction.
///
/// Preconditions: None.
///
/// Inputs:
/// - `params`, `target_height`: the network, and the height at which the transaction is
///   expected to be mined.
/// - `fee_rule`, `marginal_fee`, `grace_actions`: the fee rule, and its marginal fee and grace
///   actions at `target_height`.
/// - `tx_version`: the version of the transaction that spends `input`.
/// - `input`: the transparent input.
///
/// Outputs:
/// - `Ok(Some(fee))`, the fee for `input` alone.
/// - `Ok(None)` if the serialized size of `input` is unknown.
/// - [`ChangeError::StrategyError`] if `fee_rule` fails, or if its fee is less than the fee of
///   the grace actions. A fee between two multiples of the marginal fee counts as the lower
///   multiple.
///
/// Side effects: None.
#[allow(clippy::too_many_arguments)]
fn standalone_transparent_input_fee<P, F, E, NoteRefT>(
    params: &P,
    fee_rule: &F,
    target_height: BlockHeight,
    marginal_fee: Zatoshis,
    grace_actions: usize,
    tx_version: TxVersion,
    input: &impl transparent::InputView,
) -> Result<Option<Zatoshis>, ChangeError<E, NoteRefT>>
where
    P: consensus::Parameters,
    F: FeeRule,
    E: From<F::Error> + From<BalanceError>,
{
    let Some(input_bytes) = TransparentInputBytes::of_input(input.serialized_size(tx_version))
    else {
        return Ok(None);
    };
    let actions = transparent_logical_actions(
        params,
        fee_rule,
        target_height,
        marginal_fee,
        grace_actions,
        input_bytes,
        0,
    )?;
    (marginal_fee * actions)
        .map(Some)
        .ok_or(ChangeError::StrategyError(E::from(BalanceError::Overflow)))
}

/// Judges whether transparent outputs are worth more than the fee that a fee rule charges for
/// spending each of them on its own, in a transaction expected to be mined at a target height.
#[cfg(feature = "transparent-inputs")]
pub(crate) struct TransparentEconomics<'a, P, F> {
    params: &'a P,
    fee_rule: &'a F,
    target_height: TargetHeight,
    suggested_version: TxVersion,
}

#[cfg(feature = "transparent-inputs")]
impl<'a, P, F> TransparentEconomics<'a, P, F>
where
    P: consensus::Parameters,
    F: Zip317FeeRule,
    F::Error: From<BalanceError>,
{
    /// Returns the judge for transactions under `fee_rule` on the network of `params`, expected to
    /// be mined at `target_height`.
    pub(crate) fn new(params: &'a P, fee_rule: &'a F, target_height: TargetHeight) -> Self {
        let suggested_version =
            TxVersion::suggested_for_height(params, BlockHeight::from(target_height));
        Self {
            params,
            fee_rule,
            target_height,
            suggested_version,
        }
    }

    /// Returns whether `utxo` is worth spending in a transaction of version `tx_version`, which
    /// determines the serialized size of its input.
    ///
    /// Returns `Ok(true)` if the value of `utxo` exceeds the fee for its input alone, or if the
    /// serialized size of the input is unknown, so that the fee is unknown, and `Ok(false)`
    /// otherwise. Returns [`ChangeError::StrategyError`] if the fee rule fails.
    pub(crate) fn at<AccountId, NoteRefT>(
        &self,
        tx_version: TxVersion,
        utxo: &WalletTransparentOutput<AccountId>,
    ) -> Result<bool, ChangeError<F::Error, NoteRefT>>
    where
        AccountId: Debug,
    {
        let height = BlockHeight::from(self.target_height);
        let marginal_fee =
            Zip317FeeRule::marginal_fee(self.fee_rule, self.params, self.target_height);
        let grace_actions = Zip317FeeRule::grace_actions(self.fee_rule);
        let input_fee = standalone_transparent_input_fee(
            self.params,
            self.fee_rule,
            height,
            marginal_fee,
            grace_actions,
            tx_version,
            utxo,
        )?;
        Ok(input_fee.is_none_or(|fee| utxo.value() > fee))
    }

    /// Returns whether `utxo` is worth spending in the transaction version its receiver allows:
    /// version 7 for an output at a post-quantum receiver, which only that version can spend,
    /// and the suggested version for any other output.
    pub(crate) fn of_receiver<AccountId, NoteRefT>(
        &self,
        utxo: &WalletTransparentOutput<AccountId>,
    ) -> Result<bool, ChangeError<F::Error, NoteRefT>>
    where
        AccountId: Debug,
    {
        match utxo.recipient() {
            TransparentReceiver::PqP2sh(_) => self.at(TxVersion::V7, utxo),
            TransparentReceiver::Legacy(_) => self.at(self.suggested_version, utxo),
        }
    }

    /// Returns whether `utxo` is worth spending in a transaction of version `proposed_version`,
    /// or, when no version is proposed, in the version its receiver allows: see
    /// [`Self::of_receiver`]. An output at a post-quantum receiver is judged at version 7 either
    /// way, since only that version can spend it.
    pub(crate) fn in_transaction<AccountId, NoteRefT>(
        &self,
        proposed_version: Option<TxVersion>,
        utxo: &WalletTransparentOutput<AccountId>,
    ) -> Result<bool, ChangeError<F::Error, NoteRefT>>
    where
        AccountId: Debug,
    {
        match proposed_version {
            Some(version) => self.at(version, utxo),
            None => self.of_receiver(utxo),
        }
    }
}

impl Add for TransparentInputBytes {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            legacy: self.legacy + other.legacy,
            pq: self.pq + other.pq,
        }
    }
}

/// Returns a `[ChangeStrategy::DustInputs]` error if some of the inputs provided
/// to the transaction are worth no more than their standalone marginal fee, and could not be
/// determined to have any economic value in the context of this input selection.
///
/// This determination is potentially conservative in the sense that outputs
/// worth no more than their standalone marginal fee might be excluded, even though in
/// practice they would not cause the fee to increase. Outputs with value
/// greater than their standalone marginal fee will never be excluded.
///
/// `possible_change` is a slice of [`OutputManifest`] values indicating possible
/// combinations of how many change outputs (0 or 1) might be included in the
/// transaction for each pool. The shape of the manifest does not depend on which
/// protocol features are enabled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_for_uneconomic_inputs<
    P: consensus::Parameters,
    NoteRefT: Clone,
    F: FeeRule,
    E,
>(
    params: &P,
    fee_rule: &F,
    target_height: BlockHeight,
    tx_version: TxVersion,
    transparent_inputs: &[impl transparent::InputView],
    transparent_outputs: &[impl transparent::OutputView],
    sapling: &impl sapling_fees::BundleView<NoteRefT>,
    #[cfg(feature = "orchard")] orchard: &impl orchard_fees::BundleView<NoteRefT>,
    #[cfg(feature = "orchard")] ironwood: &impl orchard_fees::BundleView<NoteRefT>,
    // The Orchard-pool bundle type the builder will use; the action counts computed
    // for the grace-input check must match it (see `single_pool_output_balance`).
    #[cfg(feature = "orchard")] orchard_padding: BundlePadding,
    #[cfg(feature = "orchard")] anchor_height: BlockHeight,
    #[cfg(feature = "orchard")] zip318: &PoolMigrationParams,
    marginal_fee: Zatoshis,
    grace_actions: usize,
    possible_change: &[OutputManifest],
    ephemeral_balance: Option<EphemeralBalance>,
) -> Result<(), ChangeError<E, NoteRefT>>
where
    E: From<F::Error> + From<BalanceError>,
{
    let transparent_actions = |input_bytes: TransparentInputBytes, output_bytes: usize| {
        transparent_logical_actions(
            params,
            fee_rule,
            target_height,
            marginal_fee,
            grace_actions,
            input_bytes,
            output_bytes,
        )
    };

    // Partition the transparent inputs into those worth more than the fee they would add on
    // their own, and the rest.
    let mut t_non_dust_bytes = TransparentInputBytes::default();
    if ephemeral_balance.is_some_and(|b| b.is_input()) {
        t_non_dust_bytes.legacy += transparent::standard_p2pkh_input_size(tx_version);
    }
    let mut t_dust = vec![];
    for input in transparent_inputs {
        // Fee computation rejects an input with an unknown size.
        let Some(size) = TransparentInputBytes::of_input(input.serialized_size(tx_version)) else {
            continue;
        };
        let Some(cost) = standalone_transparent_input_fee(
            params,
            fee_rule,
            target_height,
            marginal_fee,
            grace_actions,
            tx_version,
            input,
        )?
        else {
            continue;
        };
        if input.value() <= cost {
            t_dust.push((input.outpoint().clone(), size));
        } else {
            t_non_dust_bytes = t_non_dust_bytes + size;
        }
    }

    let mut s_dust: Vec<_> = sapling
        .inputs()
        .iter()
        .filter_map(|i| {
            if sapling_fees::InputView::<NoteRefT>::value(i) <= marginal_fee {
                Some(sapling_fees::InputView::<NoteRefT>::note_id(i).clone())
            } else {
                None
            }
        })
        .collect();

    #[cfg(feature = "orchard")]
    let mut o_dust: Vec<NoteRefT> = orchard
        .inputs()
        .iter()
        .filter_map(|i| {
            if orchard_fees::InputView::<NoteRefT>::value(i) <= marginal_fee {
                Some(orchard_fees::InputView::<NoteRefT>::note_id(i).clone())
            } else {
                None
            }
        })
        .collect();
    #[cfg(not(feature = "orchard"))]
    let mut o_dust: Vec<NoteRefT> = vec![];

    #[cfg(feature = "orchard")]
    let mut i_dust: Vec<NoteRefT> = ironwood
        .inputs()
        .iter()
        .filter_map(|i| {
            if orchard_fees::InputView::<NoteRefT>::value(i) <= marginal_fee {
                Some(orchard_fees::InputView::<NoteRefT>::note_id(i).clone())
            } else {
                None
            }
        })
        .collect();
    #[cfg(not(feature = "orchard"))]
    let mut i_dust: Vec<NoteRefT> = vec![];

    // If we don't have any dust inputs, there is nothing to check.
    if t_dust.is_empty() && s_dust.is_empty() && o_dust.is_empty() && i_dust.is_empty() {
        return Ok(());
    }

    let (s_inputs_len, s_outputs_len) = (sapling.inputs().len(), sapling.outputs().len());
    #[cfg(feature = "orchard")]
    let (o_inputs_len, o_outputs_len) = (orchard.inputs().len(), orchard.outputs().len());
    #[cfg(not(feature = "orchard"))]
    let (o_inputs_len, o_outputs_len) = (0usize, 0usize);
    #[cfg(feature = "orchard")]
    let (i_inputs_len, i_outputs_len) = (ironwood.inputs().len(), ironwood.outputs().len());
    #[cfg(not(feature = "orchard"))]
    let (i_inputs_len, i_outputs_len) = (0usize, 0usize);

    // The total input sizes with the first `n` dust inputs included, for each `n`.
    let t_input_bytes = iter::once(t_non_dust_bytes)
        .chain(t_dust.iter().scan(t_non_dust_bytes, |total, (_, size)| {
            *total = *total + *size;
            Some(*total)
        }))
        .collect::<Vec<_>>();
    let t_output_bytes = transparent_outputs
        .iter()
        .map(|output| output.serialized_size())
        .sum::<usize>()
        + usize::from(ephemeral_balance.is_some_and(|b| b.is_output()))
            * P2PKH_STANDARD_OUTPUT_SIZE;
    let t_actions = |dust_count: usize, change: &OutputManifest| {
        transparent_actions(
            t_input_bytes[dust_count],
            t_output_bytes + change.transparent * P2PKH_STANDARD_OUTPUT_SIZE,
        )
    };
    let s_non_dust = s_inputs_len.checked_sub(s_dust.len()).unwrap();
    let o_non_dust = o_inputs_len.checked_sub(o_dust.len()).unwrap();
    let i_non_dust = i_inputs_len.checked_sub(i_dust.len()).unwrap();

    // Return the number of allowed dust inputs from each pool.
    let allowed_dust = |change: &OutputManifest| {
        // Here we assume a "ZIP 317-like" fee model in which the existence of an output
        // to a given pool implies that a corresponding input from that pool can be
        // provided without increasing the fee. (This is also likely to be true for
        // future fee models if we do not want to penalize use of Orchard relative to
        // other pools.)
        //
        // Under that assumption, we want to calculate the maximum number of dust inputs
        // from each pool, out of the ones we actually have, that can be economically
        // spent along with the non-dust inputs. Get an initial estimate by calculating
        // the number of dust inputs in each pool that will be allowed regardless of
        // padding or grace.

        let t_required_actions = t_actions(0, change)?;
        let mut t_allowed = 0;
        while t_allowed < t_dust.len() && t_actions(t_allowed + 1, change)? <= t_required_actions {
            t_allowed += 1;
        }
        let s_allowed = min(
            s_dust.len(),
            (s_outputs_len + change.sapling).saturating_sub(s_non_dust),
        );
        let o_allowed = min(
            o_dust.len(),
            (o_outputs_len + change.orchard).saturating_sub(o_non_dust),
        );
        let i_allowed = min(
            i_dust.len(),
            (i_outputs_len + change.ironwood).saturating_sub(i_non_dust),
        );

        // We'll be spending the non-dust and allowed dust in each pool.
        let s_req_inputs = s_non_dust + s_allowed;
        #[cfg(feature = "orchard")]
        let o_req_inputs = o_non_dust + o_allowed;
        #[cfg(feature = "orchard")]
        let i_req_inputs = i_non_dust + i_allowed;

        // This calculates the hypothetical number of actions with given extra inputs,
        // for ZIP 317 and the padding rules in effect. The padding rules for each
        // pool are subtle (they also depend on `bundle_required` for example), so we
        // must actually call them rather than try to predict their effect. To tell
        // whether we can freely add an extra input from a given pool, we need to call
        // them both with and without that input; if the number of actions does not
        // increase, then the input is free to add.
        let hypothetical_actions = |t_extra, s_extra, _o_extra, _i_extra| {
            let s_spend_count = sapling
                .bundle_type()
                .num_spends(s_req_inputs + s_extra)
                .map_err(ChangeError::BundleError)?;

            let s_output_count = sapling
                .bundle_type()
                .num_outputs(s_req_inputs + s_extra, s_outputs_len + change.sapling)
                .map_err(ChangeError::BundleError)?;

            #[cfg(feature = "orchard")]
            let o_action_count = orchard_fees::transactional_action_count(
                orchard_padding.bundle_type(),
                orchard.bundle_version(),
                o_req_inputs + _o_extra,
                o_outputs_len + change.orchard,
            )
            .map_err(ChangeError::BundleError)?;
            #[cfg(not(feature = "orchard"))]
            let o_action_count = 0;

            // The Ironwood padding is derived here on the same rule as in
            // `single_pool_output_balance`, over this hypothetical change manifest rather than the
            // chosen one, so that the two agree about what each candidate would cost.
            #[cfg(feature = "orchard")]
            let i_padding = {
                let constants = zip318;
                let canonical = o_req_inputs + _o_extra == 1
                    && i_req_inputs + _i_extra == 0
                    && change.ironwood == 0
                    && match ironwood.outputs() {
                        [output] => constants.is_canonical_denomination(output.value()),
                        _ => false,
                    }
                    && constants.anchor_grid().is_boundary(anchor_height);
                if canonical {
                    BundlePadding::UNPADDED
                } else {
                    BundlePadding::DEFAULT
                }
            };
            #[cfg(feature = "orchard")]
            let i_action_count = orchard_fees::transactional_action_count(
                i_padding.bundle_type(),
                ironwood.bundle_version(),
                i_req_inputs + _i_extra,
                i_outputs_len + change.ironwood,
            )
            .map_err(ChangeError::BundleError)?;
            #[cfg(not(feature = "orchard"))]
            let i_action_count = 0;

            Ok(t_actions(t_allowed + t_extra, change)?
                + max(s_spend_count, s_output_count)
                + o_action_count
                + i_action_count)
        };

        // First calculate the baseline number of logical actions with only the definitely
        // allowed inputs estimated above. If it is less than `grace_actions`, try to allocate
        // a grace input first to transparent dust, then to Sapling dust, then to Orchard
        // dust, then to Ironwood dust. If the number of actions increases, it was not
        // possible to allocate that input for free. This approach is sufficient because at
        // most one such input can be allocated, since `grace_actions` is at most 2 for
        // ZIP 317 and there must be at least one logical action. (If `grace_actions` were
        // greater than 2 then the code would still be correct, it would just not find all
        // potential extra inputs.)

        let baseline = hypothetical_actions(0, 0, 0, 0)?;

        let (t_extra, s_extra, o_extra, i_extra) = if baseline >= grace_actions {
            (0, 0, 0, 0)
        } else if t_dust.len() > t_allowed && hypothetical_actions(1, 0, 0, 0)? <= baseline {
            (1, 0, 0, 0)
        } else if s_dust.len() > s_allowed && hypothetical_actions(0, 1, 0, 0)? <= baseline {
            (0, 1, 0, 0)
        } else if o_dust.len() > o_allowed && hypothetical_actions(0, 0, 1, 0)? <= baseline {
            (0, 0, 1, 0)
        } else if i_dust.len() > i_allowed && hypothetical_actions(0, 0, 0, 1)? <= baseline {
            (0, 0, 0, 1)
        } else {
            (0, 0, 0, 0)
        };
        Ok(OutputManifest {
            transparent: t_allowed + t_extra,
            sapling: s_allowed + s_extra,
            orchard: o_allowed + o_extra,
            ironwood: i_allowed + i_extra,
        })
    };

    // Find the least number of allowed dust inputs for each pool for any `possible_change`.
    let allowed = possible_change
        .iter()
        .map(allowed_dust)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .reduce(|l, r| OutputManifest {
            transparent: min(l.transparent, r.transparent),
            sapling: min(l.sapling, r.sapling),
            orchard: min(l.orchard, r.orchard),
            ironwood: min(l.ironwood, r.ironwood),
        })
        .expect("possible_change is nonempty");

    // The inputs in the tail of each list after the first `*_allowed` are returned as uneconomic.
    // The caller should order the inputs from most to least preferred to spend.
    let t_dust: Vec<_> = t_dust
        .split_off(allowed.transparent)
        .into_iter()
        .map(|(outpoint, _)| outpoint)
        .collect();
    let s_dust = s_dust.split_off(allowed.sapling);
    let o_dust = o_dust.split_off(allowed.orchard);
    let i_dust = i_dust.split_off(allowed.ironwood);

    if t_dust.is_empty() && s_dust.is_empty() && o_dust.is_empty() && i_dust.is_empty() {
        Ok(())
    } else {
        Err(ChangeError::DustInputs {
            transparent: t_dust,
            sapling: s_dust,
            #[cfg(feature = "orchard")]
            orchard: o_dust,
            #[cfg(feature = "orchard")]
            ironwood: i_dust,
        })
    }
}

#[cfg(test)]
mod transparent_dust_tests {
    use std::ops::RangeInclusive;

    use ::transparent::bundle::{TxOut, pq::testing::arb_output};
    use proptest::{collection::vec, prelude::*, sample::Index};
    use zcash_primitives::transaction::{
        TxVersion,
        fees::{
            self, FeeRule as _,
            transparent::{InputSize, InputView as _, OutputView, sighash_info_size},
            zip317::{
                FeeError, FeeRule, GRACE_ACTIONS, MAX_TRANSPARENT_INPUT_SIZE, marginal_fee,
                minimum_fee,
            },
        },
        testing::arb_tx_version,
    };
    use zcash_protocol::{
        consensus::{
            BlockHeight, BranchId, NetworkUpgrade, Parameters, TEST_NETWORK,
            testing::arb_block_height,
        },
        value::{BalanceError, MAX_MONEY, Zatoshis, testing::arb_zatoshis},
    };

    use super::{ChangeError, EphemeralBalance, OutputManifest, check_for_uneconomic_inputs};
    use crate::{
        fees::sapling::EmptyBundleView as EmptySaplingBundle,
        wallet::{
            WalletTransparentOutput,
            testing::{arb_p2pkh_wallet_output, arb_p2sh_wallet_output, arb_pq_wallet_output},
        },
    };
    #[cfg(feature = "orchard")]
    use {
        crate::{
            data_api::anchor_retention::{AnchorRetentionInterval, PoolMigrationParams},
            fees::orchard::EmptyBundleView as EmptyOrchardBundle,
        },
        zcash_primitives::transaction::builder::BundlePadding,
        zcash_protocol::zip318::BlockSpacing,
    };
    #[cfg(feature = "transparent-inputs")]
    use {
        ::transparent::bundle::pq::{self, bonsai},
        zcash_keys::keys::transparent::pq::pq_receiver,
        zcash_primitives::transaction::fees::transparent::testing::{
            NU8_SINGLE_KEY_INPUT_ACTIONS, PRE_NU8_SINGLE_KEY_INPUT_ACTIONS,
        },
    };

    /// The largest number of inputs that a test spends: several more than the grace actions, so
    /// that the grace actions do not cover them.
    const MAX_INPUTS: usize = 4 * GRACE_ACTIONS;

    /// The smallest input size that the tests use where an input has to add more actions than
    /// the transaction has outputs or grace actions: more than the two actions of a PQ output,
    /// under the weight of a PQ input byte from NU8.
    const MIN_COSTLY_INPUT_BYTES: usize = 1_601;

    /// The smallest amount by which a value can exceed a dust threshold.
    const ONE_ZATOSHI: Zatoshis = Zatoshis::const_from_u64(1);

    /// The version of a transaction that spends a PQ input; no other version can.
    const PQ_TX_VERSION: TxVersion = TxVersion::V7;

    #[cfg(feature = "transparent-inputs")]
    proptest! {
        #[test]
        fn zip333_dust_boundary_uses_the_serialized_body(
            outpoint in ::transparent::bundle::testing::arb_outpoint(),
            key in bonsai::testing::arb_public_key(),
        ) {
            let nu8 = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap();
            let receiver = pq_receiver(&key);
            let commitment = pq::Commitment::from_bytes(*receiver.commitment());
            for (height, actions) in [
                (nu8 - 1, PRE_NU8_SINGLE_KEY_INPUT_ACTIONS),
                (nu8, NU8_SINGLE_KEY_INPUT_ACTIONS),
            ] {
                let threshold = (marginal_fee(&TEST_NETWORK, height) * actions).unwrap();
                let make_output = |value| {
                    let coin = pq::Output::new(value, pq::Scheme::BONSAI, commitment);
                    WalletTransparentOutput::from_pq_parts(
                        outpoint.clone(), coin, receiver, None, Some(()), None, None,
                    )
                    .unwrap()
                    .with_pq_spending_key(key, bonsai::KeyMode::Regular)
                    .unwrap()
                };
                let exp_dust = vec![outpoint.clone()];
                let dust = check(height, PQ_TX_VERSION, &[make_output(threshold)], &[] as &[TxOut<Zatoshis>]);
                prop_assert!(
                    matches!(dust, Err(ChangeError::DustInputs { transparent, .. }) if transparent == exp_dust),
                    "an input worth exactly the marginal cost must be dust"
                );
                let above = (threshold + ONE_ZATOSHI).unwrap();
                let usable = check(height, PQ_TX_VERSION, &[make_output(above)], &[] as &[TxOut<Zatoshis>]);
                prop_assert!(usable.is_ok());
            }
        }
    }

    /// Runs the dust check on a transaction that has only the given transparent inputs and
    /// outputs.
    fn check(
        target_height: BlockHeight,
        tx_version: TxVersion,
        inputs: &[WalletTransparentOutput<()>],
        outputs: &[impl OutputView],
    ) -> Result<(), ChangeError<FeeError, u32>> {
        let no_change = OutputManifest::ZERO;
        check_with_change(target_height, tx_version, inputs, outputs, no_change, None)
    }

    /// Runs the dust check as [`check`] does, on a transaction that also has the given change
    /// and ephemeral output.
    fn check_with_change(
        target_height: BlockHeight,
        tx_version: TxVersion,
        inputs: &[WalletTransparentOutput<()>],
        outputs: &[impl OutputView],
        change: OutputManifest,
        ephemeral_balance: Option<EphemeralBalance>,
    ) -> Result<(), ChangeError<FeeError, u32>> {
        let marginal_fee = marginal_fee(&TEST_NETWORK, target_height);
        check_with_fee_rule(
            &FeeRule::standard(),
            marginal_fee,
            target_height,
            tx_version,
            inputs,
            outputs,
            change,
            ephemeral_balance,
        )
    }

    /// Runs the dust check as [`check_with_change`] does, with the given fee rule and marginal
    /// fee.
    #[allow(clippy::too_many_arguments)]
    fn check_with_fee_rule(
        fee_rule: &impl fees::FeeRule<Error = FeeError>,
        marginal_fee: Zatoshis,
        target_height: BlockHeight,
        tx_version: TxVersion,
        inputs: &[WalletTransparentOutput<()>],
        outputs: &[impl OutputView],
        change: OutputManifest,
        ephemeral_balance: Option<EphemeralBalance>,
    ) -> Result<(), ChangeError<FeeError, u32>> {
        #[cfg(feature = "orchard")]
        let anchor_height = target_height.saturating_sub(1);
        #[cfg(feature = "orchard")]
        let migration_params =
            PoolMigrationParams::new(BlockSpacing::UNIFORM, AnchorRetentionInterval::ZIP_318);
        check_for_uneconomic_inputs(
            &TEST_NETWORK,
            fee_rule,
            target_height,
            tx_version,
            inputs,
            outputs,
            &EmptySaplingBundle,
            #[cfg(feature = "orchard")]
            &EmptyOrchardBundle,
            #[cfg(feature = "orchard")]
            &EmptyOrchardBundle,
            #[cfg(feature = "orchard")]
            BundlePadding::DEFAULT,
            #[cfg(feature = "orchard")]
            anchor_height,
            #[cfg(feature = "orchard")]
            &migration_params,
            marginal_fee,
            GRACE_ACTIONS,
            &[change],
            ephemeral_balance,
        )
    }

    /// A fee rule that returns the same result for every transaction.
    struct ConstantFeeRule(Result<Zatoshis, FeeError>);

    impl fees::FeeRule for ConstantFeeRule {
        type Error = FeeError;

        fn fee_required<P: Parameters>(
            &self,
            _params: &P,
            _target_height: BlockHeight,
            _transparent_input_sizes: impl IntoIterator<Item = InputSize>,
            _transparent_output_sizes: impl IntoIterator<Item = usize>,
            _sapling_input_count: usize,
            _sapling_output_count: usize,
            _orchard_action_count: usize,
            _ironwood_action_count: usize,
        ) -> Result<Zatoshis, Self::Error> {
            self.0.clone()
        }
    }

    /// Generates a target height, often one of the two on either side of NU8 activation, where
    /// the weight of PQ input bytes changes.
    fn arb_target_height() -> impl Strategy<Value = BlockHeight> {
        let nu8 = TEST_NETWORK
            .activation_height(NetworkUpgrade::Nu8)
            .expect("NU8 has a Testnet activation height");
        prop_oneof![Just(nu8 - 1), Just(nu8), arb_block_height()]
    }

    /// Generates a value of at most `threshold`, often `threshold` itself.
    fn arb_value_up_to(threshold: Zatoshis) -> BoxedStrategy<Zatoshis> {
        let arb_below = (0..=u64::from(threshold)).prop_map(Zatoshis::const_from_u64);
        prop_oneof![Just(threshold), arb_below].boxed()
    }

    /// Generates a value greater than `threshold`, often the least such value.
    fn arb_value_above(threshold: Zatoshis) -> BoxedStrategy<Zatoshis> {
        let least = (threshold + ONE_ZATOSHI).expect("a dust threshold is far below MAX_MONEY");
        let arb_above = (u64::from(least)..=MAX_MONEY).prop_map(Zatoshis::const_from_u64);
        prop_oneof![Just(least), arb_above].boxed()
    }

    /// Generates a target height and a PQ input for which a transaction pays more than the
    /// minimum fee, so that neither the grace actions nor the actions of one output cover the
    /// input.
    ///
    /// `arb_value` gives the value of the input from the fee that the input adds.
    fn arb_pq_spend(
        arb_value: fn(Zatoshis) -> BoxedStrategy<Zatoshis>,
    ) -> impl Strategy<Value = (BlockHeight, WalletTransparentOutput<()>)> {
        (arb_target_height(), 0..=MAX_TRANSPARENT_INPUT_SIZE)
            .prop_map(|(target_height, input_bytes)| {
                let input_size = InputSize::Pq(input_bytes);
                let input_fee = FeeRule::standard()
                    .fee_required(&TEST_NETWORK, target_height, [input_size], [], 0, 0, 0, 0)
                    .expect("the input size is known");
                (target_height, input_bytes, input_fee)
            })
            .prop_filter(
                "the input needs more than the grace actions",
                |(target_height, _, input_fee)| {
                    *input_fee > minimum_fee(&TEST_NETWORK, *target_height)
                },
            )
            .prop_flat_map(move |(target_height, input_bytes, input_fee)| {
                let value = arb_value(input_fee);
                arb_pq_wallet_output(value).prop_map(move |output| {
                    let input = output.with_known_input_size(input_bytes);
                    (target_height, input)
                })
            })
    }

    /// Generates a target height, a transaction version for that height, and P2PKH inputs.
    ///
    /// `arb_value` gives the value of each input from the marginal fee, which is the fee that a
    /// P2PKH input adds.
    fn arb_p2pkh_spend(
        arb_value: fn(Zatoshis) -> BoxedStrategy<Zatoshis>,
        input_count: RangeInclusive<usize>,
    ) -> impl Strategy<Value = (BlockHeight, TxVersion, Vec<WalletTransparentOutput<()>>)> {
        arb_target_height().prop_flat_map(move |target_height| {
            let branch_id = BranchId::for_height(&TEST_NETWORK, target_height);
            let tx_version = arb_tx_version(branch_id);
            let input_fee = marginal_fee(&TEST_NETWORK, target_height);
            let value = arb_value(input_fee);
            let input = arb_p2pkh_wallet_output(value);
            let inputs = vec(input, input_count.clone());
            (Just(target_height), tx_version, inputs)
        })
    }

    /// Generates a PQ or P2SH input of a known size that adds more actions than one output
    /// covers, together with the fee that it adds. Its value is often on either side of that
    /// fee.
    fn arb_costly_input(
        target_height: BlockHeight,
    ) -> impl Strategy<Value = (WalletTransparentOutput<()>, Zatoshis)> {
        let arb_size = MIN_COSTLY_INPUT_BYTES..=MAX_TRANSPARENT_INPUT_SIZE;
        (any::<bool>(), arb_size).prop_flat_map(move |(is_pq, input_bytes)| {
            let input_size = if is_pq {
                InputSize::Pq(input_bytes)
            } else {
                // The recorded size of a P2SH input leaves out its sighash information.
                let v7_input_bytes = input_bytes + sighash_info_size(PQ_TX_VERSION);
                InputSize::Legacy(v7_input_bytes)
            };
            let input_fee = FeeRule::standard()
                .fee_required(&TEST_NETWORK, target_height, [input_size], [], 0, 0, 0, 0)
                .expect("the input size is known");
            let value = prop_oneof![arb_value_up_to(input_fee), arb_value_above(input_fee)];
            let output = if is_pq {
                arb_pq_wallet_output(value).boxed()
            } else {
                arb_p2sh_wallet_output(value).boxed()
            };
            output.prop_map(move |output| {
                let input = output.with_known_input_size(input_bytes);
                (input, input_fee)
            })
        })
    }

    /// Generates a target height, and inputs from [`arb_costly_input`].
    fn arb_mixed_spend()
    -> impl Strategy<Value = (BlockHeight, Vec<(WalletTransparentOutput<()>, Zatoshis)>)> {
        arb_target_height().prop_flat_map(|target_height| {
            let input = arb_costly_input(target_height);
            let inputs = vec(input, 1..=MAX_INPUTS);
            (Just(target_height), inputs)
        })
    }

    proptest! {
        #[test]
        fn pq_input_worth_at_most_the_fee_it_adds_is_dust(
            (target_height, input) in arb_pq_spend(arb_value_up_to),
            output in arb_output(arb_zatoshis()),
        ) {
            let exp_dust = vec![input.outpoint().clone()];

            let result = check(target_height, PQ_TX_VERSION, &[input], &[output]);

            prop_assert!(
                matches!(
                    &result,
                    Err(ChangeError::DustInputs { transparent, .. }) if transparent == &exp_dust
                ),
                "expected {:?} to be dust, got {:?}", exp_dust, result
            );
        }

        #[test]
        fn pq_input_worth_more_than_the_fee_it_adds_is_not_dust(
            (target_height, input) in arb_pq_spend(arb_value_above),
            output in arb_output(arb_zatoshis()),
        ) {
            let result = check(target_height, PQ_TX_VERSION, &[input], &[output]);

            prop_assert!(result.is_ok(), "{:?}", result);
        }

        #[test]
        fn p2pkh_input_that_an_output_action_covers_is_not_dust(
            (target_height, tx_version, inputs) in arb_p2pkh_spend(arb_value_up_to, 1..=1),
            output in arb_p2pkh_wallet_output::<()>(arb_zatoshis()),
        ) {
            let output = output.txout().clone();

            let result = check(target_height, tx_version, &inputs, &[output]);

            prop_assert!(result.is_ok(), "{:?}", result);
        }

        #[test]
        fn p2pkh_input_above_the_marginal_fee_is_never_dust(
            (target_height, tx_version, inputs) in arb_p2pkh_spend(arb_value_above, 1..=MAX_INPUTS),
        ) {
            let no_outputs: [TxOut<Zatoshis>; 0] = [];

            let result = check(target_height, tx_version, &inputs, &no_outputs);

            prop_assert!(result.is_ok(), "{:?}", result);
        }

        /// Each input adds more actions than the output covers, so the check names exactly the
        /// inputs that are worth no more than the fee they add, in the order of the inputs.
        #[test]
        fn only_the_inputs_worth_at_most_their_fee_are_dust(
            (target_height, inputs) in arb_mixed_spend(),
            output in arb_output(arb_zatoshis()),
        ) {
            let exp_dust = inputs
                .iter()
                .filter(|(input, fee)| input.value() <= *fee)
                .map(|(input, _)| input.outpoint().clone())
                .collect::<Vec<_>>();
            let inputs = inputs.into_iter().map(|(input, _)| input).collect::<Vec<_>>();

            let result = check(target_height, PQ_TX_VERSION, &inputs, &[output]);
            let dust = match result {
                Ok(()) => vec![],
                Err(ChangeError::DustInputs { transparent, .. }) => transparent,
                Err(other) => panic!("the sizes of the inputs are known: {other:?}"),
            };

            prop_assert_eq!(dust, exp_dust);
        }

        #[test]
        fn p2pkh_input_that_only_change_or_an_ephemeral_output_covers_is_not_dust(
            (target_height, tx_version, inputs) in arb_p2pkh_spend(arb_value_up_to, 1..=1),
            ephemeral_value in arb_zatoshis(),
        ) {
            let exp_dust = vec![inputs[0].outpoint().clone()];
            let no_outputs: [TxOut<Zatoshis>; 0] = [];
            let no_change = OutputManifest::ZERO;
            let one_change = OutputManifest { transparent: 1, ..OutputManifest::ZERO };
            let ephemeral_output = Some(EphemeralBalance::Output(ephemeral_value));

            let uncovered = check(target_height, tx_version, &inputs, &no_outputs);
            let with_change = check_with_change(
                target_height, tx_version, &inputs, &no_outputs, one_change, None,
            );
            let with_ephemeral = check_with_change(
                target_height, tx_version, &inputs, &no_outputs, no_change, ephemeral_output,
            );

            prop_assert!(
                matches!(
                    &uncovered,
                    Err(ChangeError::DustInputs { transparent, .. }) if transparent == &exp_dust
                ),
                "expected {:?} to be dust, got {:?}", exp_dust, uncovered
            );
            prop_assert!(with_change.is_ok(), "{:?}", with_change);
            prop_assert!(with_ephemeral.is_ok(), "{:?}", with_ephemeral);
        }

        /// The fee computation rejects an input of unknown size, so the check does not name it.
        #[test]
        fn pq_input_of_unknown_size_is_not_reported_as_dust(
            target_height in arb_target_height(),
            input in arb_pq_wallet_output::<()>(arb_zatoshis()),
            output in arb_output(arb_zatoshis()),
        ) {
            let result = check(target_height, PQ_TX_VERSION, &[input], &[output]);

            prop_assert!(result.is_ok(), "{:?}", result);
        }

        /// The ephemeral input uses the action of the only output.
        #[test]
        fn p2pkh_input_next_to_an_ephemeral_input_is_dust(
            (target_height, tx_version, inputs) in arb_p2pkh_spend(arb_value_up_to, 1..=1),
            output in arb_p2pkh_wallet_output::<()>(arb_zatoshis()),
            ephemeral_value in arb_zatoshis(),
        ) {
            let exp_dust = vec![inputs[0].outpoint().clone()];
            let outputs = [output.txout().clone()];
            let no_change = OutputManifest::ZERO;
            let ephemeral_input = Some(EphemeralBalance::Input(ephemeral_value));

            let result = check_with_change(
                target_height, tx_version, &inputs, &outputs, no_change, ephemeral_input,
            );

            prop_assert!(
                matches!(
                    &result,
                    Err(ChangeError::DustInputs { transparent, .. }) if transparent == &exp_dust
                ),
                "expected {:?} to be dust, got {:?}", exp_dust, result
            );
        }

        #[test]
        fn an_error_of_the_fee_rule_is_returned(
            (target_height, tx_version, inputs) in arb_p2pkh_spend(arb_value_above, 1..=MAX_INPUTS),
        ) {
            let fee_rule = ConstantFeeRule(Err(FeeError::SizeOverflow));
            let marginal_fee = marginal_fee(&TEST_NETWORK, target_height);
            let no_outputs: [TxOut<Zatoshis>; 0] = [];
            let no_change = OutputManifest::ZERO;

            let result = check_with_fee_rule(
                &fee_rule, marginal_fee, target_height, tx_version, &inputs, &no_outputs,
                no_change, None,
            );

            prop_assert!(
                matches!(result, Err(ChangeError::StrategyError(FeeError::SizeOverflow))),
                "{:?}", result
            );
        }

        /// The number of actions cannot be computed from a marginal fee of zero, or from a fee
        /// that does not cover the grace actions.
        #[test]
        fn a_fee_that_gives_no_action_count_is_an_error(
            (target_height, tx_version, inputs) in arb_p2pkh_spend(arb_value_above, 1..=MAX_INPUTS),
            low_fee_index in any::<Index>(),
        ) {
            let standard = FeeRule::standard();
            let marginal_fee = marginal_fee(&TEST_NETWORK, target_height);
            let minimum_fee = minimum_fee(&TEST_NETWORK, target_height);
            let fee_bound = usize::try_from(u64::from(minimum_fee)).unwrap();
            let low_fee = u64::try_from(low_fee_index.index(fee_bound)).unwrap();
            let low_fee = Zatoshis::const_from_u64(low_fee);
            let low_fee_rule = ConstantFeeRule(Ok(low_fee));
            let no_outputs: [TxOut<Zatoshis>; 0] = [];
            let no_change = OutputManifest::ZERO;

            let without_marginal_fee = check_with_fee_rule(
                &standard, Zatoshis::ZERO, target_height, tx_version, &inputs, &no_outputs,
                no_change, None,
            );
            let with_low_fee = check_with_fee_rule(
                &low_fee_rule, marginal_fee, target_height, tx_version, &inputs, &no_outputs,
                no_change, None,
            );

            for result in [without_marginal_fee, with_low_fee] {
                prop_assert!(
                    matches!(
                        result,
                        Err(ChangeError::StrategyError(FeeError::Balance(BalanceError::Underflow)))
                    ),
                    "{:?}", result
                );
            }
        }

        /// The outputs cover a PQ input and one P2PKH input. The second P2PKH input is dust if
        /// it adds an action, and the first one, which comes earlier in the inputs, is kept.
        #[test]
        fn output_actions_cover_inputs_in_their_order(
            (target_height, pq_input) in arb_pq_spend(arb_value_above),
            first in arb_p2pkh_wallet_output::<()>(Just(Zatoshis::ZERO)),
            last in arb_p2pkh_wallet_output::<()>(Just(Zatoshis::ZERO)),
            output in arb_p2pkh_wallet_output::<()>(arb_zatoshis()),
        ) {
            let marginal_fee = marginal_fee(&TEST_NETWORK, target_height);
            let actions = |inputs: &[WalletTransparentOutput<()>]| {
                let sizes = inputs.iter().map(|input| input.serialized_size(PQ_TX_VERSION));
                let fee = FeeRule::standard()
                    .fee_required(&TEST_NETWORK, target_height, sizes, [], 0, 0, 0, 0)
                    .expect("the input sizes are known");
                u64::from(fee) / u64::from(marginal_fee)
            };
            let last_outpoint = last.outpoint().clone();
            let inputs = [pq_input, first, last];
            let covered_actions = actions(&inputs[..2]);
            let exp_dust = if actions(&inputs) > covered_actions {
                vec![last_outpoint]
            } else {
                vec![]
            };
            let output_count = usize::try_from(covered_actions).unwrap();
            let outputs = vec![output.txout().clone(); output_count];

            let result = check(target_height, PQ_TX_VERSION, &inputs, &outputs);
            let dust = match result {
                Ok(()) => vec![],
                Err(ChangeError::DustInputs { transparent, .. }) => transparent,
                Err(other) => panic!("the sizes of the inputs are known: {other:?}"),
            };

            prop_assert_eq!(dust, exp_dust);
        }

        /// A PQ output takes two actions, and so covers one P2PKH input more than a P2PKH
        /// output does.
        #[test]
        fn a_pq_output_covers_two_p2pkh_inputs(
            (target_height, tx_version, inputs) in arb_p2pkh_spend(arb_value_up_to, 2..=2),
            p2pkh_output in arb_p2pkh_wallet_output::<()>(arb_zatoshis()),
            pq_output in arb_output(arb_zatoshis()),
        ) {
            let exp_dust = vec![inputs[1].outpoint().clone()];
            let p2pkh_outputs = [p2pkh_output.txout().clone()];

            let with_p2pkh_output = check(target_height, tx_version, &inputs, &p2pkh_outputs);
            let with_pq_output = check(target_height, tx_version, &inputs, &[pq_output]);

            prop_assert!(
                matches!(
                    &with_p2pkh_output,
                    Err(ChangeError::DustInputs { transparent, .. }) if transparent == &exp_dust
                ),
                "expected {:?} to be dust, got {:?}", exp_dust, with_p2pkh_output
            );
            prop_assert!(with_pq_output.is_ok(), "{:?}", with_pq_output);
        }
    }
}

#[cfg(all(test, feature = "orchard"))]
mod tests {
    use super::{NetFlows, select_change_pool};
    use crate::data_api::ChangeReceivers;
    use zcash_protocol::{ShieldedPool, value::Zatoshis};

    /// Returns the change receivers of an account with the given shielded keys and no
    /// transparent key.
    fn receivers(sapling: bool, orchard: bool) -> ChangeReceivers {
        ChangeReceivers::new(
            sapling,
            orchard,
            #[cfg(feature = "transparent-inputs")]
            None,
        )
    }

    /// Returns the change receivers of an account with a key in each shielded pool.
    fn all_receivers() -> ChangeReceivers {
        receivers(true, true)
    }

    fn flows(orchard_in: u64, ironwood_in: u64, sapling_in: u64) -> NetFlows {
        NetFlows {
            t_in: Zatoshis::ZERO,
            t_out: Zatoshis::ZERO,
            sapling_in: Zatoshis::const_from_u64(sapling_in),
            sapling_out: Zatoshis::ZERO,
            orchard_in: Zatoshis::const_from_u64(orchard_in),
            orchard_out: Zatoshis::ZERO,
            ironwood_in: Zatoshis::const_from_u64(ironwood_in),
            ironwood_out: Zatoshis::ZERO,
        }
    }

    #[test]
    fn select_change_pool_routes_ironwood_spend_to_ironwood() {
        // Spending Ironwood funds (no Orchard or Sapling flows) sends change to Ironwood,
        // keeping it in the pool being spent rather than crossing back into Orchard.
        assert_eq!(
            select_change_pool(
                &flows(0, 10_000, 0),
                ShieldedPool::Sapling,
                &all_receivers(),
                true,
                Zatoshis::const_from_u64(5_000)
            ),
            ShieldedPool::Ironwood
        );

        // Spending Orchard funds keeps change in Orchard even when Ironwood funds are also
        // spent, so that Ironwood-routed change cannot reveal the spent Orchard notes' balances.
        assert_eq!(
            select_change_pool(
                &flows(10_000, 10_000, 0),
                ShieldedPool::Sapling,
                &all_receivers(),
                true,
                Zatoshis::const_from_u64(5_000)
            ),
            ShieldedPool::Orchard
        );

        // A combined Sapling + Ironwood spend routes change to Ironwood (Ironwood is preferred
        // over Sapling).
        assert_eq!(
            select_change_pool(
                &flows(0, 10_000, 10_000),
                ShieldedPool::Sapling,
                &all_receivers(),
                true,
                Zatoshis::const_from_u64(5_000)
            ),
            ShieldedPool::Ironwood
        );

        // A Sapling-only spend keeps change in Sapling.
        assert_eq!(
            select_change_pool(
                &flows(0, 0, 10_000),
                ShieldedPool::Orchard,
                &all_receivers(),
                true,
                Zatoshis::const_from_u64(5_000)
            ),
            ShieldedPool::Sapling
        );
    }

    #[test]
    fn select_change_pool_enforces_orchard_turnstile() {
        // Before Ironwood activation, Orchard-spend change stays in Orchard regardless of
        // the change bound: value may freely enter the pool.
        assert_eq!(
            select_change_pool(
                &flows(10_000, 0, 10_000),
                ShieldedPool::Sapling,
                &all_receivers(),
                false,
                Zatoshis::const_from_u64(15_000)
            ),
            ShieldedPool::Orchard
        );

        // After activation, change may return to Orchard while the pool balance strictly
        // decreases: the change bound is below the Orchard input value.
        assert_eq!(
            select_change_pool(
                &flows(10_000, 0, 10_000),
                ShieldedPool::Sapling,
                &all_receivers(),
                true,
                Zatoshis::const_from_u64(9_999)
            ),
            ShieldedPool::Orchard
        );

        // After activation, change that could equal or exceed the Orchard input value would
        // grow the pool, so it flows onward to Ironwood instead.
        assert_eq!(
            select_change_pool(
                &flows(10_000, 0, 10_000),
                ShieldedPool::Sapling,
                &all_receivers(),
                true,
                Zatoshis::const_from_u64(10_000)
            ),
            ShieldedPool::Ironwood
        );

        // A post-activation Orchard fallback for transparent-only flows is corrected to
        // Ironwood: with no Orchard inputs, no value may enter the Orchard pool.
        assert_eq!(
            select_change_pool(
                &NetFlows {
                    t_in: Zatoshis::const_from_u64(10_000),
                    t_out: Zatoshis::ZERO,
                    sapling_in: Zatoshis::ZERO,
                    sapling_out: Zatoshis::ZERO,
                    orchard_in: Zatoshis::ZERO,
                    orchard_out: Zatoshis::ZERO,
                    ironwood_in: Zatoshis::ZERO,
                    ironwood_out: Zatoshis::ZERO,
                },
                ShieldedPool::Orchard,
                &all_receivers(),
                true,
                Zatoshis::const_from_u64(10_000)
            ),
            ShieldedPool::Ironwood
        );
    }

    #[test]
    fn select_change_pool_uses_a_pool_the_account_can_receive() {
        let orchard_out = |sapling_in: u64, orchard_out: u64| NetFlows {
            sapling_in: Zatoshis::const_from_u64(sapling_in),
            orchard_out: Zatoshis::const_from_u64(orchard_out),
            ..flows(0, 0, 0)
        };

        // A Sapling-only account that pays an Orchard recipient from Sapling notes gets
        // Sapling change, not Orchard change.
        assert_eq!(
            select_change_pool(
                &orchard_out(10_000, 5_000),
                ShieldedPool::Orchard,
                &receivers(true, false),
                false,
                Zatoshis::const_from_u64(4_000)
            ),
            ShieldedPool::Sapling
        );

        // An Orchard-only account that spends Sapling notes gets Orchard change before
        // Ironwood activation.
        assert_eq!(
            select_change_pool(
                &flows(0, 0, 10_000),
                ShieldedPool::Sapling,
                &receivers(false, true),
                false,
                Zatoshis::const_from_u64(5_000)
            ),
            ShieldedPool::Orchard
        );

        // After activation, that change cannot enter the Orchard pool, so it goes to the
        // Ironwood pool, which uses the same key.
        assert_eq!(
            select_change_pool(
                &flows(0, 0, 10_000),
                ShieldedPool::Sapling,
                &receivers(false, true),
                true,
                Zatoshis::const_from_u64(5_000)
            ),
            ShieldedPool::Ironwood
        );

        // For transparent flows, a fallback pool that the account cannot receive in is
        // replaced by one that it can receive in.
        let transparent_flows = NetFlows {
            t_in: Zatoshis::const_from_u64(10_000),
            ..flows(0, 0, 0)
        };
        assert_eq!(
            select_change_pool(
                &transparent_flows,
                ShieldedPool::Orchard,
                &receivers(true, false),
                true,
                Zatoshis::const_from_u64(5_000)
            ),
            ShieldedPool::Sapling
        );

        // An account that can receive in no shielded pool gets the pool that the flows
        // indicate. The caller rejects change that would go there.
        assert_eq!(
            select_change_pool(
                &orchard_out(10_000, 5_000),
                ShieldedPool::Sapling,
                &receivers(false, false),
                false,
                Zatoshis::const_from_u64(4_000)
            ),
            ShieldedPool::Orchard
        );
    }
}
