//! The shielded action limits of [ZIP 218].
//!
//! At a height where NU7 is active, every block satisfies a limit for each shielded pool and a
//! limit on its total shielded cost. A transaction that alone exceeds one of these limits can
//! be included in no such block, and [ZIP 218] specifies that a wallet SHOULD NOT create one.
//! [`ShieldedCounts::check_transaction_limits`] checks one transaction against the limits.
//!
//! [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits

use core::fmt;

use crate::consensus::{BlockHeight, NetworkUpgrade, Parameters};

/// The largest total shielded cost of a block (the [ZIP 218] constant `GlobalShieldedBudget`).
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
pub const GLOBAL_SHIELDED_BUDGET: usize = 330;

/// The largest number of Orchard actions in a block, and also the largest number of Ironwood
/// actions in a block (the [ZIP 218] constant `OrchardProtocolBlockActionLimit`).
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
pub const ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT: usize = 330;

/// The largest total number of Sapling spends and Sapling outputs in a block (the [ZIP 218]
/// constant `SaplingBlockIOLimit`).
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
pub const SAPLING_BLOCK_IO_LIMIT: usize = 300;

/// The largest number of Sprout JoinSplits in a block (the [ZIP 218] constant
/// `SproutBlockJoinSplitLimit`).
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
pub const SPROUT_BLOCK_JOINSPLIT_LIMIT: usize = 0;

/// The shielded cost of one Sprout JoinSplit: each JoinSplit produces two shielded outputs.
const JOINSPLIT_SHIELDED_COST: usize = 2;

/// Returns whether the [ZIP 218] shielded action limits apply to a block at `height`: whether
/// NU7 is active at that height.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
pub fn action_limits_apply<P: Parameters>(params: &P, height: BlockHeight) -> bool {
    params.is_nu_active(NetworkUpgrade::Nu7, height)
}

/// The counts of the shielded components of one transaction, as [ZIP 218] counts them.
///
/// Each count is the value of the corresponding transaction field: `nSpendsSapling`,
/// `nOutputsSapling`, `nActionsOrchard`, `nActionsIronwood` and `nJoinSplit`. A field counts
/// the padding and dummy spends, outputs and actions that a transaction builder adds. A count is
/// zero for a transaction version that does not have the field.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShieldedCounts {
    sapling_spends: usize,
    sapling_outputs: usize,
    orchard_actions: usize,
    ironwood_actions: usize,
    joinsplits: usize,
}

impl ShieldedCounts {
    /// Constructs the counts of a transaction from the values of its fields.
    pub const fn new(
        sapling_spends: usize,
        sapling_outputs: usize,
        orchard_actions: usize,
        ironwood_actions: usize,
        joinsplits: usize,
    ) -> Self {
        ShieldedCounts {
            sapling_spends,
            sapling_outputs,
            orchard_actions,
            ironwood_actions,
            joinsplits,
        }
    }

    /// Returns the number of Sapling spends (`nSpendsSapling`).
    pub fn sapling_spends(&self) -> usize {
        self.sapling_spends
    }

    /// Returns the number of Sapling outputs (`nOutputsSapling`).
    pub fn sapling_outputs(&self) -> usize {
        self.sapling_outputs
    }

    /// Returns the number of Orchard actions (`nActionsOrchard`).
    pub fn orchard_actions(&self) -> usize {
        self.orchard_actions
    }

    /// Returns the number of Ironwood actions (`nActionsIronwood`).
    pub fn ironwood_actions(&self) -> usize {
        self.ironwood_actions
    }

    /// Returns the number of Sprout JoinSplits (`nJoinSplit`).
    pub fn joinsplits(&self) -> usize {
        self.joinsplits
    }

    /// Returns the total number of Sapling spends and Sapling outputs.
    pub fn sapling_spends_and_outputs(&self) -> usize {
        self.sapling_spends.saturating_add(self.sapling_outputs)
    }

    /// Returns the shielded cost that [ZIP 218] defines: one unit for each Orchard action, each
    /// Ironwood action, each Sapling spend and each Sapling output, and two units for each Sprout
    /// JoinSplit.
    ///
    /// The sum saturates at `usize::MAX`, which exceeds [`GLOBAL_SHIELDED_BUDGET`].
    ///
    /// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
    pub fn shielded_cost(&self) -> usize {
        self.orchard_actions
            .saturating_add(self.ironwood_actions)
            .saturating_add(self.sapling_spends_and_outputs())
            .saturating_add(self.joinsplits.saturating_mul(JOINSPLIT_SHIELDED_COST))
    }

    /// Checks these counts against each [ZIP 218] limit, as the counts of a single transaction.
    ///
    /// Returns the first limit, in the order of [`ShieldedLimit`], that the counts exceed.
    ///
    /// [ZIP 218]: https://zips.z.cash/zip-0218#transactions-exceeding-a-block-limit
    pub fn check_transaction_limits(&self) -> Result<(), ShieldedLimitExceeded> {
        [
            ShieldedLimit::OrchardActions,
            ShieldedLimit::IronwoodActions,
            ShieldedLimit::SaplingSpendsAndOutputs,
            ShieldedLimit::SproutJoinSplits,
            ShieldedLimit::GlobalShieldedBudget,
        ]
        .into_iter()
        .find(|limit| limit.count(self) > limit.bound())
        .map_or(Ok(()), |limit| {
            Err(ShieldedLimitExceeded {
                limit,
                counts: *self,
            })
        })
    }
}

/// One of the [ZIP 218] shielded action limits.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShieldedLimit {
    /// At most [`ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT`] Orchard actions.
    OrchardActions,
    /// At most [`ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT`] Ironwood actions.
    IronwoodActions,
    /// At most [`SAPLING_BLOCK_IO_LIMIT`] Sapling spends and outputs in total.
    SaplingSpendsAndOutputs,
    /// At most [`SPROUT_BLOCK_JOINSPLIT_LIMIT`] Sprout JoinSplits.
    SproutJoinSplits,
    /// A shielded cost of at most [`GLOBAL_SHIELDED_BUDGET`]; see
    /// [`ShieldedCounts::shielded_cost`].
    GlobalShieldedBudget,
}

impl ShieldedLimit {
    /// Returns the largest value of the counted quantity that this limit permits.
    pub fn bound(&self) -> usize {
        match self {
            ShieldedLimit::OrchardActions | ShieldedLimit::IronwoodActions => {
                ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT
            }
            ShieldedLimit::SaplingSpendsAndOutputs => SAPLING_BLOCK_IO_LIMIT,
            ShieldedLimit::SproutJoinSplits => SPROUT_BLOCK_JOINSPLIT_LIMIT,
            ShieldedLimit::GlobalShieldedBudget => GLOBAL_SHIELDED_BUDGET,
        }
    }

    /// Returns the quantity of `counts` that this limit bounds.
    pub fn count(&self, counts: &ShieldedCounts) -> usize {
        match self {
            ShieldedLimit::OrchardActions => counts.orchard_actions(),
            ShieldedLimit::IronwoodActions => counts.ironwood_actions(),
            ShieldedLimit::SaplingSpendsAndOutputs => counts.sapling_spends_and_outputs(),
            ShieldedLimit::SproutJoinSplits => counts.joinsplits(),
            ShieldedLimit::GlobalShieldedBudget => counts.shielded_cost(),
        }
    }
}

impl fmt::Display for ShieldedLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShieldedLimit::OrchardActions => f.write_str("the Orchard action limit"),
            ShieldedLimit::IronwoodActions => f.write_str("the Ironwood action limit"),
            ShieldedLimit::SaplingSpendsAndOutputs => {
                f.write_str("the limit on Sapling spends and outputs")
            }
            ShieldedLimit::SproutJoinSplits => f.write_str("the Sprout JoinSplit limit"),
            ShieldedLimit::GlobalShieldedBudget => f.write_str("the global shielded budget"),
        }
    }
}

/// The error that [`ShieldedCounts::check_transaction_limits`] returns: a transaction exceeds a
/// [ZIP 218] limit.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#transactions-exceeding-a-block-limit
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShieldedLimitExceeded {
    limit: ShieldedLimit,
    counts: ShieldedCounts,
}

impl ShieldedLimitExceeded {
    /// Returns the limit that the transaction exceeds.
    pub fn limit(&self) -> ShieldedLimit {
        self.limit
    }

    /// Returns the counts of the transaction.
    pub fn counts(&self) -> ShieldedCounts {
        self.counts
    }
}

impl fmt::Display for ShieldedLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let counts = &self.counts;
        write!(
            f,
            "The transaction exceeds {}: the count is {}, and the limit is {}. The transaction has {} Orchard actions, {} Ironwood actions, {} Sapling spends, {} Sapling outputs and {} Sprout JoinSplits, a shielded cost of {}. Split the payment into several smaller transactions.",
            self.limit,
            self.limit.count(counts),
            self.limit.bound(),
            counts.orchard_actions(),
            counts.ironwood_actions(),
            counts.sapling_spends(),
            counts.sapling_outputs(),
            counts.joinsplits(),
            counts.shielded_cost(),
        )
    }
}

impl core::error::Error for ShieldedLimitExceeded {}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        GLOBAL_SHIELDED_BUDGET, ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT, SAPLING_BLOCK_IO_LIMIT,
        SPROUT_BLOCK_JOINSPLIT_LIMIT, ShieldedCounts, ShieldedLimit,
    };

    /// The largest count that a generated field takes: past every limit.
    const MAX_GENERATED_COUNT: usize = 2 * GLOBAL_SHIELDED_BUDGET;

    fn arb_shielded_counts() -> impl Strategy<Value = ShieldedCounts> {
        (
            0..=MAX_GENERATED_COUNT,
            0..=MAX_GENERATED_COUNT,
            0..=MAX_GENERATED_COUNT,
            0..=MAX_GENERATED_COUNT,
            0..=MAX_GENERATED_COUNT,
        )
            .prop_map(|(ss, so, oa, ia, js)| ShieldedCounts::new(ss, so, oa, ia, js))
    }

    proptest! {
        // The expected value restates each ZIP 218 rule as the ZIP writes it, including the
        // JoinSplit limit of zero.
        #[allow(clippy::absurd_extreme_comparisons)]
        #[test]
        fn counts_pass_exactly_when_every_limit_holds(counts in arb_shielded_counts()) {
            let exp_within_limits = counts.orchard_actions() <= ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT
                && counts.ironwood_actions() <= ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT
                && counts.sapling_spends() + counts.sapling_outputs() <= SAPLING_BLOCK_IO_LIMIT
                && counts.joinsplits() <= SPROUT_BLOCK_JOINSPLIT_LIMIT
                && counts.orchard_actions()
                    + counts.ironwood_actions()
                    + counts.sapling_spends()
                    + counts.sapling_outputs()
                    + 2 * counts.joinsplits()
                    <= GLOBAL_SHIELDED_BUDGET;

            let result = counts.check_transaction_limits();

            prop_assert_eq!(result.is_ok(), exp_within_limits);
            if let Err(exceeded) = result {
                prop_assert!(exceeded.limit().count(&counts) > exceeded.limit().bound());
                prop_assert_eq!(exceeded.counts(), counts);
            }
        }
    }

    /// The ZIP 218 example: 200 Orchard actions and 200 Ironwood actions satisfy both per-pool
    /// limits, but exceed the global shielded budget.
    #[test]
    fn zip218_example_exceeds_only_the_global_budget() {
        const EXAMPLE_ACTIONS_PER_POOL: usize = 200;
        let counts =
            ShieldedCounts::new(0, 0, EXAMPLE_ACTIONS_PER_POOL, EXAMPLE_ACTIONS_PER_POOL, 0);

        let exceeded = counts.check_transaction_limits().unwrap_err();

        assert_eq!(exceeded.limit(), ShieldedLimit::GlobalShieldedBudget);
    }

    /// A transaction at every per-pool bound and at the global budget passes; one more action
    /// fails.
    #[test]
    fn the_global_budget_is_inclusive() {
        let at_budget = ShieldedCounts::new(0, 0, GLOBAL_SHIELDED_BUDGET, 0, 0);
        let over_budget = ShieldedCounts::new(1, 0, GLOBAL_SHIELDED_BUDGET, 0, 0);

        let at_budget_result = at_budget.check_transaction_limits();
        let over_budget_result = over_budget.check_transaction_limits();

        assert_eq!(at_budget_result, Ok(()));
        assert_eq!(
            over_budget_result.map_err(|e| e.limit()),
            Err(ShieldedLimit::GlobalShieldedBudget)
        );
    }
}
