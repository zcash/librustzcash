//! The consensus rules that a transaction has an input and an output.

use zcash_protocol::zip218::ShieldedCounts;

use crate::transaction::TxVersion;

use super::{ActionOutputs, BundleForms, Error};

/// The numbers of the parts of a transaction that count as an input, or of those that count as an
/// output. Padding counts too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SideCounts {
    /// The number of legacy and post-quantum transparent inputs or outputs.
    transparent: usize,
    /// The number of Sapling Spend descriptions or Output descriptions.
    sapling: usize,
    /// The number of Orchard Actions, or zero if the flag of this side is 0.
    orchard: usize,
    /// The number of Ironwood Actions, or zero if the flag of this side is 0.
    ironwood: usize,
}

impl SideCounts {
    /// Returns the numbers of inputs of a transaction that is not a coinbase transaction.
    ///
    /// Preconditions: `counts` are the counts of bundles that were built from a [`BundleForms`].
    /// Every form enables the spends of its bundle, so each Action counts.
    ///
    /// Inputs:
    /// - `transparent`: the number of transparent inputs.
    /// - `counts`: the numbers of spends, outputs and actions of the shielded bundles.
    ///
    /// Outputs: the numbers of inputs.
    ///
    /// Side effects: None.
    pub(super) fn inputs(transparent: usize, counts: &ShieldedCounts) -> Self {
        SideCounts {
            transparent,
            sapling: counts.sapling_spends(),
            orchard: counts.orchard_actions(),
            ironwood: counts.ironwood_actions(),
        }
    }

    /// Returns the numbers of outputs of a transaction that is not a coinbase transaction.
    ///
    /// Preconditions: `counts` are the counts of bundles of the forms `forms`.
    ///
    /// Inputs:
    /// - `transparent`: the number of transparent outputs.
    /// - `counts`: the numbers of spends, outputs and actions of the shielded bundles.
    /// - `forms`: the forms of the shielded bundles.
    ///
    /// Outputs: the numbers of outputs. An Action counts if the outputs of its bundle are enabled.
    ///
    /// Side effects: None.
    pub(super) fn outputs(
        transparent: usize,
        counts: &ShieldedCounts,
        forms: &BundleForms,
    ) -> Self {
        let enabled = |outputs, actions| match outputs {
            ActionOutputs::Enabled => actions,
            ActionOutputs::Disabled => 0,
        };
        SideCounts {
            transparent,
            sapling: counts.sapling_outputs(),
            orchard: enabled(forms.orchard().outputs(), counts.orchard_actions()),
            ironwood: enabled(forms.ironwood().outputs(), counts.ironwood_actions()),
        }
    }

    /// Returns whether the consensus rules for a transaction of this version accept these numbers on
    /// one side. This is so for every V7 transaction, to which another check applies.
    fn satisfies_rule_of(&self, version: TxVersion) -> bool {
        let has_transparent_or_sapling = self.transparent > 0 || self.sapling > 0;
        let has_orchard = self.orchard > 0;
        let has_ironwood = self.ironwood > 0;
        match version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => has_transparent_or_sapling,
            TxVersion::V5 => has_transparent_or_sapling || has_orchard,
            TxVersion::V6 => has_transparent_or_sapling || has_orchard || has_ironwood,
            TxVersion::V7 => true,
        }
    }
}

/// Refuses a transaction of a version before V7 that has no input or no output.
///
/// The consensus rules ([§ 7.1.2 Transaction Consensus Rules]) require of a transaction without
/// JoinSplit descriptions, for its inputs:
/// - before V5, a transparent input or a Sapling Spend description;
/// - in V5, one of these, or an Orchard Action with `enableSpends` 1;
/// - in V6, one of these, or an Ironwood Action with `enableSpends` 1.
///
/// They require the same for its outputs, with a transparent output, a Sapling Output description
/// and `enableOutputs`.
///
/// Preconditions: None.
///
/// Inputs:
/// - `version`: the version of the transaction.
/// - `inputs`: the numbers of inputs of the transaction.
/// - `outputs`: the numbers of outputs of the transaction.
///
/// Outputs: nothing, or the error for the rule of this version that the transaction breaks:
/// [`Error::NoInputs`], or [`Error::NoOutputs`] for a transaction that has an input. The function
/// accepts every V7 transaction, because [`TransactionData::check_v7_contextual_rules`] checks the
/// rules of this version.
///
/// Side effects: None.
///
/// [§ 7.1.2 Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
/// [`TransactionData::check_v7_contextual_rules`]: crate::transaction::TransactionData::check_v7_contextual_rules
pub(super) fn check_transaction_sides<FE, SE>(
    version: TxVersion,
    inputs: &SideCounts,
    outputs: &SideCounts,
) -> Result<(), Error<FE, SE>> {
    if !inputs.satisfies_rule_of(version) {
        Err(Error::NoInputs(version))
    } else if !outputs.satisfies_rule_of(version) {
        Err(Error::NoOutputs(version))
    } else {
        Ok(())
    }
}
