//! The forms of the shielded bundles of a transaction.
//!
//! The form of a bundle decides what the bundle has beyond the spends and the outputs that a
//! caller adds to a transaction builder. [`BundleForms`] holds the form of every shielded bundle.
//! The builders construct each bundle from it, and compute from it the numbers of spends, outputs
//! and actions that the fee depends on.

use orchard::ValuePool;
use sapling::builder::Padding;
use zcash_protocol::{consensus::BranchId, zip218::ShieldedCounts};

use crate::transaction::components::orchard::bundle_version_for_branch;

use super::BundlePadding;

/// The numbers of spends and of outputs that a caller requests in one shielded bundle. The dummies
/// that a builder adds do not count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct BundleContents {
    spends: usize,
    outputs: usize,
}

impl From<&sapling::builder::Builder> for BundleContents {
    /// Returns the numbers of spends and outputs that a caller added to the bundle builder.
    fn from(builder: &sapling::builder::Builder) -> Self {
        BundleContents {
            spends: builder.inputs().len(),
            outputs: builder.outputs().len(),
        }
    }
}

impl From<&orchard::builder::Builder> for BundleContents {
    /// Returns the numbers of spends and outputs that a caller added to the bundle builder. A
    /// change output counts as an output.
    fn from(builder: &orchard::builder::Builder) -> Self {
        BundleContents {
            spends: builder.spends().len(),
            // The sum does not overflow: the length of a slice of a type that is not zero-sized is
            // at most `isize::MAX`.
            outputs: builder.outputs().len() + builder.changes().len(),
        }
    }
}

/// The numbers of spends and of outputs that a caller requests in each shielded bundle of a
/// transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ShieldedContents {
    pub(super) sapling: BundleContents,
    pub(super) orchard: BundleContents,
    pub(super) ironwood: BundleContents,
}

/// The form of each shielded bundle of a transaction that is not a coinbase transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BundleForms {
    sapling: Padding,
    orchard: BundlePadding,
    ironwood: BundlePadding,
}

impl BundleForms {
    /// Constructs the forms from the padding of each bundle.
    pub(super) const fn new(
        sapling: Padding,
        orchard: BundlePadding,
        ironwood: BundlePadding,
    ) -> Self {
        BundleForms {
            sapling,
            orchard,
            ironwood,
        }
    }

    /// Returns the padding of the Orchard bundle.
    pub(super) const fn orchard(&self) -> BundlePadding {
        self.orchard
    }

    /// Returns the padding of the Ironwood bundle.
    pub(super) const fn ironwood(&self) -> BundlePadding {
        self.ironwood
    }

    /// Returns these forms with another padding of the Sapling bundle.
    pub(super) const fn with_sapling(self, sapling: Padding) -> Self {
        BundleForms { sapling, ..self }
    }

    /// Returns these forms, where the Orchard and the Ironwood bundles are required as stated.
    pub(super) const fn with_required_bundles(self, orchard: bool, ironwood: bool) -> Self {
        BundleForms {
            orchard: BundlePadding {
                bundle_required: orchard,
                ..self.orchard
            },
            ironwood: BundlePadding {
                bundle_required: ironwood,
                ..self.ironwood
            },
            ..self
        }
    }

    /// Returns the type of the Sapling bundle. A bundle of this type exists only if the caller
    /// requests a Sapling spend or output.
    pub(super) const fn sapling_bundle_type(&self) -> sapling::builder::BundleType {
        sapling::builder::BundleType::Transactional {
            bundle_required: false,
            padding: self.sapling,
        }
    }

    /// Returns the numbers of spends, outputs and actions of the shielded bundles of a
    /// transaction, dummies included.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `consensus_branch_id`: the consensus branch of the transaction.
    /// - `contents`: the numbers of spends and of outputs that the caller requests.
    ///
    /// Outputs: the counts, with no JoinSplits, or the reason why no bundle of these forms can
    /// have these contents. This is so for a pool that the consensus branch does not support, if
    /// the contents or the form of its bundle require the bundle.
    ///
    /// Side effects: None.
    pub(super) fn shielded_counts(
        &self,
        consensus_branch_id: BranchId,
        contents: &ShieldedContents,
    ) -> Result<ShieldedCounts, &'static str> {
        let num_actions = |pool, padding: BundlePadding, contents: BundleContents| {
            match bundle_version_for_branch(consensus_branch_id, pool) {
                Some(bundle_version) => padding.bundle_type().num_actions(
                    bundle_version.default_flags(),
                    contents.spends,
                    contents.outputs,
                ),
                None if !padding.bundle_required && contents == BundleContents::default() => Ok(0),
                None => Err("the consensus branch does not support the value pool"),
            }
        };
        let orchard_actions = num_actions(ValuePool::Orchard, self.orchard, contents.orchard)?;
        let ironwood_actions = num_actions(ValuePool::Ironwood, self.ironwood, contents.ironwood)?;

        let sapling_type = self.sapling_bundle_type();
        combined_counts(
            sapling_type,
            contents.sapling,
            orchard_actions,
            ironwood_actions,
        )
    }
}

/// Returns the numbers of outputs and actions of the shielded bundles of a coinbase transaction.
///
/// Preconditions: None.
///
/// Inputs:
/// - `contents`: the numbers of spends and of outputs that the caller requests.
///
/// Outputs: the counts, with no spends and no JoinSplits, or the reason why no coinbase
/// transaction can have these contents. A builder never pads a bundle of a coinbase transaction.
///
/// Side effects: None.
pub(super) fn coinbase_shielded_counts(
    contents: &ShieldedContents,
) -> Result<ShieldedCounts, &'static str> {
    let num_actions = |contents: BundleContents| {
        orchard::builder::BundleType::Coinbase.num_actions(
            orchard::bundle::Flags::SPENDS_DISABLED,
            contents.spends,
            contents.outputs,
        )
    };
    let orchard_actions = num_actions(contents.orchard)?;
    let ironwood_actions = num_actions(contents.ironwood)?;

    let sapling_type = sapling::builder::BundleType::Coinbase;
    combined_counts(
        sapling_type,
        contents.sapling,
        orchard_actions,
        ironwood_actions,
    )
}

/// Returns the counts of a transaction that has a Sapling bundle of the given type and contents, the
/// given numbers of actions, and no JoinSplits. Returns the reason if the type of the Sapling bundle
/// does not allow the contents.
fn combined_counts(
    sapling_type: sapling::builder::BundleType,
    sapling: BundleContents,
    orchard_actions: usize,
    ironwood_actions: usize,
) -> Result<ShieldedCounts, &'static str> {
    let BundleContents { spends, outputs } = sapling;
    let joinsplits = 0;
    Ok(ShieldedCounts::new(
        sapling_type.num_spends(spends, outputs)?,
        sapling_type.num_outputs(spends, outputs)?,
        orchard_actions,
        ironwood_actions,
        joinsplits,
    ))
}
