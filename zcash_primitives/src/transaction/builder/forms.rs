//! The forms of the shielded bundles of a transaction.
//!
//! The form of a bundle decides what the bundle has beyond the spends and the outputs that a
//! caller adds to a transaction builder. [`BundleForms`] holds the form of every shielded bundle.
//! The builders construct each bundle from it, and compute from it the numbers of spends, outputs
//! and actions that the fee depends on.

use core::fmt;

use orchard::{
    ValuePool,
    builder::BuildError,
    bundle::{BundleVersion, Flags},
};
use sapling::builder::Padding;
use zcash_protocol::{PoolType, ShieldedPool, consensus::BranchId, zip218::ShieldedCounts};

use crate::transaction::components::orchard::{FLAG_OUTPUTS_ENABLED, bundle_version_for_branch};

use super::BundlePadding;

/// Whether the actions of an Orchard or an Ironwood bundle can create notes: the value of the
/// `enableOutputs` flag of the bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionOutputs {
    /// The `enableOutputs` flag is 1.
    Enabled,
    /// The `enableOutputs` flag is 0. The output of every action in the bundle is a dummy, and a
    /// builder refuses an output that a caller adds to the bundle.
    Disabled,
}

/// The form of an Orchard or an Ironwood bundle.
///
/// The other flags of the bundle are not a part of the form: a builder gives the bundle the flags
/// of [`BundleVersion::default_flags`], and changes only `enableOutputs`.
///
/// From NU6.3, no transfer between addresses is possible in the Orchard pool. A spend and an output
/// that a caller adds to an Orchard bundle then have an action each, and the builder creates the
/// other half of each action. These halves are not padding, and no form can remove them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionBundleForm {
    padding: BundlePadding,
    outputs: ActionOutputs,
}

impl ActionBundleForm {
    /// The form of a bundle from [`Builder::new`] with [`BundlePadding::DEFAULT`]. Outputs are
    /// enabled.
    ///
    /// [`Builder::new`]: super::Builder::new
    pub const DEFAULT: Self = Self::new(BundlePadding::DEFAULT, ActionOutputs::Enabled);

    /// The form of a bundle with [`BundlePadding::UNPADDED`]. Outputs are enabled.
    ///
    /// The number of actions is public, and bounds the numbers of spends and outputs of the caller. See
    /// [`BundleForms::UNPADDED`].
    pub const UNPADDED: Self = Self::new(BundlePadding::UNPADDED, ActionOutputs::Enabled);

    /// Constructs the form from the padding of the bundle, and from whether its outputs are
    /// enabled.
    pub const fn new(padding: BundlePadding, outputs: ActionOutputs) -> Self {
        ActionBundleForm { padding, outputs }
    }

    /// Returns the padding of the bundle.
    pub const fn padding(&self) -> BundlePadding {
        self.padding
    }

    /// Returns whether the outputs of the bundle are enabled.
    pub const fn outputs(&self) -> ActionOutputs {
        self.outputs
    }

    /// Returns the flags of a bundle of this form.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `bundle_version`: the value pool and the protocol version of the bundle.
    ///
    /// Outputs: the default flags of `bundle_version`, with `enableOutputs` 0 if the outputs are
    /// disabled. Returns [`BuildError::UnrepresentableFlags`] if these flags have no encoding under
    /// `bundle_version`. Every version that this crate uses has an encoding for them.
    ///
    /// Side effects: None.
    pub(super) fn flags(&self, bundle_version: BundleVersion) -> Result<Flags, BuildError> {
        let default_flags = bundle_version.default_flags();
        match self.outputs {
            ActionOutputs::Enabled => Ok(default_flags),
            ActionOutputs::Disabled => default_flags
                .to_byte(bundle_version)
                .and_then(|byte| Flags::from_byte(byte & !FLAG_OUTPUTS_ENABLED, bundle_version))
                .ok_or(BuildError::UnrepresentableFlags),
        }
    }
}

/// The form of each shielded bundle of a transaction that is not a coinbase transaction.
///
/// A builder that a caller constructs with [`Builder::new_with_forms`] or
/// [`DeferredPcztBuilder::new_with_forms`] gives each bundle exactly this form.
///
/// - The form of a Sapling bundle is a [`Padding`]: the minimum numbers of spends and of outputs of
///   a bundle that is not empty. A bundle has no Output description if the minimum number of
///   outputs is 0 and the caller adds no output. Padding alone creates no Sapling bundle.
/// - The form of an Orchard or an Ironwood bundle is an [`ActionBundleForm`].
///
/// [`Builder::new_with_forms`]: super::Builder::new_with_forms
/// [`DeferredPcztBuilder::new_with_forms`]: super::DeferredPcztBuilder::new_with_forms
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleForms {
    sapling: Padding,
    orchard: ActionBundleForm,
    ironwood: ActionBundleForm,
}

impl BundleForms {
    /// The forms of the bundles from [`Builder::new`] with [`BundlePadding::DEFAULT`] for both the
    /// Orchard and the Ironwood bundle.
    ///
    /// [`Builder::new`]: super::Builder::new
    pub const DEFAULT: Self = Self::new(
        Padding::DEFAULT,
        ActionBundleForm::DEFAULT,
        ActionBundleForm::DEFAULT,
    );

    /// The forms without padding. A builder with these forms adds no dummy to a Sapling bundle, and
    /// pads an Orchard or an Ironwood bundle to no more than the one action that a bundle must have.
    ///
    /// # Privacy
    ///
    /// The numbers of Sapling spends, Sapling outputs and actions are public. Without padding, they
    /// reveal information about the numbers of notes that the transaction spends and creates. For an
    /// Orchard or an Ironwood bundle, several pairs of these numbers can give the same number of
    /// actions:
    /// - the numbers of Sapling spends and outputs are exact;
    /// - the number of Ironwood actions is the greater of the numbers of spends and outputs;
    /// - the number of Orchard actions is the same before NU6.3, and the sum of the two numbers
    ///   from NU6.3.
    ///
    /// Use these forms only if the numbers are already public, or if they are the same for every
    /// transaction of their kind.
    pub const UNPADDED: Self = Self::new(
        Padding::new(0, 0),
        ActionBundleForm::UNPADDED,
        ActionBundleForm::UNPADDED,
    );

    /// Constructs the forms from the form of each bundle.
    pub const fn new(
        sapling: Padding,
        orchard: ActionBundleForm,
        ironwood: ActionBundleForm,
    ) -> Self {
        BundleForms {
            sapling,
            orchard,
            ironwood,
        }
    }

    /// Returns the form of the Sapling bundle.
    pub const fn sapling(&self) -> Padding {
        self.sapling
    }

    /// Returns the form of the Orchard bundle.
    pub const fn orchard(&self) -> ActionBundleForm {
        self.orchard
    }

    /// Returns the form of the Ironwood bundle.
    pub const fn ironwood(&self) -> ActionBundleForm {
        self.ironwood
    }

    /// Returns these forms with another form of the Sapling bundle.
    pub(super) const fn with_sapling(self, sapling: Padding) -> Self {
        BundleForms { sapling, ..self }
    }

    /// Returns these forms, where the Orchard and the Ironwood bundles are required as stated.
    pub(super) const fn with_required_bundles(self, orchard: bool, ironwood: bool) -> Self {
        const fn with_required(form: ActionBundleForm, bundle_required: bool) -> ActionBundleForm {
            let padding = BundlePadding {
                bundle_required,
                ..form.padding
            };
            ActionBundleForm { padding, ..form }
        }
        BundleForms {
            orchard: with_required(self.orchard, orchard),
            ironwood: with_required(self.ironwood, ironwood),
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
    /// These are the numbers of the bundles that a transaction builder with these forms builds. A
    /// caller can therefore compute the fee of a transaction before it constructs a builder.
    ///
    /// Preconditions: In each value pool in which the transaction has spends, outputs or a required
    /// bundle, the version of the transaction has a bundle, and the consensus rules allow a bundle at
    /// the target height. The function checks neither. In particular, the Orchard pool is disabled on
    /// the public networks at some heights before NU6.2, and a consensus branch does not identify
    /// these heights. [`PoolClosures::at_height`] does.
    ///
    /// Inputs:
    /// - `consensus_branch_id`: the consensus branch of the transaction.
    /// - `contents`: the numbers of spends and of outputs that the caller requests.
    ///
    /// Outputs: the counts, with no JoinSplits. Returns [`UnsatisfiableForm`] if no bundle of its
    /// form can have the contents:
    /// - the contents have an output in an Orchard or an Ironwood bundle whose outputs are disabled;
    /// - the contents or the form require an Orchard or an Ironwood bundle, and the consensus branch
    ///   does not support the value pool;
    /// - a number of actions overflows.
    ///
    /// Side effects: None.
    ///
    /// [`PoolClosures::at_height`]: zcash_protocol::consensus::PoolClosures::at_height
    pub fn shielded_counts(
        &self,
        consensus_branch_id: BranchId,
        contents: &ShieldedContents,
    ) -> Result<ShieldedCounts, UnsatisfiableForm> {
        let num_actions = |pool, form: ActionBundleForm, contents: BundleContents| {
            let padding = form.padding;
            match bundle_version_for_branch(consensus_branch_id, pool) {
                Some(bundle_version) => {
                    let flags = form
                        .flags(bundle_version)
                        .map_err(|_| "the flags of the bundle have no encoding")?;
                    padding
                        .bundle_type()
                        .num_actions(flags, contents.spends, contents.outputs)
                }
                None if !padding.bundle_required && contents.is_empty() => Ok(0),
                None => Err("the consensus branch does not support the value pool"),
            }
        };
        let orchard_actions = num_actions(ValuePool::Orchard, self.orchard, contents.orchard)
            .map_err(UnsatisfiableForm::in_pool(ShieldedPool::Orchard))?;
        let ironwood_actions = num_actions(ValuePool::Ironwood, self.ironwood, contents.ironwood)
            .map_err(UnsatisfiableForm::in_pool(ShieldedPool::Ironwood))?;

        let sapling_type = self.sapling_bundle_type();
        combined_counts(
            sapling_type,
            contents.sapling,
            orchard_actions,
            ironwood_actions,
        )
    }
}

/// The numbers of spends and of outputs that a caller requests in one shielded bundle. The dummies
/// that a builder adds do not count. The default is a bundle without spends and outputs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BundleContents {
    spends: usize,
    outputs: usize,
}

impl BundleContents {
    /// Constructs the contents from the number of spends and the number of outputs. In an Orchard or
    /// an Ironwood bundle, a change output counts as an output.
    pub const fn new(spends: usize, outputs: usize) -> Self {
        BundleContents { spends, outputs }
    }

    /// Returns the number of spends.
    pub const fn spends(&self) -> usize {
        self.spends
    }

    /// Returns the number of outputs.
    pub const fn outputs(&self) -> usize {
        self.outputs
    }

    /// Returns whether there is neither a spend nor an output.
    const fn is_empty(&self) -> bool {
        self.spends == 0 && self.outputs == 0
    }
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
///
/// Start from [`ShieldedContents::EMPTY`], and set the contents of each bundle with the method that
/// names its value pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShieldedContents {
    sapling: BundleContents,
    orchard: BundleContents,
    ironwood: BundleContents,
}

impl ShieldedContents {
    /// The contents of a transaction without shielded spends and outputs. This is the default.
    pub const EMPTY: Self = ShieldedContents {
        sapling: BundleContents::new(0, 0),
        orchard: BundleContents::new(0, 0),
        ironwood: BundleContents::new(0, 0),
    };

    /// Returns these contents with other contents of the Sapling bundle.
    pub const fn with_sapling(self, sapling: BundleContents) -> Self {
        ShieldedContents { sapling, ..self }
    }

    /// Returns these contents with other contents of the Orchard bundle.
    pub const fn with_orchard(self, orchard: BundleContents) -> Self {
        ShieldedContents { orchard, ..self }
    }

    /// Returns these contents with other contents of the Ironwood bundle.
    pub const fn with_ironwood(self, ironwood: BundleContents) -> Self {
        ShieldedContents { ironwood, ..self }
    }

    /// Returns the contents of the Sapling bundle.
    pub const fn sapling(&self) -> BundleContents {
        self.sapling
    }

    /// Returns the contents of the Orchard bundle.
    pub const fn orchard(&self) -> BundleContents {
        self.orchard
    }

    /// Returns the contents of the Ironwood bundle.
    pub const fn ironwood(&self) -> BundleContents {
        self.ironwood
    }
}

/// The error of [`BundleForms::shielded_counts`]: the shielded bundle of one value pool cannot have
/// the contents that a caller requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsatisfiableForm {
    pool: ShieldedPool,
    reason: &'static str,
}

impl UnsatisfiableForm {
    /// Returns a function that adds the value pool of the bundle to a reason.
    fn in_pool(pool: ShieldedPool) -> impl Fn(&'static str) -> Self {
        move |reason| UnsatisfiableForm { pool, reason }
    }

    /// Returns the value pool of the bundle.
    pub const fn pool(&self) -> ShieldedPool {
        self.pool
    }

    /// Returns a description of the reason.
    pub(super) const fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for UnsatisfiableForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "The {} bundle cannot have the requested contents: {}",
            PoolType::Shielded(self.pool),
            self.reason
        )
    }
}

impl core::error::Error for UnsatisfiableForm {}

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
) -> Result<ShieldedCounts, UnsatisfiableForm> {
    let num_actions = |contents: BundleContents| {
        orchard::builder::BundleType::Coinbase.num_actions(
            Flags::SPENDS_DISABLED,
            contents.spends,
            contents.outputs,
        )
    };
    let orchard_actions =
        num_actions(contents.orchard).map_err(UnsatisfiableForm::in_pool(ShieldedPool::Orchard))?;
    let ironwood_actions = num_actions(contents.ironwood)
        .map_err(UnsatisfiableForm::in_pool(ShieldedPool::Ironwood))?;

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
) -> Result<ShieldedCounts, UnsatisfiableForm> {
    let BundleContents { spends, outputs } = sapling;
    let in_sapling = UnsatisfiableForm::in_pool(ShieldedPool::Sapling);
    let joinsplits = 0;
    Ok(ShieldedCounts::new(
        sapling_type
            .num_spends(spends, outputs)
            .map_err(&in_sapling)?,
        sapling_type
            .num_outputs(spends, outputs)
            .map_err(&in_sapling)?,
        orchard_actions,
        ironwood_actions,
        joinsplits,
    ))
}
