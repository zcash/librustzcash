//! The Verifier role (anyone can inspect).
//!
//! The Verifier lets any party inspect a PCZT without changing it.
//!
//! The [`Verifier`] has one method per pool. Each method parses the pool's bundle into
//! the protocol crate's PCZT bundle type. The method then passes the parsed bundle to a
//! closure that the caller supplies. The closure checks the parsed bundle with the
//! protocol crate's code.

use crate::{Pczt, validation::BranchPolicy};

#[cfg(feature = "orchard")]
mod orchard;
#[cfg(feature = "orchard")]
pub use orchard::OrchardError;

#[cfg(feature = "sapling")]
mod sapling;
#[cfg(feature = "sapling")]
pub use sapling::SaplingError;

#[cfg(feature = "transparent")]
mod transparent;
#[cfg(feature = "transparent")]
pub use transparent::TransparentError;

pub struct Verifier {
    pczt: Pczt,
    #[cfg_attr(not(feature = "orchard"), allow(dead_code))]
    branch_policy: BranchPolicy,
}

impl Verifier {
    /// Instantiates the Verifier role with the given PCZT.
    ///
    /// Returns an error for repeated transparent outpoints or invalid modification flags.
    pub fn new(pczt: Pczt) -> Result<Self, crate::ValidationError> {
        Self::with_branch_policy(pczt, BranchPolicy::RecognizedOnly)
    }

    /// Instantiates the Verifier role with the given PCZT, whether or not this build
    /// recognizes the consensus branch ID of the PCZT.
    ///
    /// The Verifier cannot know the rules of an unrecognized branch. It parses the bundles
    /// under the rules of the latest branch that this build recognizes, and those rules can
    /// be wrong for the branch of the PCZT.
    ///
    /// - Preconditions: None.
    /// - Inputs: `pczt` is the PCZT to inspect.
    /// - Outputs: the Verifier, or an error for repeated transparent outpoints or invalid
    ///   modification flags.
    /// - Side effects: None.
    #[cfg(zcash_unrecognized_consensus_branch = "allow")]
    pub fn new_allowing_unrecognized_branch(pczt: Pczt) -> Result<Self, crate::ValidationError> {
        Self::with_branch_policy(pczt, BranchPolicy::AllowUnrecognized)
    }

    fn with_branch_policy(
        pczt: Pczt,
        branch_policy: BranchPolicy,
    ) -> Result<Self, crate::ValidationError> {
        pczt.validate()?;
        Ok(Self {
            pczt,
            branch_policy,
        })
    }

    /// Finishes the Verifier role, returning the updated PCZT.
    pub fn finish(self) -> Pczt {
        self.pczt
    }
}
