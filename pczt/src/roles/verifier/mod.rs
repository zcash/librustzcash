//! The Verifier role (anyone can inspect).
//!
//! The Verifier lets any party inspect a PCZT without changing it.
//!
//! The [`Verifier`] has one method per pool. Each method parses the pool's bundle into
//! the protocol crate's PCZT bundle type. The method then passes the parsed bundle to a
//! closure that the caller supplies. The closure checks the parsed bundle with the
//! protocol crate's code.

use crate::Pczt;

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
}

impl Verifier {
    /// Instantiates the Verifier role with the given PCZT.
    ///
    /// Returns an error for repeated transparent outpoints or invalid modification flags.
    pub fn new(pczt: Pczt) -> Result<Self, crate::ValidationError> {
        pczt.validate()?;
        Ok(Self { pczt })
    }

    /// Finishes the Verifier role, returning the updated PCZT.
    pub fn finish(self) -> Pczt {
        self.pczt
    }
}
