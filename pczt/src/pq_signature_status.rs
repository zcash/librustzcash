use alloc::vec::Vec;
use core::{error::Error, fmt};

use transparent::pczt::{PqSignatureStatus, SpendFinalizerError};
use zcash_primitives::transaction::sighash::SighashError;

use crate::{ExtractError, Pczt, PqDigestError, pq_signature_digests};

impl Pczt {
    /// Returns the [`PqSignatureStatus`] of each PQ transparent input, in PQ input order.
    ///
    /// A single-key body requires one signature. An input with fewer valid signatures
    /// than its body requires has an incomplete status. A PCZT with extractable effects
    /// and no PQ inputs returns an empty list.
    ///
    /// A PQ signature always signs with `SIGHASH_ALL`, so no sighash policy affects the
    /// status. The Spend Finalizer and the Signer apply their sighash policies when they
    /// run.
    ///
    /// Call this before spend finalization. Finalization clears the body, so querying a
    /// finalized PQ input reports a missing body.
    ///
    /// # Errors
    ///
    /// Returns [`PqSignatureStatusError::Extract`] if the signature context cannot be
    /// prepared, including when a body does not match its coin's commitment or a PCZT
    /// with PQ inputs has an invalid V7 shielded delta; or
    /// [`PqSignatureStatusError::Sighash`] if an input's digest cannot be computed.
    ///
    /// Returns [`PqSignatureStatusError::Input`] if an input's body is missing or
    /// unsupported, or if any stored signature for a key of the body fails verification,
    /// even after enough other keys have signed. Signatures by keys outside the body
    /// are ignored.
    pub fn pq_signature_status(&self) -> Result<Vec<PqSignatureStatus>, PqSignatureStatusError> {
        if !self.transparent.pq_inputs.is_empty() {
            self.validate_v7_shielded_deltas()
                .map_err(ExtractError::InvalidPczt)?;
        }
        let parsed = self.clone().into_parsed_effects()?;
        let inputs = parsed.transparent.pq_inputs();
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        // Every digest is computed before any input's status, so a digest error at one input
        // takes precedence over a status error at an earlier input. On effects-only data, a
        // PQ digest fails only when its index exceeds `u16::MAX`.
        let digests = pq_signature_digests(&parsed.global, parsed.tx_data, &parsed.transparent)
            .map_err(|error| match error {
                PqDigestError::Extract(error) => PqSignatureStatusError::Extract(error),
                PqDigestError::NotV7 => {
                    PqSignatureStatusError::Extract(ExtractError::UnsupportedTxVersion {
                        version: parsed.global.tx_version,
                        version_group_id: parsed.global.version_group_id,
                    })
                }
                PqDigestError::Sighash { index, error } => {
                    PqSignatureStatusError::Sighash { index, error }
                }
            })?;
        // `zip` stops at the shorter list, so a length mismatch would drop inputs silently.
        debug_assert_eq!(digests.len(), inputs.len());

        inputs
            .iter()
            .zip(&digests)
            .enumerate()
            .map(|(index, (input, digest))| {
                input
                    .signature_status(index, digest)
                    .map_err(|error| PqSignatureStatusError::Input { index, error })
            })
            .collect()
    }
}

/// Errors that can occur while determining the signature status of a PCZT's PQ inputs.
#[derive(Debug)]
#[non_exhaustive]
pub enum PqSignatureStatusError {
    /// The transaction's effects cannot be extracted or its digests cannot be prepared.
    Extract(ExtractError),
    /// An input's signature hash cannot be computed.
    Sighash {
        /// The index of the input among the PQ inputs.
        index: usize,
        /// The reason why the signature hash cannot be computed.
        error: SighashError,
    },
    /// A body is invalid or a stored signature for one of its keys fails verification.
    Input {
        /// The index of the input among the PQ inputs.
        index: usize,
        /// The body or signature error. An invalid signature also identifies the key.
        error: SpendFinalizerError,
    },
}

impl fmt::Display for PqSignatureStatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Extract(error) => {
                write!(f, "the PQ signature context cannot be prepared: {error}")
            }
            Self::Sighash { index, error } => {
                write!(
                    f,
                    "the signature hash of PQ input {index} cannot be computed: {error}"
                )
            }
            Self::Input { index, error } => {
                write!(
                    f,
                    "the signature status of PQ input {index} cannot be determined: {error}"
                )
            }
        }
    }
}

impl Error for PqSignatureStatusError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Extract(error) => Some(error),
            Self::Sighash { error, .. } => Some(error),
            Self::Input { error, .. } => Some(error),
        }
    }
}

impl From<ExtractError> for PqSignatureStatusError {
    fn from(error: ExtractError) -> Self {
        Self::Extract(error)
    }
}
