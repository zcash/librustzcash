use alloc::vec::Vec;
use core::{error::Error, fmt};

use transparent::{
    pczt::SpendFinalizerError,
    sighash::{SighashPolicy, SighashType},
};
use zcash_primitives::transaction::sighash::{SighashError, V7SignatureContext};

use crate::{ExtractError, Pczt, PcztSighashData, precompute_sighash_data};

pub use transparent::pczt::PqSignatureStatus;

impl Pczt {
    /// Returns the [`PqSignatureStatus`] of each PQ transparent input, in PQ input order.
    ///
    /// A single-key body requires one signature. An input with fewer valid signatures
    /// than its body requires has an incomplete status. A PCZT with extractable effects
    /// and no PQ inputs returns an empty list, regardless of `sighash_policy`.
    ///
    /// Call this before spend finalization. Finalization clears the body, so querying a
    /// finalized PQ input reports a missing body.
    ///
    /// # Errors
    ///
    /// Returns [`PqSignatureStatusError::Extract`] if the signature context cannot be
    /// prepared, including when a body does not match its coin's commitment or a PCZT
    /// with PQ inputs has an invalid V7 shielded delta;
    /// [`PqSignatureStatusError::DisallowedSighashAll`] if there are PQ inputs and the
    /// policy does not permit their fixed `SIGHASH_ALL` type; or
    /// [`PqSignatureStatusError::Sighash`] if an input's digest cannot be computed.
    ///
    /// Returns [`PqSignatureStatusError::Input`] if an input's body is missing or
    /// unsupported, or if any stored signature for a key of the body fails verification,
    /// even after enough other keys have signed. Signatures by keys outside the body
    /// are ignored.
    pub fn pq_signature_status(
        &self,
        sighash_policy: SighashPolicy,
    ) -> Result<Vec<PqSignatureStatus>, PqSignatureStatusError> {
        if !self.transparent.pq_inputs.is_empty() {
            self.validate_v7_shielded_deltas()
                .map_err(ExtractError::InvalidPczt)?;
        }
        let parsed = self.clone().into_parsed_effects()?;
        let inputs = parsed.transparent.pq_inputs();
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        if !sighash_policy.permits(SighashType::ALL) {
            return Err(PqSignatureStatusError::DisallowedSighashAll);
        }
        let data = precompute_sighash_data(&parsed.global, parsed.tx_data, &parsed.transparent)?;
        let PcztSighashData::V7(data) = data else {
            return Err(ExtractError::UnsupportedTxVersion {
                version: parsed.global.tx_version,
                version_group_id: parsed.global.version_group_id,
            }
            .into());
        };

        inputs
            .iter()
            .enumerate()
            .map(|(index, input)| {
                let digest = data
                    .signature_hash(&V7SignatureContext::Pq { index })
                    .map_err(|error| PqSignatureStatusError::Sighash { index, error })?;
                input
                    .signature_status(index, digest.as_ref())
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
    /// The policy does not permit the fixed `SIGHASH_ALL` type of PQ inputs.
    DisallowedSighashAll,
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
            Self::DisallowedSighashAll => f.write_str("PQ signatures require SIGHASH_ALL"),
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
            Self::DisallowedSighashAll => None,
        }
    }
}

impl From<ExtractError> for PqSignatureStatusError {
    fn from(error: ExtractError) -> Self {
        Self::Extract(error)
    }
}
