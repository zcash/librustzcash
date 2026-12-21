use rand_core::CryptoRng;
use sapling::{
    BatchValidator, Bundle,
    bundle::Authorized,
    circuit::{OutputVerifyingKey, SpendVerifyingKey},
};
use zcash_protocol::value::ZatBalance;

use super::ShieldedSighashes;

/// Verifies `bundle`, checking each Spend and the binding signature against the
/// digests in `sighashes`.
pub(super) fn verify_bundle(
    rng: impl CryptoRng,
    bundle: &Bundle<Authorized, ZatBalance>,
    spend_vk: &SpendVerifyingKey,
    output_vk: &OutputVerifyingKey,
    sighashes: ShieldedSighashes<'_>,
) -> Result<(), SaplingError> {
    let mut validator = BatchValidator::new();

    let valid = match sighashes {
        ShieldedSighashes::Shared(sighash) => validator.check_bundle(bundle.clone(), *sighash),
        ShieldedSighashes::PerItem { items, binding } => {
            validator.check_bundle_with_sighashes(bundle.clone(), items, *binding)
        }
    };
    if !valid {
        return Err(SaplingError::ConsensusRuleViolation);
    }

    if !validator.validate(spend_vk, output_vk, rng) {
        return Err(SaplingError::InvalidProofsOrSignatures);
    }

    Ok(())
}

#[derive(Debug)]
pub enum SaplingError {
    ConsensusRuleViolation,
    Extract(sapling::pczt::TxExtractorError),
    InvalidProofsOrSignatures,
}
