//! A single migration transfer, built and signed outside of a migration.

use rand_core::{CryptoRng, Rng};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    value::Zatoshis,
    zip315::TargetHeight,
};

use crate::{
    build::{BuildError, TransferChange, build_transfer_pczt_with_change},
    pools::{
        crossing::{Crossing, SourceNote, SourceSpendingKey},
        sealed::{INTERNAL, PoolOps, SpendableOps},
    },
};

/// Builds a transfer of the crossing `C` that spends `note`, moves `crossing_value` to the
/// destination pool, and returns the rest of the note, less the fee, to the source pool. Signs it
/// with `sk`, and leaves its anchors and its witness deferred.
///
/// # Errors
///
/// Returns an error if `ufvk` has no key in a pool of the crossing, if `note` does not cover
/// `crossing_value` and the fee, or if the transaction cannot be built or signed.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_transfer<C, P, R>(
    mut rng: R,
    params: &P,
    target_height: TargetHeight,
    expiry_height: BlockHeight,
    ufvk: &UnifiedFullViewingKey,
    sk: &SourceSpendingKey<C>,
    note: SourceNote<C>,
    crossing_value: Zatoshis,
) -> Result<pczt::Pczt, BuildError>
where
    C: Crossing,
    P: Parameters + Clone,
    R: Rng + CryptoRng,
{
    let no_key = || BuildError::Build("the account has no key in a pool of the crossing".into());
    let source_key = C::Source::viewing_key(INTERNAL, ufvk).ok_or_else(no_key)?;
    let destination_key = C::Destination::viewing_key(INTERNAL, ufvk).ok_or_else(no_key)?;
    let (pczt, _) = build_transfer_pczt_with_change::<C, _, _>(
        &mut rng,
        params,
        target_height,
        expiry_height,
        source_key,
        destination_key,
        note,
        crossing_value,
        None,
        TransferChange::ReturnToSource,
    )?;
    C::Source::sign(INTERNAL, rng, pczt, params.network_type(), sk)
}
