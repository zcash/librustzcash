use core::{convert::Infallible, iter};

use transparent::bundle::Authorization;

use crate::transaction::{
    bytes::{
        CheckedShieldedBundle, OrchardSignatureBytes, SaplingSignatureBytes, SighashInfo,
        TransparentInputAuthBytes, TransparentInputEffectingBytes, V7OrchardBundleBytes,
        V7SaplingBundleBytes,
    },
    parts::{
        Absent, ByteIronwood, ByteOrchard, ByteSapling, ByteTransparent, OrchardWire, SaplingWire,
        Transparent, TransparentInputEffects, TransparentWire, V7ByteIronwoodEffects,
        V7ByteOrchardEffects, V7ByteSaplingEffects, V7ByteTransparentEffects, V7ShieldedEffects,
    },
    zip248::V7DigestError,
};

#[cfg(feature = "sapling")]
use crate::transaction::parts::Sapling;
#[cfg(feature = "orchard")]
use crate::transaction::parts::{Ironwood, Orchard};
#[cfg(any(feature = "sapling", feature = "orchard"))]
use zcash_protocol::value::ZatBalance;

/// A V7 input's effecting fields and its explicit signature-hash declaration, if present.
pub type V7SigningInput<'a> = (TransparentInputEffectingBytes, Option<&'a SighashInfo>);

/// V7 signature-hash declarations for the canonical transparent input lists.
///
/// Each iterator has exactly one entry per corresponding input exposed by
/// [`TransparentInputEffects`]. `None` declares variant 0. Defaults declare
/// variant 0 for every input without requiring stored authorization.
pub trait V7TransparentSigningPart: TransparentInputEffects {
    /// Returns one declaration per legacy input, in legacy input order.
    ///
    /// Returns an error if the stored bundle is not in V7 format, including
    /// when its input lists are empty.
    fn v7_legacy_signing_info(
        bundle: &Self::Bundle,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        Ok(iter::repeat_n(
            None,
            Self::legacy_input_effects(bundle).len(),
        ))
    }

    /// Returns one declaration per PQ input, in PQ input order.
    ///
    /// Returns an error if the stored bundle is not in V7 format, including
    /// when its input lists are empty.
    fn v7_pq_signing_info(
        bundle: &Self::Bundle,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        Ok(iter::repeat_n(None, Self::pq_input_effects(bundle).len()))
    }
}

/// A shielded representation that exposes V7 signing targets and declarations.
pub trait V7ShieldedSigningPart<B> {
    /// Returns one entry per Sapling Spend or Orchard-protocol action, in wire order.
    ///
    /// An absent declaration uses variant 0. Returns an error for non-V7 effects.
    fn v7_spend_signing_info(
        bundle: &B,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError>;

    /// Returns the explicit declaration for the binding signature, if any.
    fn v7_binding_signing_info(bundle: &B) -> Option<&SighashInfo>;
}

impl V7TransparentSigningPart for Absent {}

impl<A: Authorization> V7TransparentSigningPart for Transparent<A> {}

pub(super) fn signing_info(
    auth: Option<&[TransparentInputAuthBytes]>,
    input_count: usize,
) -> impl ExactSizeIterator<Item = Option<&SighashInfo>> {
    (0..auth.map_or(input_count, |auth| auth.len()))
        .map(move |i| auth.map(|auth| auth[i].sighash_info()))
}

impl V7TransparentSigningPart for ByteTransparent {
    fn v7_legacy_signing_info(
        bundle: &Self::Bundle,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        let TransparentWire::V7(wire) = bundle.wire() else {
            return Err(V7DigestError::EffectsVersionMismatch);
        };
        Ok(signing_info(
            wire.auth().map(|auth| auth.inputs()),
            Self::legacy_input_effects(bundle).len(),
        ))
    }

    fn v7_pq_signing_info(
        bundle: &Self::Bundle,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        let TransparentWire::V7(wire) = bundle.wire() else {
            return Err(V7DigestError::EffectsVersionMismatch);
        };
        Ok(signing_info(
            wire.auth().map(|auth| auth.pq_inputs()),
            Self::pq_input_effects(bundle).len(),
        ))
    }
}

impl V7TransparentSigningPart for V7ByteTransparentEffects {}

impl V7ShieldedSigningPart<Infallible> for Absent {
    fn v7_spend_signing_info(
        _: &Infallible,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        Ok(iter::empty())
    }

    fn v7_binding_signing_info(bundle: &Infallible) -> Option<&SighashInfo> {
        match *bundle {}
    }
}

#[cfg(feature = "sapling")]
impl<A: sapling::bundle::Authorization> V7ShieldedSigningPart<sapling::Bundle<A, ZatBalance>>
    for Sapling<A>
{
    fn v7_spend_signing_info(
        bundle: &sapling::Bundle<A, ZatBalance>,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        Ok(iter::repeat_n(None, bundle.shielded_spends().len()))
    }

    fn v7_binding_signing_info(_: &sapling::Bundle<A, ZatBalance>) -> Option<&SighashInfo> {
        None
    }
}

#[cfg(feature = "orchard")]
macro_rules! impl_orchard_signing_info {
    ($slot:ident) => {
        impl<A: orchard::bundle::Authorization>
            V7ShieldedSigningPart<orchard::Bundle<A, ZatBalance>> for $slot<A>
        {
            fn v7_spend_signing_info(
                bundle: &orchard::Bundle<A, ZatBalance>,
            ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
                Ok(iter::repeat_n(None, bundle.actions().len()))
            }

            fn v7_binding_signing_info(_: &orchard::Bundle<A, ZatBalance>) -> Option<&SighashInfo> {
                None
            }
        }
    };
}

#[cfg(feature = "orchard")]
impl_orchard_signing_info!(Orchard);
#[cfg(feature = "orchard")]
impl_orchard_signing_info!(Ironwood);

macro_rules! impl_byte_shielded_signing_info {
    ($slot:ident, $wire:ident, $signature:ident) => {
        impl V7ShieldedSigningPart<CheckedShieldedBundle<$wire>> for $slot {
            fn v7_spend_signing_info(
                bundle: &CheckedShieldedBundle<$wire>,
            ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
                let $wire::V7(_, auth) = bundle.wire() else {
                    return Err(V7DigestError::EffectsVersionMismatch);
                };
                Ok(auth
                    .spend_auth_sigs()
                    .iter()
                    .map(|sig| Some(sig.sighash_info())))
            }

            fn v7_binding_signing_info(
                bundle: &CheckedShieldedBundle<$wire>,
            ) -> Option<&SighashInfo> {
                match bundle.wire() {
                    $wire::V7(_, auth) => auth.binding_sig().map($signature::sighash_info),
                    _ => None,
                }
            }
        }
    };
}

impl_byte_shielded_signing_info!(ByteSapling, SaplingWire, SaplingSignatureBytes);
impl_byte_shielded_signing_info!(ByteOrchard, OrchardWire, OrchardSignatureBytes);
impl_byte_shielded_signing_info!(ByteIronwood, OrchardWire, OrchardSignatureBytes);

macro_rules! impl_byte_effects_signing_info {
    ($slot:ident, $wire:ty, $field:ident) => {
        impl V7ShieldedSigningPart<V7ShieldedEffects<$wire>> for $slot {
            fn v7_spend_signing_info(
                bundle: &V7ShieldedEffects<$wire>,
            ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
                Ok(iter::repeat_n(None, bundle.effects().$field().len()))
            }

            fn v7_binding_signing_info(_: &V7ShieldedEffects<$wire>) -> Option<&SighashInfo> {
                None
            }
        }
    };
}

impl_byte_effects_signing_info!(V7ByteSaplingEffects, V7SaplingBundleBytes, spends);
impl_byte_effects_signing_info!(V7ByteOrchardEffects, V7OrchardBundleBytes, actions);
impl_byte_effects_signing_info!(V7ByteIronwoodEffects, V7OrchardBundleBytes, actions);
