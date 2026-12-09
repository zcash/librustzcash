use core::convert::Infallible;

use transparent::bundle::{Authorization, OutPoint, pq};
use zcash_protocol::value::Zatoshis;

use super::{Absent, Transparent, TransparentAccounting, TransparentPart, TransparentSigningPart};
use crate::transaction::bytes::TransparentInputEffectingBytes;

#[cfg(test)]
mod tests;

/// Canonical transparent input effects, independent of authorization and spent coins.
///
/// Each list is in wire order and agrees with the representation's codecs,
/// digests, and accounting, when those capabilities are implemented.
pub trait TransparentInputEffects: TransparentPart {
    /// Returns legacy outpoints and sequences in legacy input order.
    fn legacy_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_;

    /// Returns PQ outpoints and sequences in PQ input order.
    fn pq_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_;
}

/// A bounded PQ output's effects, borrowing its commitment.
#[derive(Clone, Copy, Debug)]
pub struct TransparentPqOutput<'a> {
    value: Zatoshis,
    format: pq::Format,
    scheme: pq::Scheme,
    commitment: &'a pq::Commitment,
}

impl<'a> TransparentPqOutput<'a> {
    /// Borrows output fields, including unassigned format and scheme values.
    pub const fn new(
        value: Zatoshis,
        format: pq::Format,
        scheme: pq::Scheme,
        commitment: &'a pq::Commitment,
    ) -> Self {
        Self {
            value,
            format,
            scheme,
            commitment,
        }
    }

    /// Returns the output amount.
    pub const fn value(&self) -> Zatoshis {
        self.value
    }

    /// Returns the commitment format.
    pub const fn format(&self) -> pq::Format {
        self.format
    }

    /// Returns the signature scheme.
    pub const fn scheme(&self) -> pq::Scheme {
        self.scheme
    }

    /// Returns the borrowed body commitment.
    pub const fn commitment(&self) -> &'a pq::Commitment {
        self.commitment
    }
}

/// Canonical transparent effects with bounded output amounts.
///
/// Implementing this optional view derives [`TransparentAccounting`] and
/// [`TransparentSigningPart`]; those implementations cannot be overridden.
/// Narrower representations can implement either capability independently.
/// This view does not require codecs, digest providers, or validators.
pub trait TransparentEffects: TransparentInputEffects {
    /// Returns legacy amounts and borrowed scripts in legacy output order.
    fn legacy_outputs(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = (Zatoshis, &[u8])> + '_;

    /// Returns PQ output fields in PQ output order.
    fn pq_outputs(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentPqOutput<'_>> + '_;

    /// Returns a stored lock time, or `None` when supplied by the transaction.
    ///
    /// A stored lock time must equal the transaction's lock time. Return `None`
    /// for V7 bundles without inputs.
    fn embedded_lock_time(bundle: &Self::Bundle) -> Option<u32>;
}

impl<P: TransparentEffects> TransparentAccounting for P {
    fn input_count(bundle: &Self::Bundle) -> usize {
        P::legacy_input_effects(bundle).len() + P::pq_input_effects(bundle).len()
    }

    fn prevouts(bundle: &Self::Bundle) -> impl Iterator<Item = OutPoint> + '_ {
        P::legacy_input_effects(bundle)
            .chain(P::pq_input_effects(bundle))
            .map(|input| OutPoint::from(*input.prevout()))
    }

    fn pq_output_protocols(
        bundle: &Self::Bundle,
    ) -> impl Iterator<Item = (pq::Format, pq::Scheme)> + '_ {
        P::pq_outputs(bundle).map(|output| (output.format(), output.scheme()))
    }

    fn output_values(bundle: &Self::Bundle) -> impl Iterator<Item = Zatoshis> + '_ {
        P::legacy_outputs(bundle)
            .map(|(value, _)| value)
            .chain(P::pq_outputs(bundle).map(|output| output.value()))
    }

    fn has_pq(bundle: &Self::Bundle) -> bool {
        P::pq_input_effects(bundle).len() != 0 || P::pq_outputs(bundle).len() != 0
    }

    fn embedded_lock_time(bundle: &Self::Bundle) -> Option<u32> {
        <P as TransparentEffects>::embedded_lock_time(bundle)
    }
}

impl<P: TransparentEffects> TransparentSigningPart for P {
    fn signing_outputs(bundle: &Self::Bundle) -> impl Iterator<Item = (Zatoshis, &[u8])> + '_ {
        P::legacy_outputs(bundle)
    }
}

impl<A: Authorization> TransparentInputEffects for Transparent<A> {
    fn legacy_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        bundle.vin().iter().map(Into::into)
    }

    fn pq_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        bundle.pq_inputs().iter().map(Into::into)
    }
}

impl<A: Authorization> TransparentEffects for Transparent<A> {
    fn legacy_outputs(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = (Zatoshis, &[u8])> + '_ {
        bundle
            .vout()
            .iter()
            .map(|output| (output.value(), output.script_pubkey().0.0.as_slice()))
    }

    fn pq_outputs(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentPqOutput<'_>> + '_ {
        bundle.pq_outputs().iter().map(|output| {
            TransparentPqOutput::new(
                output.value(),
                pq::Format::V0,
                output.scheme(),
                output.commitment(),
            )
        })
    }

    fn embedded_lock_time(_: &Self::Bundle) -> Option<u32> {
        None
    }
}

impl TransparentInputEffects for Absent {
    fn legacy_input_effects(
        _: &Infallible,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        core::iter::empty()
    }

    fn pq_input_effects(
        _: &Infallible,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        core::iter::empty()
    }
}

impl TransparentEffects for Absent {
    fn legacy_outputs(_: &Infallible) -> impl ExactSizeIterator<Item = (Zatoshis, &[u8])> + '_ {
        core::iter::empty()
    }

    fn pq_outputs(_: &Infallible) -> impl ExactSizeIterator<Item = TransparentPqOutput<'_>> + '_ {
        core::iter::empty()
    }

    fn embedded_lock_time(bundle: &Infallible) -> Option<u32> {
        match *bundle {}
    }
}
