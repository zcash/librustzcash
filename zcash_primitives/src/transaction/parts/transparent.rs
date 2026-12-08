//! Independent transparent protocol representations.

use alloc::borrow::Cow;
use core::{convert::Infallible, fmt::Debug, marker::PhantomData};

use blake2b_simd::Hash;
use corez::io::{self, Write};
use transparent::{
    bundle::{Authorization, Authorized, Bundle, EffectsOnly, OutPoint, TxIn},
    sighash::TransparentAuthorizingContext,
};
use zcash_protocol::value::Zatoshis;

use crate::transaction::{
    TxVersion,
    bytes::{
        LegacyTransparentBundleBytes, TransparentBundleBytes, TransparentEffectsBytes,
        TransparentInputEffectingBytes,
    },
    components::{RejectEntries, RetainEntries, RetentionPolicy, transparent as serialization},
    txid,
};

/// Selects the representation and effecting fields of a transparent bundle.
///
/// The inspection methods must describe the same immutable effects as the
/// part's wire codec. A transaction may cache an identifier from these fields.
pub trait TransparentPart {
    /// The bundle representation.
    type Bundle: Debug;
    /// Policy for uninterpreted transparent entries and deltas.
    type Retention: RetentionPolicy;

    /// Whether the representation supports effects in the selected format.
    fn matches_version(_bundle: &Self::Bundle, _version: TxVersion) -> bool {
        true
    }
    /// Returns the v7 lock time if this representation stores it in the bundle.
    ///
    /// Returns `None` when the transaction owns the lock time or the
    /// representation has no v7 lock time.
    fn v7_lock_time(_bundle: &Self::Bundle) -> Option<u32> {
        None
    }
    /// Returns the number of inputs.
    fn input_count(bundle: &Self::Bundle) -> usize;
    /// Returns the number of outputs.
    fn output_count(bundle: &Self::Bundle) -> usize;
    /// Returns a previous output and sequence number at `index`.
    fn input(bundle: &Self::Bundle, index: usize) -> Option<(OutPoint, u32)>;
    /// Returns the value of an output or `None` if not in the monetary range.
    fn output_value(bundle: &Self::Bundle, index: usize) -> Option<Zatoshis>;
    /// Writes the complete canonical encoding of the output at `index`.
    ///
    /// Returns an error for an out-of-range index or a writer error.
    fn write_output<W: Write>(bundle: &Self::Bundle, index: usize, writer: W) -> io::Result<()>;
}

/// A transparent representation with an attached previous-output context.
pub trait TransparentSigningPart: TransparentPart {
    /// Returns the context in the transaction's input order.
    fn signing_context(bundle: &Self::Bundle) -> &impl TransparentAuthorizingContext<Zatoshis>;
}

/// Wire codec and authorization for a complete transparent representation.
pub trait CompleteTransparent: TransparentPart {
    /// Representation that contains no transparent authorizing data.
    type Effects: ProjectTransparent;
    /// Whether recognized v7 payloads are converted to this part's representation.
    const INTERPRET: bool = true;

    /// Reads the transparent part of a legacy body.
    /// Returns an error for data not supported by this representation.
    fn read_legacy(bundle: LegacyTransparentBundleBytes) -> io::Result<Option<Self::Bundle>>;
    /// Reads a v7 part. Returns an error for unsupported effects or authorization.
    fn read_v7(bundle: TransparentBundleBytes) -> io::Result<Option<Self::Bundle>>;
    /// Returns the legacy wire fields, or an error for an incompatible representation.
    fn legacy_bytes(bundle: &Self::Bundle) -> io::Result<Cow<'_, LegacyTransparentBundleBytes>>;
    /// Writes a complete legacy bundle (including the counts for an absent bundle).
    /// Returns an error for an incompatible representation or a writer error.
    fn write_legacy<W: Write>(writer: W, bundle: Option<&Self::Bundle>) -> io::Result<()> {
        match bundle {
            Some(bundle) => Self::legacy_bytes(bundle)?.write(writer),
            None => LegacyTransparentBundleBytes::default().write(writer),
        }
    }
    /// Returns v7 effecting and optional authorizing components.
    /// Returns an error for an incompatible representation.
    fn v7_bytes(bundle: &Self::Bundle, lock_time: u32) -> io::Result<TransparentBundleBytes>;
    /// Discards scripts and other authorization without changing the effects.
    fn into_effects(bundle: Self::Bundle) -> <Self::Effects as TransparentPart>::Bundle;
    /// Returns the authorizing commitment, omitted when no v7 entry is present.
    fn auth_digest(version: TxVersion, bundle: &Self::Bundle) -> Option<Hash>;
}

/// Wire conversion for transparent effects, without authorization or previous outputs.
pub trait ProjectTransparent: TransparentPart {
    /// Whether recognized v7 payloads are converted to this part's representation.
    const INTERPRET: bool = true;
    /// Projects v7 effecting fields. Errors if the representation cannot hold them.
    fn from_effects(effects: TransparentEffectsBytes) -> io::Result<Option<Self::Bundle>>;
}

/// A transparent authorization mapper that preserves all effecting fields.
pub trait MapTransparentAuth<Source: TransparentPart, Target: TransparentPart> {
    /// Maps a bundle without changing its inputs, outputs, or sequence numbers.
    fn map_bundle(self, bundle: Source::Bundle) -> Target::Bundle;
}

impl<A: Authorization, B: Authorization, M: transparent::bundle::MapAuth<A, B>>
    MapTransparentAuth<Transparent<A>, Transparent<B>> for M
{
    fn map_bundle(self, bundle: Bundle<A, Zatoshis>) -> Bundle<B, Zatoshis> {
        bundle.map_authorization(self)
    }
}

impl MapTransparentAuth<RetainTransparent, RetainTransparent> for () {
    fn map_bundle(self, bundle: RetainedTransparent) -> RetainedTransparent {
        bundle
    }
}

impl MapTransparentAuth<RejectTransparent, RejectTransparent> for () {
    fn map_bundle(self, bundle: Infallible) -> Infallible {
        match bundle {}
    }
}

/// Selects the transparent protocol's native bundle and authorization.
#[derive(Clone, Copy, Debug)]
pub struct Transparent<A>(PhantomData<A>);

impl<A: Authorization> TransparentPart for Transparent<A> {
    type Bundle = Bundle<A, Zatoshis>;
    type Retention = RetainEntries;

    fn input_count(bundle: &Self::Bundle) -> usize {
        bundle.vin.len()
    }
    fn output_count(bundle: &Self::Bundle) -> usize {
        bundle.vout.len()
    }
    fn input(bundle: &Self::Bundle, index: usize) -> Option<(OutPoint, u32)> {
        bundle
            .vin
            .get(index)
            .map(|input| (input.prevout().clone(), input.sequence()))
    }
    fn output_value(bundle: &Self::Bundle, index: usize) -> Option<Zatoshis> {
        bundle.vout.get(index).map(|output| output.value())
    }
    fn write_output<W: Write>(bundle: &Self::Bundle, index: usize, writer: W) -> io::Result<()> {
        serialization::write_txout(writer, bundle.vout.get(index).ok_or_else(index_error)?)
    }
}

impl<A: Authorization + TransparentAuthorizingContext<Zatoshis>> TransparentSigningPart
    for Transparent<A>
{
    fn signing_context(bundle: &Self::Bundle) -> &impl TransparentAuthorizingContext<Zatoshis> {
        &bundle.authorization
    }
}

impl CompleteTransparent for Transparent<Authorized> {
    type Effects = Transparent<EffectsOnly>;

    fn read_legacy(bundle: LegacyTransparentBundleBytes) -> io::Result<Option<Self::Bundle>> {
        bundle.into_authorized()
    }
    fn read_v7(bundle: TransparentBundleBytes) -> io::Result<Option<Self::Bundle>> {
        bundle.into_authorized()
    }
    fn legacy_bytes(bundle: &Self::Bundle) -> io::Result<Cow<'_, LegacyTransparentBundleBytes>> {
        Ok(Cow::Owned(bundle.into()))
    }
    fn write_legacy<W: Write>(mut writer: W, bundle: Option<&Self::Bundle>) -> io::Result<()> {
        let (inputs, outputs) = bundle.map_or((&[][..], &[][..]), |b| (&b.vin[..], &b.vout[..]));
        zcash_encoding::Vector::write(&mut writer, inputs, |w, input| {
            serialization::write_txin(w, input)
        })?;
        zcash_encoding::Vector::write(&mut writer, outputs, |w, output| {
            serialization::write_txout(w, output)
        })
    }
    fn v7_bytes(bundle: &Self::Bundle, lock_time: u32) -> io::Result<TransparentBundleBytes> {
        Ok(TransparentBundleBytes::from_bundle(bundle, lock_time))
    }
    fn into_effects(bundle: Self::Bundle) -> Bundle<EffectsOnly, Zatoshis> {
        Bundle {
            vin: bundle
                .vin
                .into_iter()
                .map(|input| TxIn::from_parts(input.prevout().clone(), (), input.sequence()))
                .collect(),
            vout: bundle.vout,
            authorization: EffectsOnly,
        }
    }
    fn auth_digest(version: TxVersion, bundle: &Self::Bundle) -> Option<Hash> {
        if version == TxVersion::V7 {
            (!bundle.vin.is_empty()).then(|| txid::hash_v7_transparent_auth(Some(bundle)))
        } else {
            Some(txid::transparent_witness_digest(Some(bundle)))
        }
    }
}

impl ProjectTransparent for Transparent<EffectsOnly> {
    fn from_effects(effects: TransparentEffectsBytes) -> io::Result<Option<Self::Bundle>> {
        effects.into_effects()
    }
}

/// Selects transparent wire fields without interpreting scripts or amounts.
#[derive(Clone, Copy, Debug)]
pub struct RetainTransparent;

/// The wire components of a complete transparent bundle.
#[derive(Clone, Debug)]
pub enum RetainedTransparent {
    /// The transparent fields of a v1–v6 transaction.
    Legacy(LegacyTransparentBundleBytes),
    /// The effects and optional authorization of a v7 transaction.
    V7(TransparentBundleBytes),
}

fn index_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "transparent output index is out of range",
    )
}

fn format_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "transparent bundle does not match the wire format",
    )
}

impl TransparentPart for RetainTransparent {
    type Bundle = RetainedTransparent;
    type Retention = RetainEntries;

    fn matches_version(bundle: &Self::Bundle, version: TxVersion) -> bool {
        matches!(bundle, RetainedTransparent::V7(_)) == (version == TxVersion::V7)
    }
    fn v7_lock_time(bundle: &Self::Bundle) -> Option<u32> {
        match bundle {
            RetainedTransparent::Legacy(_) => None,
            RetainedTransparent::V7(bundle) => Some(bundle.effects().lock_time()),
        }
    }
    fn input_count(bundle: &Self::Bundle) -> usize {
        match bundle {
            RetainedTransparent::Legacy(bundle) => bundle.inputs().len(),
            RetainedTransparent::V7(bundle) => bundle.effects().inputs().len(),
        }
    }
    fn output_count(bundle: &Self::Bundle) -> usize {
        match bundle {
            RetainedTransparent::Legacy(bundle) => bundle.outputs().len(),
            RetainedTransparent::V7(bundle) => bundle.effects().outputs().len(),
        }
    }
    fn input(bundle: &Self::Bundle, index: usize) -> Option<(OutPoint, u32)> {
        match bundle {
            RetainedTransparent::Legacy(bundle) => bundle
                .inputs()
                .get(index)
                .map(|input| ((*input.prevout()).into(), input.sequence())),
            RetainedTransparent::V7(bundle) => {
                RetainedTransparentPart::input(bundle.effects(), index)
            }
        }
    }
    fn output_value(bundle: &Self::Bundle, index: usize) -> Option<Zatoshis> {
        match bundle {
            RetainedTransparent::Legacy(bundle) => {
                Zatoshis::from_nonnegative_i64(bundle.outputs().get(index)?.value().to_i64()).ok()
            }
            RetainedTransparent::V7(bundle) => {
                RetainedTransparentPart::output_value(bundle.effects(), index)
            }
        }
    }
    fn write_output<W: Write>(bundle: &Self::Bundle, index: usize, writer: W) -> io::Result<()> {
        match bundle {
            RetainedTransparent::Legacy(bundle) => bundle
                .outputs()
                .get(index)
                .ok_or_else(index_error)?
                .write(writer),
            RetainedTransparent::V7(bundle) => {
                RetainedTransparentPart::write_output(bundle.effects(), index, writer)
            }
        }
    }
}

impl CompleteTransparent for RetainTransparent {
    type Effects = RetainedTransparentPart;

    fn read_legacy(bundle: LegacyTransparentBundleBytes) -> io::Result<Option<Self::Bundle>> {
        Ok((!bundle.is_empty()).then_some(RetainedTransparent::Legacy(bundle)))
    }
    fn read_v7(bundle: TransparentBundleBytes) -> io::Result<Option<Self::Bundle>> {
        Ok(Some(RetainedTransparent::V7(bundle)))
    }
    fn legacy_bytes(bundle: &Self::Bundle) -> io::Result<Cow<'_, LegacyTransparentBundleBytes>> {
        match bundle {
            RetainedTransparent::Legacy(bundle) => Ok(Cow::Borrowed(bundle)),
            _ => Err(format_error()),
        }
    }
    fn v7_bytes(bundle: &Self::Bundle, lock_time: u32) -> io::Result<TransparentBundleBytes> {
        match bundle {
            RetainedTransparent::V7(bundle) if bundle.effects().lock_time() == lock_time => {
                Ok(bundle.clone())
            }
            _ => Err(format_error()),
        }
    }
    fn into_effects(bundle: Self::Bundle) -> TransparentEffectsBytes {
        match bundle {
            RetainedTransparent::V7(bundle) => bundle.effects().clone(),
            RetainedTransparent::Legacy(bundle) => TransparentEffectsBytes::from_parts(
                bundle
                    .inputs()
                    .iter()
                    .map(|input| {
                        TransparentInputEffectingBytes::from_parts(
                            *input.prevout(),
                            input.sequence(),
                        )
                    })
                    .collect(),
                bundle.outputs().to_vec(),
            ),
        }
    }
    fn auth_digest(version: TxVersion, bundle: &Self::Bundle) -> Option<Hash> {
        match (version, bundle) {
            (TxVersion::V7, RetainedTransparent::V7(bundle)) => {
                bundle.auth().map(txid::hash_v7_transparent_auth_bytes)
            }
            (_, RetainedTransparent::Legacy(bundle)) => Some(txid::transparent_witness_scripts(
                bundle
                    .inputs()
                    .iter()
                    .map(|input| input.script_sig().as_bytes()),
            )),
            _ => None,
        }
    }
}

/// Selects transparent effecting wire fields without scripts or previous outputs.
#[derive(Clone, Copy, Debug)]
pub struct RetainedTransparentPart;

impl TransparentPart for RetainedTransparentPart {
    type Bundle = TransparentEffectsBytes;
    type Retention = RetainEntries;
    fn v7_lock_time(bundle: &Self::Bundle) -> Option<u32> {
        Some(bundle.lock_time())
    }
    fn input_count(bundle: &Self::Bundle) -> usize {
        bundle.inputs().len()
    }
    fn output_count(bundle: &Self::Bundle) -> usize {
        bundle.outputs().len()
    }
    fn input(bundle: &Self::Bundle, index: usize) -> Option<(OutPoint, u32)> {
        bundle
            .inputs()
            .get(index)
            .map(|input| ((*input.prevout()).into(), input.sequence()))
    }
    fn output_value(bundle: &Self::Bundle, index: usize) -> Option<Zatoshis> {
        Zatoshis::from_nonnegative_i64(bundle.outputs().get(index)?.value().to_i64()).ok()
    }
    fn write_output<W: Write>(bundle: &Self::Bundle, index: usize, writer: W) -> io::Result<()> {
        bundle
            .outputs()
            .get(index)
            .ok_or_else(index_error)?
            .write(writer)
    }
}

impl ProjectTransparent for RetainedTransparentPart {
    fn from_effects(effects: TransparentEffectsBytes) -> io::Result<Option<Self::Bundle>> {
        Ok(Some(effects))
    }
}

/// Rejects present transparent bundles and transparent deltas.
#[derive(Clone, Copy, Debug)]
pub struct RejectTransparent;

impl TransparentPart for RejectTransparent {
    type Bundle = Infallible;
    type Retention = RejectEntries;
    fn input_count(bundle: &Self::Bundle) -> usize {
        match *bundle {}
    }
    fn output_count(bundle: &Self::Bundle) -> usize {
        match *bundle {}
    }
    fn input(bundle: &Self::Bundle, _: usize) -> Option<(OutPoint, u32)> {
        match *bundle {}
    }
    fn output_value(bundle: &Self::Bundle, _: usize) -> Option<Zatoshis> {
        match *bundle {}
    }
    fn write_output<W: Write>(bundle: &Self::Bundle, _: usize, _: W) -> io::Result<()> {
        match *bundle {}
    }
}

impl CompleteTransparent for RejectTransparent {
    type Effects = Self;
    fn read_legacy(bundle: LegacyTransparentBundleBytes) -> io::Result<Option<Self::Bundle>> {
        if bundle.is_empty() {
            Ok(None)
        } else {
            Err(super::unselected_protocol("transparent"))
        }
    }
    fn read_v7(_: TransparentBundleBytes) -> io::Result<Option<Self::Bundle>> {
        Err(super::unselected_protocol("transparent"))
    }
    fn legacy_bytes(bundle: &Self::Bundle) -> io::Result<Cow<'_, LegacyTransparentBundleBytes>> {
        match *bundle {}
    }
    fn v7_bytes(bundle: &Self::Bundle, _: u32) -> io::Result<TransparentBundleBytes> {
        match *bundle {}
    }
    fn into_effects(bundle: Self::Bundle) -> Infallible {
        match bundle {}
    }
    fn auth_digest(_: TxVersion, bundle: &Self::Bundle) -> Option<Hash> {
        match *bundle {}
    }
}

impl ProjectTransparent for RejectTransparent {
    fn from_effects(_: TransparentEffectsBytes) -> io::Result<Option<Self::Bundle>> {
        Err(super::unselected_protocol("transparent"))
    }
}
