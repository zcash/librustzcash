//! Bundle codecs for the transaction representation traits.

mod legacy_effects;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use corez::io::{self, Write};
use transparent::bundle::{Authorization, Authorized, Bundle, EffectsOnly};
use zcash_encoding::MAX_COMPACT_SIZE;
use zcash_protocol::value::{BalanceError, ZatBalance, Zatoshis};

use super::{
    LegacyTransparentBundleBytes, SproutBundleBytes, SproutProofBytes, TransparentBundleBytes,
    TransparentEffectsBytes, TransparentInputEffectingBytes, TransparentOutputBytes,
    V7OrchardBundleBytes, V7SaplingBundleBytes, transparent::output_value_from_bytes,
    v7::check_effect_payload_size,
};
use crate::transaction::{
    TxVersion,
    components::sprout,
    parts::{
        BundleCodecError, BundleContext, ByteIronwood, ByteOrchard, ByteSapling, ByteSprout,
        ByteTransparent, CheckV7Effects, DecodeBundle, DecodeSprout, EncodeBundle, EncodeSprout,
        LegacySproutContext, OrchardWire, SaplingWire, ShieldedBalance, Sprout, SproutBalance,
        Transparent, TransparentEffects, TransparentInputEffects, TransparentPqOutput,
        TransparentWire, UnsupportedSighashInfoPolicy, V7ByteIronwoodEffects, V7ByteOrchardEffects,
        V7ByteSaplingEffects, V7ByteTransparentEffects, V7ShieldedEffects, WriteBundle,
        WriteSprout, WriteV4Sapling,
    },
    zip248::V7DigestError,
};

use {
    super::{SaplingBundleBytes, V4SaplingBundleBytes, V7SaplingAuthBytes},
    crate::transaction::{components::sapling as sapling_codec, parts::Sapling},
    ::sapling::bundle::{
        Authorization as SaplingAuthorization, Authorized as SaplingAuthorized,
        Bundle as SaplingBundle, EffectsOnly as SaplingEffects,
    },
    zcash_encoding::Vector,
};

use {
    crate::transaction::{
        components::orchard as orchard_codec,
        parts::{Ironwood, Orchard},
    },
    ::orchard::{
        Bundle as OrchardBundle, ValuePool,
        bundle::{
            Authorization as OrchardAuthorization, Authorized as OrchardAuthorized, BundleVersion,
            EffectsOnly as OrchardEffects,
        },
    },
};

/// A structurally checked byte-backed transparent bundle with bounded output amounts.
///
/// Construction checks the selected wire format, authorization correspondence,
/// embedded lock time, and individual legacy and PQ output amounts. Scripts and
/// signatures are not verified, and transaction-local consensus rules are not checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedTransparentBundle<W> {
    wire: W,
    output_values: Vec<Zatoshis>,
    pq_output_values: Vec<Zatoshis>,
}

impl<W> CheckedTransparentBundle<W> {
    /// Borrows the wire payload.
    pub const fn wire(&self) -> &W {
        &self.wire
    }

    /// Returns the wire payload without copying it.
    pub fn into_wire(self) -> W {
        self.wire
    }

    /// Returns the checked legacy output amounts in legacy output order.
    pub fn output_values(&self) -> &[Zatoshis] {
        &self.output_values
    }

    /// Returns the checked PQ output amounts in PQ output order.
    pub fn pq_output_values(&self) -> &[Zatoshis] {
        &self.pq_output_values
    }
}

/// A structurally checked byte-backed shielded bundle with a bounded signed value balance.
///
/// Construction checks the selected wire format and V7 effect/auth correspondence.
/// Curve points, proofs, and signatures remain raw bytes; native field validity,
/// cryptographic verification, and transaction-local consensus rules are not checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedShieldedBundle<W> {
    wire: W,
    value_balance: ZatBalance,
}

impl<W> CheckedShieldedBundle<W> {
    /// Borrows the wire payload.
    pub const fn wire(&self) -> &W {
        &self.wire
    }

    /// Returns the wire payload without copying it.
    pub fn into_wire(self) -> W {
        self.wire
    }

    /// Returns the checked balance, positive for value entering the transaction.
    pub const fn value_balance(&self) -> ZatBalance {
        self.value_balance
    }
}

fn transparent_wire_outputs(wire: &TransparentWire) -> &[TransparentOutputBytes] {
    match wire {
        TransparentWire::Legacy(wire) => wire.outputs(),
        TransparentWire::V7(wire) => wire.effects().outputs(),
    }
}

fn validate_transparent_wire(
    wire: &TransparentWire,
    context: BundleContext,
) -> Result<(), BundleCodecError> {
    match (context.version(), wire) {
        (TxVersion::V7, TransparentWire::V7(wire)) => {
            wire.effects().validate()?;
            validate_lock_time(wire.effects(), context)?;
            wire.check_complete_authorization()?;
            Ok(())
        }
        (TxVersion::V7, TransparentWire::Legacy(_)) | (_, TransparentWire::V7(_)) => {
            Err(incompatible_format())
        }
        (_, TransparentWire::Legacy(wire)) if wire.is_empty() => {
            Err(invalid_data("empty transparent bundle"))
        }
        (_, TransparentWire::Legacy(wire)) => {
            if wire
                .inputs()
                .iter()
                .any(|input| input.script_sig().as_bytes().len() > MAX_COMPACT_SIZE as usize)
            {
                return Err(invalid_data(
                    "transparent scriptSig exceeds the CompactSize limit",
                ));
            }
            Ok(())
        }
    }
}

fn validate_lock_time(effects: &TransparentEffectsBytes, context: BundleContext) -> io::Result<()> {
    if effects.has_inputs() && effects.lock_time() != context.lock_time() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "transparent bundle lock time does not match the transaction lock time",
        ));
    }
    Ok(())
}

fn checked_output_values(outputs: &[TransparentOutputBytes]) -> io::Result<Vec<Zatoshis>> {
    outputs
        .iter()
        .map(|output| output_value_from_bytes(output.value()))
        .collect()
}

fn checked_pq_output_values(effects: &TransparentEffectsBytes) -> io::Result<Vec<Zatoshis>> {
    effects
        .pq_outputs()
        .iter()
        .map(|output| output_value_from_bytes(output.value()))
        .collect()
}

impl DecodeBundle<TransparentWire, CheckedTransparentBundle<TransparentWire>> for ByteTransparent {
    fn decode_bundle(
        wire: TransparentWire,
        context: BundleContext,
    ) -> Result<CheckedTransparentBundle<TransparentWire>, BundleCodecError> {
        validate_transparent_wire(&wire, context)?;
        let output_values = checked_output_values(transparent_wire_outputs(&wire))?;
        let pq_output_values = match &wire {
            TransparentWire::Legacy(_) => Vec::new(),
            TransparentWire::V7(wire) => checked_pq_output_values(wire.effects())?,
        };
        Ok(CheckedTransparentBundle {
            wire,
            output_values,
            pq_output_values,
        })
    }
}

impl EncodeBundle<TransparentWire, CheckedTransparentBundle<TransparentWire>> for ByteTransparent {
    fn encode_bundle(
        bundle: &CheckedTransparentBundle<TransparentWire>,
        context: BundleContext,
    ) -> Result<TransparentWire, BundleCodecError> {
        validate_transparent_wire(bundle.wire(), context)?;
        Ok(bundle.wire().clone())
    }
}

impl WriteBundle<TransparentWire, CheckedTransparentBundle<TransparentWire>> for ByteTransparent {
    fn write_contiguous_bundle<W: Write>(
        bundle: &CheckedTransparentBundle<TransparentWire>,
        context: BundleContext,
        writer: W,
    ) -> io::Result<()> {
        validate_transparent_wire(bundle.wire(), context).map_err(write_error)?;
        match bundle.wire() {
            TransparentWire::Legacy(wire) => wire.write(writer),
            TransparentWire::V7(_) => Err(write_error(incompatible_format())),
        }
    }
}

impl TransparentInputEffects for ByteTransparent {
    fn legacy_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        let count = match bundle.wire() {
            TransparentWire::Legacy(wire) => wire.inputs().len(),
            TransparentWire::V7(wire) => wire.effects().inputs().len(),
        };
        (0..count).map(|index| match bundle.wire() {
            TransparentWire::Legacy(wire) => {
                let input = &wire.inputs()[index];
                TransparentInputEffectingBytes::from_parts(*input.prevout(), input.sequence())
            }
            TransparentWire::V7(wire) => wire.effects().inputs()[index].clone(),
        })
    }

    fn pq_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        let inputs = match bundle.wire() {
            TransparentWire::Legacy(_) => &[][..],
            TransparentWire::V7(wire) => wire.effects().pq_inputs(),
        };
        inputs.iter().cloned()
    }
}

impl TransparentEffects for ByteTransparent {
    fn legacy_outputs(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = (Zatoshis, &[u8])> + '_ {
        let outputs = transparent_wire_outputs(bundle.wire());
        bundle.output_values().iter().copied().zip(
            outputs
                .iter()
                .map(|output| output.script_pubkey().as_bytes()),
        )
    }

    fn pq_outputs(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentPqOutput<'_>> + '_ {
        let outputs = match bundle.wire() {
            TransparentWire::Legacy(_) => &[][..],
            TransparentWire::V7(wire) => wire.effects().pq_outputs(),
        };
        bundle
            .pq_output_values()
            .iter()
            .copied()
            .zip(outputs)
            .map(|(value, output)| {
                TransparentPqOutput::new(
                    value,
                    output.format(),
                    output.scheme(),
                    output.commitment(),
                )
            })
    }

    fn embedded_lock_time(bundle: &Self::Bundle) -> Option<u32> {
        match bundle.wire() {
            TransparentWire::Legacy(_) => None,
            TransparentWire::V7(wire) => embedded_lock_time(wire.effects()),
        }
    }
}

impl DecodeBundle<TransparentEffectsBytes, CheckedTransparentBundle<TransparentEffectsBytes>>
    for V7ByteTransparentEffects
{
    fn decode_bundle(
        wire: TransparentEffectsBytes,
        context: BundleContext,
    ) -> Result<CheckedTransparentBundle<TransparentEffectsBytes>, BundleCodecError> {
        if context.version() != TxVersion::V7 {
            return Err(incompatible_format());
        }
        wire.validate()?;
        validate_lock_time(&wire, context)?;
        let output_values = checked_output_values(wire.outputs())?;
        let pq_output_values = checked_pq_output_values(&wire)?;
        Ok(CheckedTransparentBundle {
            wire,
            output_values,
            pq_output_values,
        })
    }
}

impl TransparentInputEffects for V7ByteTransparentEffects {
    fn legacy_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        bundle.wire().inputs().iter().cloned()
    }

    fn pq_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        bundle.wire().pq_inputs().iter().cloned()
    }
}

impl TransparentEffects for V7ByteTransparentEffects {
    fn legacy_outputs(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = (Zatoshis, &[u8])> + '_ {
        bundle.output_values().iter().copied().zip(
            bundle
                .wire()
                .outputs()
                .iter()
                .map(|output| output.script_pubkey().as_bytes()),
        )
    }

    fn pq_outputs(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentPqOutput<'_>> + '_ {
        bundle
            .pq_output_values()
            .iter()
            .copied()
            .zip(bundle.wire().pq_outputs())
            .map(|(value, output)| {
                TransparentPqOutput::new(
                    value,
                    output.format(),
                    output.scheme(),
                    output.commitment(),
                )
            })
    }

    fn embedded_lock_time(bundle: &Self::Bundle) -> Option<u32> {
        embedded_lock_time(bundle.wire())
    }
}

fn embedded_lock_time(wire: &TransparentEffectsBytes) -> Option<u32> {
    wire.has_inputs().then(|| wire.lock_time())
}

fn check_transparent_effects(
    wire: &TransparentEffectsBytes,
    context: BundleContext,
) -> Result<(), V7DigestError> {
    validate_lock_time(wire, context).map_err(|_| V7DigestError::InvalidEffectsEncoding {
        key: context.bundle_id(),
    })?;
    check_effect_size(!wire.is_empty(), context, |counter| wire.write(counter))
}

impl CheckV7Effects<CheckedTransparentBundle<TransparentWire>> for ByteTransparent {
    fn check_v7_effects(
        bundle: &CheckedTransparentBundle<TransparentWire>,
        context: BundleContext,
    ) -> Result<(), V7DigestError> {
        match bundle.wire() {
            TransparentWire::V7(wire) => check_transparent_effects(wire.effects(), context),
            TransparentWire::Legacy(_) => Err(V7DigestError::EffectsVersionMismatch),
        }
    }
}

impl CheckV7Effects<CheckedTransparentBundle<TransparentEffectsBytes>>
    for V7ByteTransparentEffects
{
    fn check_v7_effects(
        bundle: &CheckedTransparentBundle<TransparentEffectsBytes>,
        context: BundleContext,
    ) -> Result<(), V7DigestError> {
        check_transparent_effects(bundle.wire(), context)
    }
}

impl<A: Authorization> CheckV7Effects<Bundle<A, Zatoshis>> for Transparent<A> {
    fn check_v7_effects(
        bundle: &Bundle<A, Zatoshis>,
        context: BundleContext,
    ) -> Result<(), V7DigestError> {
        check_effect_size(!bundle.is_empty(), context, |counter| {
            TransparentEffectsBytes::write_from_bundle(counter, bundle, context.lock_time())
        })
    }
}

impl DecodeSprout for ByteSprout {
    fn decode_sprout(
        wire: SproutBundleBytes,
        context: LegacySproutContext,
    ) -> Result<SproutBundleBytes, BundleCodecError> {
        validate_byte_sprout(&wire, context)?;
        Ok(wire)
    }
}

impl EncodeSprout for ByteSprout {
    fn encode_sprout(
        bundle: &SproutBundleBytes,
        context: LegacySproutContext,
    ) -> Result<SproutBundleBytes, BundleCodecError> {
        validate_byte_sprout(bundle, context)?;
        Ok(bundle.clone())
    }
}

impl WriteSprout for ByteSprout {
    fn write_sprout<W: Write>(
        bundle: &SproutBundleBytes,
        context: LegacySproutContext,
        writer: W,
    ) -> io::Result<()> {
        validate_byte_sprout(bundle, context).map_err(write_error)?;
        SproutBundleBytes::write_opt(writer, Some(bundle))
    }
}

impl SproutBalance for ByteSprout {
    fn value_balance(bundle: &SproutBundleBytes) -> Result<ZatBalance, BalanceError> {
        bundle
            .joinsplits()
            .iter()
            .try_fold(ZatBalance::zero(), |total, joinsplit| {
                let vpub_old = ZatBalance::from_u64(joinsplit.vpub_old())
                    .map_err(|_| BalanceError::Overflow)?;
                let vpub_new = ZatBalance::from_u64(joinsplit.vpub_new())
                    .map_err(|_| BalanceError::Overflow)?;
                let net = (vpub_new - vpub_old).ok_or(BalanceError::Underflow)?;
                (total + net).ok_or(BalanceError::Overflow)
            })
    }
}

fn validate_byte_sprout(
    wire: &SproutBundleBytes,
    context: LegacySproutContext,
) -> Result<(), BundleCodecError> {
    validate_sprout_format(wire, context)?;
    for joinsplit in wire.joinsplits() {
        ZatBalance::from_u64(joinsplit.vpub_old())
            .map_err(|_| invalid_data("vpub_old out of range"))?;
        ZatBalance::from_u64(joinsplit.vpub_new())
            .map_err(|_| invalid_data("vpub_new out of range"))?;
    }
    Ok(())
}

fn validate_sapling_wire(
    wire: &SaplingWire,
    context: BundleContext,
) -> Result<(), BundleCodecError> {
    match (context.version(), wire) {
        (TxVersion::V4, SaplingWire::V4(wire, _)) if !wire.is_empty() => Ok(()),
        (TxVersion::V5 | TxVersion::V6, SaplingWire::V5OrV6(_)) => Ok(()),
        (TxVersion::V7, SaplingWire::V7(effects, auth)) => {
            effects.effects().validate()?;
            auth.validate_for(effects.effects())?;
            Ok(())
        }
        _ => Err(incompatible_format()),
    }
}

impl DecodeBundle<SaplingWire, CheckedShieldedBundle<SaplingWire>> for ByteSapling {
    fn decode_bundle(
        wire: SaplingWire,
        context: BundleContext,
    ) -> Result<CheckedShieldedBundle<SaplingWire>, BundleCodecError> {
        validate_sapling_wire(&wire, context)?;
        let value_balance = match &wire {
            SaplingWire::V4(wire, _) => bounded_balance(wire.value_balance())?,
            SaplingWire::V5OrV6(wire) => bounded_balance(wire.value_balance())?,
            SaplingWire::V7(effects, _) => effects.value_balance(),
        };
        Ok(CheckedShieldedBundle {
            wire,
            value_balance,
        })
    }
}

impl EncodeBundle<SaplingWire, CheckedShieldedBundle<SaplingWire>> for ByteSapling {
    fn encode_bundle(
        bundle: &CheckedShieldedBundle<SaplingWire>,
        context: BundleContext,
    ) -> Result<SaplingWire, BundleCodecError> {
        validate_sapling_wire(bundle.wire(), context)?;
        Ok(bundle.wire().clone())
    }
}

impl WriteBundle<SaplingWire, CheckedShieldedBundle<SaplingWire>> for ByteSapling {
    fn write_contiguous_bundle<W: Write>(
        bundle: &CheckedShieldedBundle<SaplingWire>,
        context: BundleContext,
        writer: W,
    ) -> io::Result<()> {
        validate_sapling_wire(bundle.wire(), context).map_err(write_error)?;
        match bundle.wire() {
            SaplingWire::V4(wire, _) => wire.write(writer),
            SaplingWire::V5OrV6(wire) => super::SaplingBundleBytes::write_opt(writer, Some(wire)),
            SaplingWire::V7(_, _) => Err(write_error(incompatible_format())),
        }
    }
}

impl WriteV4Sapling<CheckedShieldedBundle<SaplingWire>> for ByteSapling {
    fn write_v4_binding_sig<W: Write>(
        bundle: &CheckedShieldedBundle<SaplingWire>,
        context: BundleContext,
        mut writer: W,
    ) -> io::Result<()> {
        validate_sapling_wire(bundle.wire(), context).map_err(write_error)?;
        match bundle.wire() {
            SaplingWire::V4(_, signature) => writer.write_all(signature),
            _ => Err(write_error(incompatible_format())),
        }
    }
}

impl ShieldedBalance<CheckedShieldedBundle<SaplingWire>> for ByteSapling {
    fn value_balance(bundle: &CheckedShieldedBundle<SaplingWire>) -> ZatBalance {
        bundle.value_balance()
    }
}

fn check_sapling_effects(
    wire: &V7SaplingBundleBytes,
    context: BundleContext,
) -> Result<(), V7DigestError> {
    let (spends, outputs) = (wire.spends().len(), wire.outputs().len());
    check_effect_size(spends != 0 || outputs != 0, context, |counter| {
        V7SaplingBundleBytes::count_effects(counter, spends, outputs)
    })
}

impl CheckV7Effects<CheckedShieldedBundle<SaplingWire>> for ByteSapling {
    fn check_v7_effects(
        bundle: &CheckedShieldedBundle<SaplingWire>,
        context: BundleContext,
    ) -> Result<(), V7DigestError> {
        match bundle.wire() {
            SaplingWire::V7(wire, _) => check_sapling_effects(wire.effects(), context),
            SaplingWire::V4(_, _) | SaplingWire::V5OrV6(_) => {
                Err(V7DigestError::EffectsVersionMismatch)
            }
        }
    }
}

fn validate_orchard_format(
    wire: &OrchardWire,
    context: BundleContext,
    legacy_v5: bool,
) -> Result<(), BundleCodecError> {
    match (context.version(), wire) {
        (TxVersion::V5, OrchardWire::V5OrV6(_)) if legacy_v5 => Ok(()),
        (TxVersion::V6, OrchardWire::V5OrV6(_)) | (TxVersion::V7, OrchardWire::V7(_, _)) => Ok(()),
        _ => Err(incompatible_format()),
    }
}

fn validate_byte_orchard_wire(
    wire: &OrchardWire,
    context: BundleContext,
    legacy_v5: bool,
) -> Result<(), BundleCodecError> {
    validate_orchard_format(wire, context, legacy_v5)?;
    if let OrchardWire::V7(effects, auth) = wire {
        effects.effects().validate()?;
        auth.validate_for(effects.effects())?;
    }
    Ok(())
}

macro_rules! impl_byte_orchard_codecs {
    ($part:ident, $legacy_v5:literal) => {
        impl DecodeBundle<OrchardWire, CheckedShieldedBundle<OrchardWire>> for $part {
            fn decode_bundle(
                wire: OrchardWire,
                context: BundleContext,
            ) -> Result<CheckedShieldedBundle<OrchardWire>, BundleCodecError> {
                validate_byte_orchard_wire(&wire, context, $legacy_v5)?;
                let value_balance = match &wire {
                    OrchardWire::V5OrV6(wire) => bounded_balance(wire.value_balance())?,
                    OrchardWire::V7(effects, _) => effects.value_balance(),
                };
                Ok(CheckedShieldedBundle {
                    wire,
                    value_balance,
                })
            }
        }

        impl EncodeBundle<OrchardWire, CheckedShieldedBundle<OrchardWire>> for $part {
            fn encode_bundle(
                bundle: &CheckedShieldedBundle<OrchardWire>,
                context: BundleContext,
            ) -> Result<OrchardWire, BundleCodecError> {
                validate_byte_orchard_wire(bundle.wire(), context, $legacy_v5)?;
                Ok(bundle.wire().clone())
            }
        }

        impl WriteBundle<OrchardWire, CheckedShieldedBundle<OrchardWire>> for $part {
            fn write_contiguous_bundle<W: Write>(
                bundle: &CheckedShieldedBundle<OrchardWire>,
                context: BundleContext,
                writer: W,
            ) -> io::Result<()> {
                validate_byte_orchard_wire(bundle.wire(), context, $legacy_v5)
                    .map_err(write_error)?;
                match bundle.wire() {
                    OrchardWire::V5OrV6(wire) => {
                        super::OrchardBundleBytes::write_opt(writer, Some(wire))
                    }
                    OrchardWire::V7(_, _) => Err(write_error(incompatible_format())),
                }
            }
        }

        impl ShieldedBalance<CheckedShieldedBundle<OrchardWire>> for $part {
            fn value_balance(bundle: &CheckedShieldedBundle<OrchardWire>) -> ZatBalance {
                bundle.value_balance()
            }
        }

        impl CheckV7Effects<CheckedShieldedBundle<OrchardWire>> for $part {
            fn check_v7_effects(
                bundle: &CheckedShieldedBundle<OrchardWire>,
                context: BundleContext,
            ) -> Result<(), V7DigestError> {
                match bundle.wire() {
                    OrchardWire::V7(wire, _) => check_orchard_effects(wire.effects(), context),
                    OrchardWire::V5OrV6(_) => Err(V7DigestError::EffectsVersionMismatch),
                }
            }
        }
    };
}

impl_byte_orchard_codecs!(ByteOrchard, true);
impl_byte_orchard_codecs!(ByteIronwood, false);

macro_rules! impl_byte_shielded_effects {
    ($part:ident, $wire:ident, $check:ident) => {
        impl DecodeBundle<V7ShieldedEffects<$wire>, V7ShieldedEffects<$wire>> for $part {
            fn decode_bundle(
                wire: V7ShieldedEffects<$wire>,
                context: BundleContext,
            ) -> Result<V7ShieldedEffects<$wire>, BundleCodecError> {
                if context.version() != TxVersion::V7 {
                    return Err(incompatible_format());
                }
                wire.effects().validate()?;
                Ok(wire)
            }
        }

        impl ShieldedBalance<V7ShieldedEffects<$wire>> for $part {
            fn value_balance(bundle: &V7ShieldedEffects<$wire>) -> ZatBalance {
                bundle.value_balance()
            }
        }

        impl CheckV7Effects<V7ShieldedEffects<$wire>> for $part {
            fn check_v7_effects(
                wire: &V7ShieldedEffects<$wire>,
                context: BundleContext,
            ) -> Result<(), V7DigestError> {
                $check(wire.effects(), context)
            }
        }
    };
}

impl_byte_shielded_effects!(
    V7ByteSaplingEffects,
    V7SaplingBundleBytes,
    check_sapling_effects
);
impl_byte_shielded_effects!(
    V7ByteOrchardEffects,
    V7OrchardBundleBytes,
    check_orchard_effects
);
impl_byte_shielded_effects!(
    V7ByteIronwoodEffects,
    V7OrchardBundleBytes,
    check_orchard_effects
);

fn check_orchard_effects(
    wire: &V7OrchardBundleBytes,
    context: BundleContext,
) -> Result<(), V7DigestError> {
    if !wire.actions().is_empty() {
        wire.validate()
            .map_err(|_| V7DigestError::InvalidEffectsEncoding {
                key: context.bundle_id(),
            })?;
    }
    check_effect_size(!wire.actions().is_empty(), context, |counter| {
        V7OrchardBundleBytes::count_effects(counter, wire.actions().len())
    })
}

fn check_effect_size(
    present: bool,
    context: BundleContext,
    measure: impl FnOnce(&mut super::v7::PayloadCounter) -> io::Result<()>,
) -> Result<(), V7DigestError> {
    if context.version() != TxVersion::V7 {
        return Err(V7DigestError::EffectsVersionMismatch);
    }
    if !present {
        return Err(V7DigestError::EmptyEffectBundle {
            bundle_type: context.bundle_id().bundle_type(),
        });
    }
    check_effect_payload_size(context.bundle_id(), measure)
}

fn bounded_balance(value: i64) -> Result<ZatBalance, BundleCodecError> {
    ZatBalance::from_i64(value).map_err(|_| invalid_data("valueBalance out of range"))
}

impl DecodeBundle<TransparentWire, Bundle<Authorized, Zatoshis>> for Transparent<Authorized> {
    const UNSUPPORTED_SIGHASH_INFO: UnsupportedSighashInfoPolicy =
        UnsupportedSighashInfoPolicy::Retain;

    fn decode_bundle(
        wire: TransparentWire,
        context: BundleContext,
    ) -> Result<Bundle<Authorized, Zatoshis>, BundleCodecError> {
        let bundle = match (context.version(), wire) {
            (TxVersion::V7, TransparentWire::V7(wire)) => {
                validate_lock_time(wire.effects(), context)?;
                wire.into_authorized()?
            }
            (TxVersion::V7, TransparentWire::Legacy(_)) | (_, TransparentWire::V7(_)) => {
                return Err(incompatible_format());
            }
            (_, TransparentWire::Legacy(wire)) => wire.into_authorized()?,
        };
        bundle
            .ok_or_else(|| invalid_data("an empty transparent bundle has no typed representation"))
    }
}

impl EncodeBundle<TransparentWire, Bundle<Authorized, Zatoshis>> for Transparent<Authorized> {
    fn encode_bundle(
        bundle: &Bundle<Authorized, Zatoshis>,
        context: BundleContext,
    ) -> Result<TransparentWire, BundleCodecError> {
        let wire = match context.version() {
            TxVersion::V7 => TransparentWire::V7(TransparentBundleBytes::from_bundle(
                bundle,
                context.lock_time(),
            )),
            _ => TransparentWire::Legacy(LegacyTransparentBundleBytes::try_from(bundle)?),
        };
        validate_transparent_wire(&wire, context)?;
        Ok(wire)
    }
}

impl WriteBundle<TransparentWire, Bundle<Authorized, Zatoshis>> for Transparent<Authorized> {
    fn write_contiguous_bundle<W: Write>(
        bundle: &Bundle<Authorized, Zatoshis>,
        context: BundleContext,
        writer: W,
    ) -> io::Result<()> {
        if context.version() == TxVersion::V7 {
            return Err(write_error(incompatible_format()));
        }
        if bundle.is_empty() || bundle.has_pq() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty transparent bundle or PQ effects in a legacy format",
            ));
        }
        super::transparent::write_legacy_bundle(writer, Some(bundle))
    }
}

impl DecodeBundle<TransparentEffectsBytes, Bundle<EffectsOnly, Zatoshis>>
    for Transparent<EffectsOnly>
{
    fn decode_bundle(
        effects: TransparentEffectsBytes,
        context: BundleContext,
    ) -> Result<Bundle<EffectsOnly, Zatoshis>, BundleCodecError> {
        if context.version() != TxVersion::V7 {
            return Err(incompatible_format());
        }
        validate_lock_time(&effects, context)?;
        effects
            .into_effects()?
            .ok_or_else(|| invalid_data("empty transparent effects"))
    }
}

impl DecodeSprout for Sprout {
    fn decode_sprout(
        wire: SproutBundleBytes,
        context: LegacySproutContext,
    ) -> Result<sprout::Bundle, BundleCodecError> {
        validate_sprout_format(&wire, context)?;
        Ok(wire.into_bundle()?)
    }
}

impl EncodeSprout for Sprout {
    fn encode_sprout(
        bundle: &sprout::Bundle,
        context: LegacySproutContext,
    ) -> Result<SproutBundleBytes, BundleCodecError> {
        let wire = bundle.to_bytes()?;
        validate_sprout_format(&wire, context)?;
        Ok(wire)
    }
}

impl WriteSprout for Sprout {
    fn write_sprout<W: Write>(
        bundle: &sprout::Bundle,
        context: LegacySproutContext,
        writer: W,
    ) -> io::Result<()> {
        validate_sprout_proofs(
            context,
            bundle
                .joinsplits
                .iter()
                .map(|js| matches!(js.proof, sprout::SproutProof::Groth(_))),
        )
        .map_err(write_error)?;
        SproutBundleBytes::write_components(
            writer,
            &bundle.joinsplits,
            &bundle.joinsplit_pubkey,
            &bundle.joinsplit_sig,
            |writer, js| js.write(writer),
        )
    }
}

impl DecodeBundle<SaplingWire, SaplingBundle<SaplingAuthorized, ZatBalance>>
    for Sapling<SaplingAuthorized>
{
    const UNSUPPORTED_SIGHASH_INFO: UnsupportedSighashInfoPolicy =
        UnsupportedSighashInfoPolicy::Retain;

    fn decode_bundle(
        wire: SaplingWire,
        context: BundleContext,
    ) -> Result<SaplingBundle<SaplingAuthorized, ZatBalance>, BundleCodecError> {
        match (context.version(), wire) {
            (TxVersion::V4, SaplingWire::V4(components, binding_sig)) => components
                .to_authorized(Some(binding_sig))?
                .ok_or_else(|| invalid_data("an empty Sapling bundle has no typed representation")),
            (TxVersion::V5 | TxVersion::V6, SaplingWire::V5OrV6(wire)) => Ok(wire.to_authorized()?),
            (TxVersion::V7, SaplingWire::V7(effects, auth)) => {
                Ok(auth.to_authorized(effects.effects(), effects.value_balance())?)
            }
            _ => Err(incompatible_format()),
        }
    }
}

impl EncodeBundle<SaplingWire, SaplingBundle<SaplingAuthorized, ZatBalance>>
    for Sapling<SaplingAuthorized>
{
    fn encode_bundle(
        bundle: &SaplingBundle<SaplingAuthorized, ZatBalance>,
        context: BundleContext,
    ) -> Result<SaplingWire, BundleCodecError> {
        match context.version() {
            TxVersion::V4 => Ok(SaplingWire::V4(
                V4SaplingBundleBytes::from_bundle(bundle),
                bundle.authorization().binding_sig.into(),
            )),
            TxVersion::V5 | TxVersion::V6 => {
                check_shared_sapling_anchors(bundle)?;
                Ok(SaplingWire::V5OrV6(SaplingBundleBytes::from_bundle(bundle)))
            }
            TxVersion::V7 => Ok(SaplingWire::V7(
                V7ShieldedEffects::new(
                    V7SaplingBundleBytes::from_bundle(bundle),
                    *bundle.value_balance(),
                ),
                V7SaplingAuthBytes::from_bundle(bundle)?,
            )),
            _ => Err(incompatible_format()),
        }
    }
}

#[cfg(feature = "sapling")]
impl WriteBundle<SaplingWire, SaplingBundle<SaplingAuthorized, ZatBalance>>
    for Sapling<SaplingAuthorized>
{
    fn write_contiguous_bundle<W: Write>(
        bundle: &SaplingBundle<SaplingAuthorized, ZatBalance>,
        context: BundleContext,
        mut writer: W,
    ) -> io::Result<()> {
        match context.version() {
            TxVersion::V4 => {
                writer.write_all(&bundle.value_balance().to_i64_le_bytes())?;
                Vector::write(&mut writer, bundle.shielded_spends(), |writer, spend| {
                    super::SaplingSpendV4Bytes::from_spend_v4(spend).write(writer)
                })?;
                Vector::write(writer, bundle.shielded_outputs(), |writer, output| {
                    sapling_codec::write_output_v4(writer, output)
                })
            }
            TxVersion::V5 | TxVersion::V6 => {
                check_shared_sapling_anchors(bundle)?;
                sapling_codec::write_v5_bundle(writer, Some(bundle))
            }
            _ => Err(write_error(incompatible_format())),
        }
    }
}

#[cfg(feature = "sapling")]
impl WriteV4Sapling<SaplingBundle<SaplingAuthorized, ZatBalance>> for Sapling<SaplingAuthorized> {
    fn write_v4_binding_sig<W: Write>(
        bundle: &SaplingBundle<SaplingAuthorized, ZatBalance>,
        context: BundleContext,
        mut writer: W,
    ) -> io::Result<()> {
        if context.version() == TxVersion::V4 {
            let signature = <[u8; 64]>::from(bundle.authorization().binding_sig);
            return writer.write_all(&signature);
        }
        Err(write_error(incompatible_format()))
    }
}

fn check_shared_sapling_anchors(
    bundle: &SaplingBundle<SaplingAuthorized, ZatBalance>,
) -> io::Result<()> {
    if let Some(first) = bundle.shielded_spends().first()
        && bundle
            .shielded_spends()
            .iter()
            .any(|spend| spend.anchor() != first.anchor())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "v5 and v6 Sapling serialization requires every spend to share one anchor",
        ));
    }
    Ok(())
}

impl
    DecodeBundle<V7ShieldedEffects<V7SaplingBundleBytes>, SaplingBundle<SaplingEffects, ZatBalance>>
    for Sapling<SaplingEffects>
{
    fn decode_bundle(
        wire: V7ShieldedEffects<V7SaplingBundleBytes>,
        context: BundleContext,
    ) -> Result<SaplingBundle<SaplingEffects, ZatBalance>, BundleCodecError> {
        if context.version() != TxVersion::V7 {
            return Err(incompatible_format());
        }
        Ok(sapling_codec::effects_from_v7_bytes(
            wire.effects(),
            wire.value_balance(),
        )?)
    }
}

impl<A: SaplingAuthorization> CheckV7Effects<SaplingBundle<A, ZatBalance>> for Sapling<A> {
    fn check_v7_effects(
        bundle: &SaplingBundle<A, ZatBalance>,
        context: BundleContext,
    ) -> Result<(), V7DigestError> {
        let spends = bundle.shielded_spends();
        let outputs = bundle.shielded_outputs();
        let mut anchors = spends
            .iter()
            .filter_map(|spend| -> Option<jubjub::Base> { (*spend.anchor()).into() });
        if let Some(first) = anchors.next()
            && anchors.any(|anchor| anchor != first)
        {
            return Err(V7DigestError::InconsistentSaplingAnchors);
        }
        check_effect_size(
            !spends.is_empty() || !outputs.is_empty(),
            context,
            |counter| V7SaplingBundleBytes::count_effects(counter, spends.len(), outputs.len()),
        )
    }
}

macro_rules! impl_orchard_codecs {
    ($part:ident, $pool:ident, $v7_version:ident) => {
        impl DecodeBundle<OrchardWire, OrchardBundle<OrchardAuthorized, ZatBalance>>
            for $part<OrchardAuthorized>
        {
            const UNSUPPORTED_SIGHASH_INFO: UnsupportedSighashInfoPolicy =
                UnsupportedSighashInfoPolicy::Retain;

            fn decode_bundle(
                wire: OrchardWire,
                context: BundleContext,
            ) -> Result<OrchardBundle<OrchardAuthorized, ZatBalance>, BundleCodecError> {
                let pool = ValuePool::$pool;
                validate_orchard_format(&wire, context, pool == ValuePool::Orchard)?;
                let version = orchard_codec::bundle_version_for_branch(context.branch_id(), pool);
                match wire {
                    OrchardWire::V5OrV6(wire) => Ok(wire.into_authorized(version)?),
                    OrchardWire::V7(effects, auth) => Ok(auth.into_authorized(
                        effects.effects(),
                        effects.value_balance(),
                        version,
                    )?),
                }
            }
        }

        impl EncodeBundle<OrchardWire, OrchardBundle<OrchardAuthorized, ZatBalance>>
            for $part<OrchardAuthorized>
        {
            fn encode_bundle(
                bundle: &OrchardBundle<OrchardAuthorized, ZatBalance>,
                context: BundleContext,
            ) -> Result<OrchardWire, BundleCodecError> {
                check_native_orchard_slot(bundle.bundle_version(), ValuePool::$pool)?;
                match context.version() {
                    TxVersion::V5 if ValuePool::$pool == ValuePool::Orchard => {
                        Ok(OrchardWire::V5OrV6(orchard_codec::bundle_to_bytes(bundle)?))
                    }
                    TxVersion::V6 => {
                        orchard_codec::check_v6_bundle_version(bundle.bundle_version())?;
                        Ok(OrchardWire::V5OrV6(orchard_codec::bundle_to_bytes(bundle)?))
                    }
                    TxVersion::V7 => {
                        let (effects, auth) = orchard_codec::v7_bundle_to_bytes(bundle)?;
                        Ok(OrchardWire::V7(
                            V7ShieldedEffects::new(effects, *bundle.value_balance()),
                            auth,
                        ))
                    }
                    _ => Err(incompatible_format()),
                }
            }
        }

        impl WriteBundle<OrchardWire, OrchardBundle<OrchardAuthorized, ZatBalance>>
            for $part<OrchardAuthorized>
        {
            fn write_contiguous_bundle<W: Write>(
                bundle: &OrchardBundle<OrchardAuthorized, ZatBalance>,
                context: BundleContext,
                writer: W,
            ) -> io::Result<()> {
                check_native_orchard_slot(bundle.bundle_version(), ValuePool::$pool)?;
                match context.version() {
                    TxVersion::V5 if ValuePool::$pool == ValuePool::Orchard => {
                        orchard_codec::write_v5_bundle(Some(bundle), writer)
                    }
                    TxVersion::V6 => orchard_codec::write_v6_bundle(Some(bundle), writer),
                    _ => Err(write_error(incompatible_format())),
                }
            }
        }

        impl
            DecodeBundle<
                V7ShieldedEffects<V7OrchardBundleBytes>,
                OrchardBundle<OrchardEffects, ZatBalance>,
            > for $part<OrchardEffects>
        {
            fn decode_bundle(
                wire: V7ShieldedEffects<V7OrchardBundleBytes>,
                context: BundleContext,
            ) -> Result<OrchardBundle<OrchardEffects, ZatBalance>, BundleCodecError> {
                if context.version() != TxVersion::V7 {
                    return Err(incompatible_format());
                }
                Ok(orchard_codec::effects_from_v7_bytes(
                    wire.effects(),
                    wire.value_balance(),
                    BundleVersion::$v7_version(),
                )?)
            }
        }

        impl<A: OrchardAuthorization> CheckV7Effects<OrchardBundle<A, ZatBalance>> for $part<A> {
            fn check_v7_effects(
                bundle: &OrchardBundle<A, ZatBalance>,
                context: BundleContext,
            ) -> Result<(), V7DigestError> {
                if bundle.bundle_version() != BundleVersion::$v7_version() {
                    return Err(V7DigestError::EffectsVersionMismatch);
                }
                let actions = bundle.actions().len();
                check_effect_size(actions != 0, context, |counter| {
                    V7OrchardBundleBytes::count_effects(counter, actions)
                })
            }
        }
    };
}

impl_orchard_codecs!(Orchard, Orchard, orchard_v3);

impl_orchard_codecs!(Ironwood, Ironwood, ironwood_v3);

fn check_native_orchard_slot(version: BundleVersion, pool: ValuePool) -> io::Result<()> {
    if version.value_pool() != pool {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Orchard-protocol bundle version does not match the transaction slot",
        ));
    }
    Ok(())
}

pub(super) fn validate_sprout_format(
    wire: &SproutBundleBytes,
    context: LegacySproutContext,
) -> Result<(), BundleCodecError> {
    validate_sprout_proofs(
        context,
        wire.joinsplits()
            .iter()
            .map(|js| matches!(js.proof(), SproutProofBytes::Groth(_))),
    )
}

fn validate_sprout_proofs(
    context: LegacySproutContext,
    mut proofs_are_groth: impl ExactSizeIterator<Item = bool>,
) -> Result<(), BundleCodecError> {
    let version = context.version();
    if !version.has_sprout() {
        return Err(incompatible_format());
    }
    if proofs_are_groth.len() == 0 {
        return Err(invalid_data("a present Sprout bundle requires JoinSplits"));
    }
    if proofs_are_groth.any(|is_groth| is_groth != version.has_sapling()) {
        return Err(invalid_data(
            "Sprout JoinSplit proof type does not match the transaction version",
        ));
    }
    Ok(())
}

fn incompatible_format() -> BundleCodecError {
    invalid_data("bundle encoding does not match the transaction version")
}

fn invalid_data(message: &'static str) -> BundleCodecError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn write_error(error: BundleCodecError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}
