use core::convert::Infallible;

use ::transparent::bundle::{Authorization, Authorized, Bundle};
use blake2b_simd::Hash;
use corez::io::{self, Write};
use zcash_encoding::{CompactSize, Vector};
use zcash_protocol::{constants::MAX_BLOCK_BYTES, value::Zatoshis};

use super::{
    SaplingOutputDigestParts, SaplingSpendDigestParts, TransparentDigests, TxVersion,
    V7DigestError, ZCASH_PQ_EFFECTS_PERSONALIZATION, hash_sapling_effects_parts,
    hash_v7_ironwood_auth_bytes, hash_v7_ironwood_effects_bytes, hash_v7_orchard_auth_bytes,
    hash_v7_orchard_effects_bytes, hash_v7_sapling_auth_bytes, hash_v7_sapling_effects_bytes,
    hash_v7_transparent_auth, hash_v7_transparent_auth_bytes, hasher, legacy_orchard_auth_bytes,
    legacy_orchard_effects_bytes, legacy_sapling_auth_bytes, legacy_sapling_effects_bytes,
    legacy_transparent_auth_bytes, sapling_auth_personalization, transparent_digests,
    transparent_digests_from_effects, transparent_witness_digest,
};
use crate::transaction::{
    bytes::{
        CheckedShieldedBundle, CheckedTransparentBundle, PqOutputBytes, TransparentEffectsBytes,
        V7OrchardBundleBytes, V7SaplingBundleBytes,
    },
    components::{GROTH_PROOF_SIZE, transparent::write_script},
    parts::{
        Absent, AuthDigest, BundleContext, ByteIronwood, ByteOrchard, ByteSapling, ByteTransparent,
        CheckV7Effects, OrchardWire, SaplingWire, ShieldedEffectDigest, Transparent,
        TransparentEffectDigest, TransparentEffects, TransparentWire, V7ByteIronwoodEffects,
        V7ByteOrchardEffects, V7ByteSaplingEffects, V7ByteTransparentEffects, V7ShieldedEffects,
    },
    zip248::{BundleType, BundleVariant, V7_SIGHASH_V0_INFO_WIRE},
};

#[cfg(feature = "sapling")]
use zcash_protocol::value::ZatBalance;
#[cfg(feature = "orchard")]
use {
    super::{hash_orchard_txid_data, hash_v7_ironwood_auth, hash_v7_orchard_auth},
    crate::transaction::parts::{Ironwood, Orchard},
    ::orchard::{
        ValuePool,
        bundle::{self as orchard, BundleVersion, TxVersion as OrchardTxVersion},
    },
};
#[cfg(feature = "sapling")]
use {
    super::{
        hash_sapling_txid_data, hash_v7_sapling_auth, hash_v7_sapling_effects,
        sapling_witness_digest,
    },
    crate::transaction::parts::Sapling,
};

impl TransparentEffectDigest for Absent {
    fn effect_digest(
        bundle: &Infallible,
        _: BundleContext,
    ) -> Result<TransparentDigests<Hash>, V7DigestError> {
        match *bundle {}
    }
}

impl ShieldedEffectDigest<Infallible> for Absent {
    fn effect_digest(bundle: &Infallible, _: BundleContext) -> Result<Hash, V7DigestError> {
        match *bundle {}
    }
}

impl AuthDigest<Infallible> for Absent {
    fn auth_digest(bundle: &Infallible, _: BundleContext) -> Result<Option<Hash>, V7DigestError> {
        match *bundle {}
    }
}

// Validate the serialized size independently of the (often different) hash preimage.
#[derive(Default)]
struct PayloadSize(usize);

impl PayloadSize {
    fn add(&mut self, len: usize) -> io::Result<()> {
        self.0 = self.0.saturating_add(len);
        if self.0 > MAX_BLOCK_BYTES {
            Err(io::ErrorKind::InvalidInput.into())
        } else {
            Ok(())
        }
    }

    fn count(&mut self, n: usize) -> io::Result<()> {
        CompactSize::write(self, n)
    }
}

impl Write for PayloadSize {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.add(bytes.len())?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_encoding(
    context: BundleContext,
    auth: bool,
    measure: impl FnOnce(&mut PayloadSize) -> io::Result<()>,
) -> Result<(), V7DigestError> {
    let mut size = PayloadSize::default();
    let key = context.bundle_id();
    measure(&mut size).map_err(|_| match (auth, size.0 > MAX_BLOCK_BYTES) {
        (false, false) => V7DigestError::InvalidEffectsEncoding { key },
        (false, true) => V7DigestError::EffectPayloadTooLarge { key },
        (true, false) => V7DigestError::InvalidAuthEncoding { key },
        (true, true) => V7DigestError::AuthPayloadTooLarge { key },
    })
}

fn check_slot(context: BundleContext, pool: BundleType) -> Result<(), V7DigestError> {
    if context.bundle_id().bundle_type() == pool
        && context.bundle_id().bundle_variant() == BundleVariant::DEFAULT
    {
        Ok(())
    } else {
        Err(V7DigestError::EffectsVersionMismatch)
    }
}

fn check_empty(context: BundleContext, empty: bool) -> Result<(), V7DigestError> {
    if empty && context.version() == TxVersion::V7 {
        Err(V7DigestError::EmptyEffectBundle {
            bundle_type: context.bundle_id().bundle_type(),
        })
    } else {
        Ok(())
    }
}

fn check_output_script(size: &mut PayloadSize, len: usize) -> io::Result<()> {
    size.add(size_of::<i64>())?;
    size.count(len)?;
    size.add(len)
}

/// The wire outpoint hash, output index, and input sequence.
const TRANSPARENT_INPUT_EFFECTS_SIZE: usize = 32 + 2 * size_of::<u32>();

fn v7_transparent_digests<P: TransparentEffects>(
    bundle: &P::Bundle,
    lock_time: u32,
) -> TransparentDigests<Hash> {
    let mut pq = hasher(ZCASH_PQ_EFFECTS_PERSONALIZATION);
    Vector::write_sized(&mut pq, P::pq_input_effects(bundle), |w, input| {
        input.write(w)
    })
    .expect("validated PQ input list encodes to the hasher");
    Vector::write_sized(&mut pq, P::pq_outputs(bundle), |w, output| {
        PqOutputBytes::from(output).write(w)
    })
    .expect("validated PQ output list encodes to the hasher");
    let legacy = transparent_digests_from_effects::<P>(bundle);
    TransparentDigests::from_v7_parts(
        legacy.prevouts_digest,
        legacy.sequence_digest,
        legacy.outputs_digest,
        pq.finalize(),
        (P::legacy_input_effects(bundle).len() != 0 || P::pq_input_effects(bundle).len() != 0)
            .then_some(lock_time),
    )
}

impl<A: Authorization> TransparentEffectDigest for Transparent<A> {
    fn effect_digest(
        bundle: &Self::Bundle,
        context: BundleContext,
    ) -> Result<TransparentDigests<Hash>, V7DigestError> {
        check_slot(context, BundleType::TRANSPARENT)?;
        let v7 = context.version() == TxVersion::V7;
        if v7 {
            Self::check_v7_effects(bundle, context)?;
            Ok(v7_transparent_digests::<Self>(bundle, context.lock_time()))
        } else {
            if bundle.has_pq() {
                return Err(V7DigestError::EffectsVersionMismatch);
            }
            check_encoding(context, false, |size| {
                size.count(bundle.vin().len())?;
                size.add(
                    bundle
                        .vin()
                        .len()
                        .saturating_mul(TRANSPARENT_INPUT_EFFECTS_SIZE),
                )?;
                size.count(bundle.vout().len())?;
                for output in bundle.vout() {
                    check_output_script(size, output.script_pubkey().0.0.len())?;
                }
                Ok(())
            })?;
            Ok(transparent_digests(bundle))
        }
    }
}

impl AuthDigest<Bundle<Authorized, Zatoshis>> for Transparent<Authorized> {
    fn auth_digest(
        bundle: &Bundle<Authorized, Zatoshis>,
        context: BundleContext,
    ) -> Result<Option<Hash>, V7DigestError> {
        check_slot(context, BundleType::TRANSPARENT)?;
        let v7 = context.version() == TxVersion::V7;
        if !v7 && bundle.has_pq() {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        if !bundle.has_inputs() {
            return Ok(None);
        }
        check_encoding(context, true, |size| {
            for input in bundle.vin() {
                if v7 {
                    size.add(V7_SIGHASH_V0_INFO_WIRE.len())?;
                }
                write_script(&mut *size, input.script_sig())?;
            }
            for input in bundle.pq_inputs() {
                size.add(V7_SIGHASH_V0_INFO_WIRE.len())?;
                write_script(&mut *size, input.script_sig())?;
            }
            Ok(())
        })?;
        Ok(Some(if v7 {
            hash_v7_transparent_auth(Some(bundle))
        } else {
            transparent_witness_digest(Some(bundle))
        }))
    }
}

impl TransparentEffectDigest for ByteTransparent {
    fn effect_digest(
        checked: &Self::Bundle,
        context: BundleContext,
    ) -> Result<TransparentDigests<Hash>, V7DigestError> {
        check_slot(context, BundleType::TRANSPARENT)?;
        match checked.wire() {
            TransparentWire::Legacy(bundle) if context.version() != TxVersion::V7 => {
                check_encoding(context, false, |size| {
                    size.count(bundle.inputs().len())?;
                    size.add(
                        bundle
                            .inputs()
                            .len()
                            .saturating_mul(TRANSPARENT_INPUT_EFFECTS_SIZE),
                    )?;
                    size.count(bundle.outputs().len())?;
                    for output in bundle.outputs() {
                        output.write(&mut *size)?;
                    }
                    Ok(())
                })?;
                Ok(transparent_digests_from_effects::<Self>(checked))
            }
            TransparentWire::V7(_) if context.version() == TxVersion::V7 => {
                Self::check_v7_effects(checked, context)?;
                Ok(v7_transparent_digests::<Self>(checked, context.lock_time()))
            }
            _ => Err(V7DigestError::EffectsVersionMismatch),
        }
    }
}

impl TransparentEffectDigest for V7ByteTransparentEffects {
    fn effect_digest(
        bundle: &CheckedTransparentBundle<TransparentEffectsBytes>,
        context: BundleContext,
    ) -> Result<TransparentDigests<Hash>, V7DigestError> {
        check_slot(context, BundleType::TRANSPARENT)?;
        Self::check_v7_effects(bundle, context)?;
        Ok(v7_transparent_digests::<Self>(bundle, context.lock_time()))
    }
}

impl AuthDigest<CheckedTransparentBundle<TransparentWire>> for ByteTransparent {
    fn auth_digest(
        bundle: &CheckedTransparentBundle<TransparentWire>,
        context: BundleContext,
    ) -> Result<Option<Hash>, V7DigestError> {
        check_slot(context, BundleType::TRANSPARENT)?;
        match bundle.wire() {
            TransparentWire::Legacy(bundle) if context.version() != TxVersion::V7 => {
                check_encoding(context, true, |size| {
                    for input in bundle.inputs() {
                        input.script_sig().write(&mut *size)?;
                    }
                    Ok(())
                })?;
                Ok((!bundle.inputs().is_empty()).then(|| legacy_transparent_auth_bytes(bundle)))
            }
            TransparentWire::V7(bundle) if context.version() == TxVersion::V7 => {
                match bundle.auth() {
                    Some(auth) if auth.validate_for(bundle.effects()).is_ok() => {
                        check_encoding(context, true, |size| auth.write(size))?;
                        Ok(Some(hash_v7_transparent_auth_bytes(auth)))
                    }
                    None if !bundle.effects().has_inputs() => Ok(None),
                    _ => Err(V7DigestError::InvalidAuthEncoding {
                        key: context.bundle_id(),
                    }),
                }
            }
            _ => Err(V7DigestError::EffectsVersionMismatch),
        }
    }
}

/// Serialized Sapling effect sizes, excluding a legacy spend anchor.
const SAPLING_SPEND_EFFECTS_SIZE: usize = 3 * 32;
const SAPLING_OUTPUT_EFFECTS_SIZE: usize = 3 * 32 + 580 + 80;
/// Serialized V7 Orchard effect size of one action.
const ORCHARD_ACTION_EFFECTS_SIZE: usize = 5 * 32 + 580 + 80;
const ANCHOR_SIZE: usize = 32;
const SIGNATURE_SIZE: usize = 64;

fn check_sapling_effects(
    context: BundleContext,
    spends: usize,
    outputs: usize,
) -> Result<(), V7DigestError> {
    check_empty(context, spends == 0 && outputs == 0)?;
    check_encoding(context, false, |size| {
        size.count(spends)?;
        size.add(spends.saturating_mul(SAPLING_SPEND_EFFECTS_SIZE))?;
        size.count(outputs)?;
        size.add(outputs.saturating_mul(SAPLING_OUTPUT_EFFECTS_SIZE))?;
        if context.version() != TxVersion::V7 {
            if spends != 0 && context.version() != TxVersion::V6 {
                let anchors = if context.version() == TxVersion::V4 {
                    spends
                } else {
                    1
                };
                size.add(ANCHOR_SIZE.saturating_mul(anchors))?;
            }
            size.add(size_of::<i64>())?;
        }
        Ok(())
    })
}

impl ShieldedEffectDigest<CheckedShieldedBundle<SaplingWire>> for ByteSapling {
    fn effect_digest(
        bundle: &CheckedShieldedBundle<SaplingWire>,
        context: BundleContext,
    ) -> Result<Hash, V7DigestError> {
        check_slot(context, BundleType::SAPLING)?;
        match bundle.wire() {
            SaplingWire::V4(bundle, _) if context.version() == TxVersion::V4 => {
                check_sapling_effects(context, bundle.spends().len(), bundle.outputs().len())?;
                hash_sapling_effects_parts(
                    TxVersion::V4,
                    bundle.value_balance(),
                    bundle.spends().iter().map(|spend| SaplingSpendDigestParts {
                        cv: *spend.cv(),
                        anchor: Some(*spend.anchor()),
                        nullifier: *spend.nullifier(),
                        rk: *spend.rk(),
                    }),
                    bundle
                        .outputs()
                        .iter()
                        .map(|output| SaplingOutputDigestParts {
                            cv: *output.cv(),
                            cmu: *output.cmu(),
                            ephemeral_key: *output.ephemeral_key(),
                            enc_ciphertext: *output.enc_ciphertext(),
                            out_ciphertext: *output.out_ciphertext(),
                        }),
                )
            }
            SaplingWire::V5OrV6(bundle)
                if matches!(context.version(), TxVersion::V5 | TxVersion::V6) =>
            {
                check_sapling_effects(context, bundle.spends().len(), bundle.outputs().len())?;
                legacy_sapling_effects_bytes(context.version(), bundle)
            }
            SaplingWire::V7(bundle, _) => V7ByteSaplingEffects::effect_digest(bundle, context),
            _ => Err(V7DigestError::EffectsVersionMismatch),
        }
    }
}

impl ShieldedEffectDigest<V7ShieldedEffects<V7SaplingBundleBytes>> for V7ByteSaplingEffects {
    fn effect_digest(
        bundle: &V7ShieldedEffects<V7SaplingBundleBytes>,
        context: BundleContext,
    ) -> Result<Hash, V7DigestError> {
        check_slot(context, BundleType::SAPLING)?;
        if context.version() != TxVersion::V7 {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        Self::check_v7_effects(bundle, context)?;
        Ok(hash_v7_sapling_effects_bytes(bundle.effects()))
    }
}

impl AuthDigest<CheckedShieldedBundle<SaplingWire>> for ByteSapling {
    fn auth_digest(
        bundle: &CheckedShieldedBundle<SaplingWire>,
        context: BundleContext,
    ) -> Result<Option<Hash>, V7DigestError> {
        check_slot(context, BundleType::SAPLING)?;
        match bundle.wire() {
            SaplingWire::V4(bundle, binding_sig) if context.version() == TxVersion::V4 => {
                check_encoding(context, true, |size| {
                    size.add(
                        bundle
                            .spends()
                            .len()
                            .saturating_mul(GROTH_PROOF_SIZE + SIGNATURE_SIZE),
                    )?;
                    size.add(bundle.outputs().len().saturating_mul(GROTH_PROOF_SIZE))?;
                    size.add(SIGNATURE_SIZE)
                })?;
                let mut h = hasher(sapling_auth_personalization(TxVersion::V4));
                for spend in bundle.spends() {
                    h.write_all(spend.zkproof()).unwrap();
                }
                for spend in bundle.spends() {
                    h.write_all(spend.spend_auth_sig()).unwrap();
                }
                for output in bundle.outputs() {
                    h.write_all(output.zkproof()).unwrap();
                }
                h.write_all(binding_sig).unwrap();
                Ok(Some(h.finalize()))
            }
            SaplingWire::V5OrV6(bundle)
                if matches!(context.version(), TxVersion::V5 | TxVersion::V6) =>
            {
                check_encoding(context, true, |size| {
                    size.add(size_of_val(bundle.spend_proofs()))?;
                    size.add(size_of_val(bundle.spend_auth_sigs()))?;
                    size.add(size_of_val(bundle.output_proofs()))?;
                    size.add(bundle.binding_sig().map_or(0, size_of_val))?;
                    if context.version() == TxVersion::V6 {
                        size.add(bundle.anchor().map_or(0, size_of_val))?;
                    }
                    Ok(())
                })?;
                Ok(Some(legacy_sapling_auth_bytes(context.version(), bundle)))
            }
            SaplingWire::V7(effects, auth) if context.version() == TxVersion::V7 => {
                if effects.effects().spends().len() != auth.spend_proofs().len()
                    || effects.effects().outputs().len() != auth.output_proofs().len()
                {
                    return Err(V7DigestError::InvalidAuthEncoding {
                        key: context.bundle_id(),
                    });
                }
                check_encoding(context, true, |size| auth.write_auth(size))?;
                Ok(Some(hash_v7_sapling_auth_bytes(auth)))
            }
            _ => Err(V7DigestError::EffectsVersionMismatch),
        }
    }
}

fn check_orchard_effects(context: BundleContext, actions: usize) -> Result<(), V7DigestError> {
    check_empty(context, actions == 0)?;
    check_encoding(context, false, |size| {
        size.count(actions)?;
        size.add(actions.saturating_mul(ORCHARD_ACTION_EFFECTS_SIZE))?;
        size.add(size_of::<u8>())?;
        if context.version() != TxVersion::V7 {
            size.add(size_of::<i64>())?;
            if context.version() == TxVersion::V5 {
                size.add(ANCHOR_SIZE)?;
            }
        }
        Ok(())
    })
}

macro_rules! impl_byte_orchard_digests {
    ($part:ident, $effects_part:ident, $slot:expr, $ironwood:expr, $v7_effects:ident, $v7_auth:ident) => {
        impl ShieldedEffectDigest<V7ShieldedEffects<V7OrchardBundleBytes>> for $effects_part {
            fn effect_digest(
                bundle: &V7ShieldedEffects<V7OrchardBundleBytes>,
                context: BundleContext,
            ) -> Result<Hash, V7DigestError> {
                check_slot(context, $slot)?;
                if context.version() != TxVersion::V7 {
                    return Err(V7DigestError::EffectsVersionMismatch);
                }
                Self::check_v7_effects(bundle, context)?;
                Ok($v7_effects(bundle.effects()))
            }
        }

        impl ShieldedEffectDigest<CheckedShieldedBundle<OrchardWire>> for $part {
            fn effect_digest(
                bundle: &CheckedShieldedBundle<OrchardWire>,
                context: BundleContext,
            ) -> Result<Hash, V7DigestError> {
                check_slot(context, $slot)?;
                match bundle.wire() {
                    OrchardWire::V5OrV6(bundle)
                        if context.version() == TxVersion::V6
                            || (!$ironwood && context.version() == TxVersion::V5) =>
                    {
                        check_orchard_effects(context, bundle.actions().len())?;
                        Ok(legacy_orchard_effects_bytes(
                            context.version(),
                            $ironwood,
                            bundle,
                        ))
                    }
                    OrchardWire::V7(effects, _) => $effects_part::effect_digest(effects, context),
                    _ => Err(V7DigestError::EffectsVersionMismatch),
                }
            }
        }

        impl AuthDigest<CheckedShieldedBundle<OrchardWire>> for $part {
            fn auth_digest(
                bundle: &CheckedShieldedBundle<OrchardWire>,
                context: BundleContext,
            ) -> Result<Option<Hash>, V7DigestError> {
                check_slot(context, $slot)?;
                match bundle.wire() {
                    OrchardWire::V5OrV6(bundle)
                        if context.version() == TxVersion::V6
                            || (!$ironwood && context.version() == TxVersion::V5) =>
                    {
                        check_encoding(context, true, |size| {
                            size.count(bundle.proof().len())?;
                            size.add(bundle.proof().len())?;
                            size.add(size_of_val(bundle.spend_auth_sigs()))?;
                            size.add(size_of_val(bundle.binding_sig()))?;
                            if context.version() == TxVersion::V6 {
                                size.add(ANCHOR_SIZE)?;
                            }
                            Ok(())
                        })?;
                        Ok(Some(legacy_orchard_auth_bytes(
                            context.version(),
                            $ironwood,
                            bundle,
                        )))
                    }
                    OrchardWire::V7(effects, auth) if context.version() == TxVersion::V7 => {
                        if effects.effects().actions().len() != auth.spend_auth_sigs().len() {
                            return Err(V7DigestError::InvalidAuthEncoding {
                                key: context.bundle_id(),
                            });
                        }
                        check_encoding(context, true, |size| auth.write_auth(size))?;
                        Ok(Some($v7_auth(auth)))
                    }
                    _ => Err(V7DigestError::EffectsVersionMismatch),
                }
            }
        }
    };
}

impl_byte_orchard_digests!(
    ByteOrchard,
    V7ByteOrchardEffects,
    BundleType::ORCHARD,
    false,
    hash_v7_orchard_effects_bytes,
    hash_v7_orchard_auth_bytes
);
impl_byte_orchard_digests!(
    ByteIronwood,
    V7ByteIronwoodEffects,
    BundleType::IRONWOOD,
    true,
    hash_v7_ironwood_effects_bytes,
    hash_v7_ironwood_auth_bytes
);

#[cfg(feature = "sapling")]
impl<A: sapling::bundle::Authorization> ShieldedEffectDigest<sapling::Bundle<A, ZatBalance>>
    for Sapling<A>
{
    fn effect_digest(
        bundle: &sapling::Bundle<A, ZatBalance>,
        context: BundleContext,
    ) -> Result<Hash, V7DigestError> {
        check_slot(context, BundleType::SAPLING)?;
        if !context.version().has_sapling() {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        let spends = bundle.shielded_spends();
        if context.version() == TxVersion::V7 {
            Self::check_v7_effects(bundle, context)?;
        } else {
            check_sapling_effects(context, spends.len(), bundle.shielded_outputs().len())?;
        }
        if context.version() == TxVersion::V5 {
            let mut anchors = spends
                .iter()
                .map(|spend| Into::<Option<jubjub::Base>>::into(*spend.anchor()));
            if let Some(first) = anchors.next() {
                let first = first.ok_or(V7DigestError::MissingEffectingAnchor)?;
                if anchors.any(|anchor| anchor != Some(first)) {
                    return Err(V7DigestError::InconsistentSaplingAnchors);
                }
            }
        }
        if context.version() == TxVersion::V7 {
            Ok(hash_v7_sapling_effects(bundle))
        } else {
            hash_sapling_txid_data(context.version(), bundle)
        }
    }
}

#[cfg(feature = "sapling")]
impl AuthDigest<sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>
    for Sapling<sapling::bundle::Authorized>
{
    fn auth_digest(
        bundle: &sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
        context: BundleContext,
    ) -> Result<Option<Hash>, V7DigestError> {
        check_slot(context, BundleType::SAPLING)?;
        if !context.version().has_sapling() {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        let spends = bundle.shielded_spends();
        let outputs = bundle.shielded_outputs();
        check_empty(context, spends.is_empty() && outputs.is_empty())?;
        if context.version() != TxVersion::V4
            && spends
                .first()
                .is_some_and(|first| spends.iter().any(|spend| spend.anchor() != first.anchor()))
        {
            return Err(V7DigestError::InconsistentSaplingAnchors);
        }
        let v7 = context.version() == TxVersion::V7;
        let sig_size = SIGNATURE_SIZE + if v7 { V7_SIGHASH_V0_INFO_WIRE.len() } else { 0 };
        check_encoding(context, true, |size| {
            if !spends.is_empty() && matches!(context.version(), TxVersion::V6 | TxVersion::V7) {
                size.add(ANCHOR_SIZE)?;
            }
            size.add(spends.len().saturating_mul(GROTH_PROOF_SIZE + sig_size))?;
            size.add(outputs.len().saturating_mul(GROTH_PROOF_SIZE))?;
            size.add(sig_size)
        })?;
        Ok(Some(if v7 {
            hash_v7_sapling_auth(Some(bundle))
        } else {
            sapling_witness_digest(context.version(), Some(bundle))
        }))
    }
}

#[cfg(feature = "orchard")]
fn check_native_orchard_format(
    version: TxVersion,
    pool: ValuePool,
    bundle: BundleVersion,
) -> Result<(), V7DigestError> {
    // These are encoding rules, independent of when the transaction is activated.
    let matches_slot = match (version, pool) {
        (TxVersion::V5, ValuePool::Orchard) => bundle.value_pool() == ValuePool::Orchard,
        (TxVersion::V6 | TxVersion::V7, ValuePool::Orchard) => {
            bundle == BundleVersion::orchard_v3()
        }
        (TxVersion::V6 | TxVersion::V7, ValuePool::Ironwood) => {
            bundle == BundleVersion::ironwood_v3()
        }
        _ => false,
    };
    matches_slot
        .then_some(())
        .ok_or(V7DigestError::EffectsVersionMismatch)
}

#[cfg(feature = "orchard")]
macro_rules! impl_native_orchard_digests {
    ($part:ident, $slot:expr, $pool:expr, $v7_auth:ident) => {
        impl<A: orchard::Authorization>
            ShieldedEffectDigest<orchard::Bundle<A, zcash_protocol::value::ZatBalance>>
            for $part<A>
        {
            fn effect_digest(
                bundle: &orchard::Bundle<A, zcash_protocol::value::ZatBalance>,
                context: BundleContext,
            ) -> Result<Hash, V7DigestError> {
                check_slot(context, $slot)?;
                let version = context.version();
                check_native_orchard_format(version, $pool, bundle.bundle_version())?;
                if version == TxVersion::V7 {
                    Self::check_v7_effects(bundle, context)?;
                } else {
                    check_orchard_effects(context, bundle.actions().len())?;
                }
                hash_orchard_txid_data(version, $pool, bundle)
            }
        }

        impl AuthDigest<orchard::Bundle<orchard::Authorized, zcash_protocol::value::ZatBalance>>
            for $part<orchard::Authorized>
        {
            fn auth_digest(
                bundle: &orchard::Bundle<orchard::Authorized, zcash_protocol::value::ZatBalance>,
                context: BundleContext,
            ) -> Result<Option<Hash>, V7DigestError> {
                check_slot(context, $slot)?;
                let version = context.version();
                check_native_orchard_format(version, $pool, bundle.bundle_version())?;
                let v7 = version == TxVersion::V7;
                let actions = bundle.actions().len();
                let proof_len = bundle.authorization().proof().as_ref().len();
                let sig_size = SIGNATURE_SIZE + if v7 { V7_SIGHASH_V0_INFO_WIRE.len() } else { 0 };
                check_encoding(context, true, |size| {
                    size.count(proof_len)?;
                    size.add(proof_len)?;
                    size.add(sig_size.saturating_mul(actions.saturating_add(1)))?;
                    if matches!(version, TxVersion::V6 | TxVersion::V7) {
                        size.add(ANCHOR_SIZE)?;
                    }
                    Ok(())
                })?;
                if v7 && proof_len != ::orchard::Proof::expected_proof_size(actions) {
                    return Err(V7DigestError::InvalidAuthEncoding {
                        key: context.bundle_id(),
                    });
                }
                let digest = if v7 {
                    $v7_auth(Some(bundle))
                } else {
                    let tx_version = if version == TxVersion::V5 {
                        OrchardTxVersion::V5
                    } else {
                        OrchardTxVersion::V6
                    };
                    bundle
                        .authorizing_commitment(tx_version)
                        .map_err(|_| V7DigestError::InvalidAuthEncoding {
                            key: context.bundle_id(),
                        })?
                        .0
                };
                Ok(Some(digest))
            }
        }
    };
}

#[cfg(feature = "orchard")]
impl_native_orchard_digests!(
    Orchard,
    BundleType::ORCHARD,
    ValuePool::Orchard,
    hash_v7_orchard_auth
);
#[cfg(feature = "orchard")]
impl_native_orchard_digests!(
    Ironwood,
    BundleType::IRONWOOD,
    ValuePool::Ironwood,
    hash_v7_ironwood_auth
);

#[cfg(test)]
mod tests {
    use alloc::vec;

    use transparent::{
        address::Script,
        bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    };
    use zcash_protocol::{consensus::BranchId, constants::MAX_BLOCK_BYTES, value::Zatoshis};

    use super::{AuthDigest, BundleContext, Transparent, TransparentEffectDigest, V7DigestError};
    use crate::transaction::{TxVersion, bytes::V7EffectBundleBytes};

    #[test]
    fn transparent_capabilities_bound_effects_and_auth_independently() {
        let key = V7EffectBundleBytes::TRANSPARENT_ID;
        let context = BundleContext::new(TxVersion::V7, BranchId::Nu8, key, 0);
        let large_script = Script(zcash_script::script::Code(vec![0; MAX_BLOCK_BYTES]));
        let bundle = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(OutPoint::fake(), large_script.clone(), 0)],
            vec![],
            Authorized,
        );
        assert!(Transparent::<Authorized>::effect_digest(&bundle, context).is_ok());
        assert!(matches!(
            Transparent::<Authorized>::auth_digest(&bundle, context),
            Err(V7DigestError::AuthPayloadTooLarge { key: actual }) if actual == key
        ));
        let bundle = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(OutPoint::fake(), Script::default(), 0)],
            vec![TxOut::new(Zatoshis::ZERO, large_script)],
            Authorized,
        );
        assert!(matches!(
            Transparent::<Authorized>::effect_digest(&bundle, context),
            Err(V7DigestError::EffectPayloadTooLarge { key: actual }) if actual == key
        ));
        assert!(Transparent::<Authorized>::auth_digest(&bundle, context).is_ok());
    }
}
