use alloc::{vec, vec::Vec};

use blake2b_simd::Hash;
use transparent::bundle::{Authorized, EffectsOnly};
use zcash_protocol::{TxId, consensus::BranchId};

use super::*;
use crate::transaction::{
    TransactionData, TransparentDigests, TxVersion,
    bytes::{
        LegacyTransparentBundleBytes, LegacyTransparentInputBytes, PqOutputBytes, SighashInfo,
        TransparentAuthBytes, TransparentBundleBytes, TransparentEffectsBytes,
        TransparentInputAuthBytes, TransparentOutPointBytes, TransparentOutputBytes,
        TransparentOutputValueBytes, TransparentScriptBytes,
    },
    parts::{
        BundleContext, BundleSet, Bundles, ByteTransparent, DecodeBundle, TransparentEffectDigest,
        TransparentWire, V7ByteTransparentEffects,
    },
    sighash::TransparentSigningData,
    txid::transparent_digests_bytes,
    zip248::{BundleId, BundleType, BundleVariant, V7DigestError},
};

const LOCK_TIME: u32 = 17;

fn context(version: TxVersion) -> BundleContext {
    BundleContext::new(
        version,
        BranchId::Nu8,
        BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
        LOCK_TIME,
    )
}

fn input(index: u32) -> TransparentInputEffectingBytes {
    TransparentInputEffectingBytes::from_parts(
        TransparentOutPointBytes::from_parts(TxId::from_bytes([3; 32]), index),
        u32::MAX - index,
    )
}

fn effects(format: pq::Format) -> TransparentEffectsBytes {
    TransparentEffectsBytes::from_parts(
        vec![input(0), input(1)],
        vec![TransparentOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(7),
            TransparentScriptBytes::from_bytes(vec![0x51]),
        )],
        vec![input(2), input(3)],
        vec![PqOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(11),
            format,
            pq::Scheme::BONSAI,
            pq::Commitment::from_bytes([5; 32]),
        )],
        LOCK_TIME,
    )
}

fn complete(effects: TransparentEffectsBytes) -> TransparentBundleBytes {
    let auth = || {
        TransparentInputAuthBytes::from_parts(
            SighashInfo::V0,
            TransparentScriptBytes::from_bytes(vec![]),
        )
    };
    TransparentBundleBytes::from_parts(
        effects,
        Some(TransparentAuthBytes::from_parts(
            vec![auth(), auth()],
            vec![auth(), auth()],
        )),
    )
    .unwrap()
}

fn assert_views<P: TransparentEffects>(bundle: &P::Bundle) {
    let mut legacy = P::legacy_input_effects(bundle);
    assert_eq!(legacy.len(), 2);
    assert_eq!(legacy.next(), Some(input(0)));
    assert_eq!(legacy.len(), 1);
    assert_eq!(legacy.next(), Some(input(1)));
    assert_eq!(legacy.len(), 0);
    assert_eq!(
        P::pq_input_effects(bundle).collect::<Vec<_>>(),
        [input(2), input(3)]
    );
    assert_eq!(P::input_count(bundle), 4);
    assert_eq!(
        P::prevouts(bundle).collect::<Vec<_>>(),
        (0..4)
            .map(|i| OutPoint::from(*input(i).prevout()))
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        P::output_values(bundle).collect::<Vec<_>>(),
        [
            Zatoshis::from_u64(7).unwrap(),
            Zatoshis::from_u64(11).unwrap()
        ],
    );
    assert!(P::has_pq(bundle));
    assert_eq!(
        P::signing_outputs(bundle).collect::<Vec<_>>(),
        P::legacy_outputs(bundle).collect::<Vec<_>>()
    );
}

fn assert_digests(actual: TransparentDigests<Hash>, expected: &TransparentDigests<Hash>) {
    assert_eq!(actual.prevouts_digest, expected.prevouts_digest);
    assert_eq!(actual.sequence_digest, expected.sequence_digest);
    assert_eq!(actual.outputs_digest, expected.outputs_digest);
    assert_eq!(actual.pq_effects_digest, expected.pq_effects_digest);
    assert_eq!(actual.lock_time, expected.lock_time);
}

#[test]
fn shared_transparent_effects_agree_for_native_complete_and_effect_only_bytes() {
    let effects = effects(pq::Format::V0);
    let native =
        Transparent::<EffectsOnly>::decode_bundle(effects.clone(), context(TxVersion::V7)).unwrap();
    let checked = ByteTransparent::decode_bundle(
        TransparentWire::V7(complete(effects.clone())),
        context(TxVersion::V7),
    )
    .unwrap();
    let effects_only =
        V7ByteTransparentEffects::decode_bundle(effects.clone(), context(TxVersion::V7)).unwrap();
    assert_views::<Transparent<EffectsOnly>>(&native);
    assert_views::<ByteTransparent>(&checked);
    assert_views::<V7ByteTransparentEffects>(&effects_only);
    let expected = transparent_digests_bytes(&effects);
    assert_digests(
        Transparent::<EffectsOnly>::effect_digest(&native, context(TxVersion::V7)).unwrap(),
        &expected,
    );
    assert_digests(
        ByteTransparent::effect_digest(&checked, context(TxVersion::V7)).unwrap(),
        &expected,
    );
    assert_digests(
        V7ByteTransparentEffects::effect_digest(&effects_only, context(TxVersion::V7)).unwrap(),
        &expected,
    );
    let authorized = Transparent::<Authorized>::decode_bundle(
        TransparentWire::V7(complete(effects.clone())),
        context(TxVersion::V7),
    )
    .unwrap();
    assert_eq!(
        TransparentBundleBytes::from_bundle(&authorized, LOCK_TIME).effects(),
        &effects
    );
}

#[test]
fn shared_transparent_pq_view_preserves_unknown_format_and_borrows_commitment() {
    let format = pq::Format::from_byte(0xfe);
    let effects = effects(format);
    let checked = V7ByteTransparentEffects::decode_bundle(effects, context(TxVersion::V7)).unwrap();
    let output = V7ByteTransparentEffects::pq_outputs(&checked)
        .next()
        .unwrap();
    let wire_output = &checked.wire().pq_outputs()[0];
    assert_eq!(output.format(), format);
    assert_eq!(output.scheme(), wire_output.scheme());
    assert!(core::ptr::eq(output.commitment(), wire_output.commitment()));
    assert_eq!(
        V7ByteTransparentEffects::pq_output_protocols(&checked).collect::<Vec<_>>(),
        [(format, pq::Scheme::BONSAI)]
    );
    assert_digests(
        V7ByteTransparentEffects::effect_digest(&checked, context(TxVersion::V7)).unwrap(),
        &transparent_digests_bytes(checked.wire()),
    );
}

#[test]
fn shared_transparent_legacy_input_iterator_is_exact_sized() {
    let wire = LegacyTransparentBundleBytes::from_parts(
        (0..2)
            .map(|index| {
                LegacyTransparentInputBytes::from_parts(
                    *input(index).prevout(),
                    TransparentScriptBytes::from_bytes(vec![]),
                    input(index).sequence(),
                )
            })
            .collect(),
        vec![],
    );
    let checked =
        ByteTransparent::decode_bundle(TransparentWire::Legacy(wire), context(TxVersion::V4))
            .unwrap();
    let mut inputs = ByteTransparent::legacy_input_effects(&checked);
    assert_eq!(inputs.len(), 2);
    assert_eq!(inputs.next(), Some(input(0)));
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs.next(), Some(input(1)));
    assert_eq!(inputs.len(), 0);
    assert_eq!(ByteTransparent::pq_input_effects(&checked).len(), 0);
    assert!(!ByteTransparent::has_pq(&checked));
}

struct InputsOnly;
impl TransparentPart for InputsOnly {
    type Bundle = Vec<TransparentInputEffectingBytes>;
}
impl TransparentInputEffects for InputsOnly {
    fn legacy_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        bundle.iter().cloned()
    }
    fn pq_input_effects(
        _: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        core::iter::empty()
    }
}
impl TransparentSigningPart for InputsOnly {
    fn signing_outputs(_: &Self::Bundle) -> impl Iterator<Item = (Zatoshis, &[u8])> + '_ {
        core::iter::empty()
    }
}

struct DigestOnly;
impl TransparentPart for DigestOnly {
    type Bundle = TransparentDigests<Hash>;
}
impl TransparentEffectDigest for DigestOnly {
    fn effect_digest(
        bundle: &Self::Bundle,
        _: BundleContext,
    ) -> Result<TransparentDigests<Hash>, V7DigestError> {
        Ok(bundle.clone())
    }
}

struct StorageOnly;
impl TransparentPart for StorageOnly {
    type Bundle = u8;
}

struct AccountingOnly;

impl TransparentPart for AccountingOnly {
    type Bundle = Zatoshis;
}

impl TransparentAccounting for AccountingOnly {
    fn input_count(_: &Self::Bundle) -> usize {
        0
    }

    fn prevouts(_: &Self::Bundle) -> impl Iterator<Item = OutPoint> + '_ {
        core::iter::empty()
    }

    fn pq_output_protocols(
        _: &Self::Bundle,
    ) -> impl Iterator<Item = (pq::Format, pq::Scheme)> + '_ {
        core::iter::empty()
    }

    fn output_values(bundle: &Self::Bundle) -> impl Iterator<Item = Zatoshis> + '_ {
        core::iter::once(*bundle)
    }

    fn has_pq(_: &Self::Bundle) -> bool {
        false
    }

    fn embedded_lock_time(_: &Self::Bundle) -> Option<u32> {
        None
    }
}

#[test]
fn shared_transparent_views_preserve_independent_narrow_capabilities() {
    let inputs = vec![input(0)];
    let signing = TransparentSigningData::new::<InputsOnly>(&inputs, TxVersion::V4).unwrap();
    assert_eq!(
        signing.inputs()[0].prevout(),
        &OutPoint::from(*input(0).prevout())
    );
    let digests = transparent_digests_bytes(&effects(pq::Format::V0));
    assert_digests(
        DigestOnly::effect_digest(&digests, context(TxVersion::V7)).unwrap(),
        &digests,
    );
    fn selected<B: Bundles<Transparent = StorageOnly>>() {}
    selected::<BundleSet<StorageOnly, Absent, Absent, Absent, Absent>>();
    type Stored = TransactionData<BundleSet<StorageOnly, Absent, Absent, Absent, Absent>>;
    let _: fn(&Stored) -> Option<&u8> = Stored::transparent_bundle;
    let value = Zatoshis::const_from_u64(19);
    assert_eq!(AccountingOnly::output_values(&value).next(), Some(value));
    assert_eq!(AccountingOnly::input_count(&value), 0);
}
