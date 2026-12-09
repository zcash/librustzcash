use alloc::{vec, vec::Vec};
use core::num::NonZeroU8;

use transparent::sighash::TransparentSigningContext;
use zcash_protocol::consensus::BranchId;

use super::{ShieldedSigningData, SighashVariant, TransparentSigningData, V7SighashData};
use crate::transaction::{
    TxId, TxVersion,
    bytes::{
        LegacyTransparentBundleBytes, SaplingOutputBytes, SaplingSignatureBytes, SighashInfo,
        TransparentAuthBytes, TransparentBundleBytes, TransparentEffectsBytes,
        TransparentInputAuthBytes, TransparentInputEffectingBytes, TransparentOutPointBytes,
        TransparentOutputBytes, TransparentOutputValueBytes, TransparentScriptBytes,
        V7AuthBundleBytes, V7EffectBundleBytes, V7SaplingAuthBytes, V7SaplingBundleBytes,
    },
    parts::{
        BundleContext, ByteSapling, ByteTransparent, DecodeBundle, SaplingWire,
        TransparentInputEffects, TransparentPart, TransparentWire, V7ShieldedEffects,
    },
    sighash::{SighashError, V7SignatureContext, V7TransparentSigningPart},
    zip248::{BundleId, BundleType, BundleVariant, V7DigestError},
};

fn unrecognized() -> SighashInfo {
    SighashInfo::Unrecognized {
        variant: NonZeroU8::MIN,
        associated_data: vec![],
    }
}

#[test]
fn checked_transparent_keeps_the_two_signing_declaration_lists_separate() {
    let input = |index| {
        TransparentInputEffectingBytes::from_parts(
            TransparentOutPointBytes::from_parts(TxId::from_bytes([0; 32]), index),
            u32::MAX,
        )
    };
    let declaration = |info| {
        TransparentInputAuthBytes::from_parts(info, TransparentScriptBytes::from_bytes(vec![]))
    };
    let wire = TransparentBundleBytes::from_parts(
        TransparentEffectsBytes::from_parts(
            vec![input(0), input(1)],
            vec![],
            vec![input(2), input(3)],
            vec![],
            0,
        ),
        Some(TransparentAuthBytes::from_parts(
            vec![declaration(SighashInfo::V0), declaration(unrecognized())],
            vec![declaration(unrecognized()), declaration(SighashInfo::V0)],
        )),
    )
    .unwrap();
    let bundle = ByteTransparent::decode_bundle(
        TransparentWire::V7(wire),
        BundleContext::new(
            TxVersion::V7,
            BranchId::Nu8,
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            0,
        ),
    )
    .unwrap();
    let data = TransparentSigningData::from_part::<ByteTransparent>(&bundle).unwrap();
    assert_eq!(data.legacy, [input(0), input(1)]);
    assert_eq!(data.pq, [input(2), input(3)]);
    assert_eq!(
        data.legacy_variants,
        [SighashVariant::Variant0, SighashVariant::Unrecognized]
    );
    assert_eq!(
        data.pq_variants,
        [SighashVariant::Unrecognized, SighashVariant::Variant0]
    );
}

struct Declarations<const LEGACY: usize, const PQ: usize>;

impl<const LEGACY: usize, const PQ: usize> TransparentPart for Declarations<LEGACY, PQ> {
    type Bundle = (
        Vec<TransparentInputEffectingBytes>,
        Vec<TransparentInputEffectingBytes>,
    );
}

impl<const LEGACY: usize, const PQ: usize> TransparentInputEffects for Declarations<LEGACY, PQ> {
    fn legacy_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        bundle.0.iter().cloned()
    }

    fn pq_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        bundle.1.iter().cloned()
    }
}

impl<const LEGACY: usize, const PQ: usize> V7TransparentSigningPart for Declarations<LEGACY, PQ> {
    fn v7_legacy_signing_info(
        _: &Self::Bundle,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        Ok(core::iter::repeat_n(None, LEGACY))
    }

    fn v7_pq_signing_info(
        _: &Self::Bundle,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        Ok(core::iter::repeat_n(None, PQ))
    }
}

struct ImplicitDeclarations;

impl TransparentPart for ImplicitDeclarations {
    type Bundle = <Declarations<1, 1> as TransparentPart>::Bundle;
}

impl TransparentInputEffects for ImplicitDeclarations {
    fn legacy_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        Declarations::<1, 1>::legacy_input_effects(bundle)
    }

    fn pq_input_effects(
        bundle: &Self::Bundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        Declarations::<1, 1>::pq_input_effects(bundle)
    }
}

impl V7TransparentSigningPart for ImplicitDeclarations {}

#[test]
fn transparent_signing_rejects_short_and_long_declaration_lists_before_pairing() {
    let input = TransparentInputEffectingBytes::from_parts(
        TransparentOutPointBytes::from_parts(TxId::from_bytes([7; 32]), 1),
        u32::MAX,
    );
    let bundle = (vec![input.clone()], vec![input]);
    fn rejects<const LEGACY: usize, const PQ: usize>(
        bundle: &<Declarations<LEGACY, PQ> as TransparentPart>::Bundle,
    ) {
        assert!(matches!(
            TransparentSigningData::from_part::<Declarations<LEGACY, PQ>>(bundle),
            Err(V7DigestError::InvalidAuthEncoding { key })
                if key == BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
        ));
    }
    rejects::<0, 1>(&bundle);
    rejects::<2, 1>(&bundle);
    rejects::<1, 0>(&bundle);
    rejects::<1, 2>(&bundle);
    rejects::<1, 0>(&(vec![], vec![]));
    rejects::<0, 1>(&(vec![], vec![]));
    let explicit = TransparentSigningData::from_part::<Declarations<1, 1>>(&bundle).unwrap();
    let implicit = TransparentSigningData::from_part::<ImplicitDeclarations>(&bundle).unwrap();
    assert_eq!(explicit.legacy, bundle.0);
    assert_eq!(implicit.legacy, bundle.0);
    assert_eq!(implicit.pq, bundle.1);
    assert_eq!(implicit.legacy_variants, [SighashVariant::Variant0]);
    assert_eq!(implicit.pq_variants, [SighashVariant::Variant0]);
}

#[test]
fn transparent_signing_rejects_legacy_storage_even_without_inputs() {
    let checked = ByteTransparent::decode_bundle(
        TransparentWire::Legacy(LegacyTransparentBundleBytes::from_parts(
            vec![],
            vec![TransparentOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(0),
                TransparentScriptBytes::from_bytes(vec![]),
            )],
        )),
        BundleContext::new(
            TxVersion::V4,
            BranchId::Sapling,
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            0,
        ),
    )
    .unwrap();
    assert_eq!(ByteTransparent::legacy_input_effects(&checked).len(), 0);
    assert!(matches!(
        ByteTransparent::v7_legacy_signing_info(&checked),
        Err(V7DigestError::EffectsVersionMismatch),
    ));
    assert!(matches!(
        ByteTransparent::v7_pq_signing_info(&checked),
        Err(V7DigestError::EffectsVersionMismatch),
    ));
    assert!(matches!(
        TransparentSigningData::from_part::<ByteTransparent>(&checked),
        Err(V7DigestError::EffectsVersionMismatch),
    ));
}

#[test]
fn raw_transparent_signing_checks_present_auth_cardinality_but_allows_implicit_declarations() {
    let input = TransparentInputEffectingBytes::from_parts(
        TransparentOutPointBytes::from_parts(TxId::from_bytes([9; 32]), 1),
        u32::MAX,
    );
    let effects = V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
        vec![input.clone()],
        vec![],
        vec![input],
        vec![],
        0,
    ));
    let declaration = || {
        TransparentInputAuthBytes::from_parts(
            SighashInfo::V0,
            TransparentScriptBytes::from_bytes(vec![]),
        )
    };
    for (legacy, pq) in [
        (vec![], vec![declaration()]),
        (vec![declaration(), declaration()], vec![declaration()]),
        (vec![declaration()], vec![]),
        (vec![declaration()], vec![declaration(), declaration()]),
    ] {
        let auth = V7AuthBundleBytes::Transparent(TransparentAuthBytes::from_parts(legacy, pq));
        assert!(matches!(
            TransparentSigningData::from_effects(&effects, Some(&auth)),
            Err(V7DigestError::InvalidAuthEncoding { .. }),
        ));
    }
    let implicit = TransparentSigningData::from_effects(&effects, None).unwrap();
    assert_eq!(implicit.legacy.len(), 1);
    assert_eq!(implicit.pq.len(), 1);
    assert_eq!(implicit.legacy_variants, [SighashVariant::Variant0]);
    assert_eq!(implicit.pq_variants, [SighashVariant::Variant0]);
}

#[test]
fn checked_sapling_binding_declaration_does_not_block_other_signatures() {
    let wire = SaplingWire::V7(
        V7ShieldedEffects::new(
            V7SaplingBundleBytes::from_parts(
                vec![],
                vec![SaplingOutputBytes::from_parts(
                    [0xff; 32], [0xff; 32], [0; 32], [0; 580], [0; 80],
                )],
            ),
            zcash_protocol::value::ZatBalance::zero(),
        ),
        V7SaplingAuthBytes::from_parts(
            None,
            vec![],
            vec![],
            vec![[0; crate::transaction::components::GROTH_PROOF_SIZE]],
            Some(SaplingSignatureBytes::from_parts(unrecognized(), [0; 64])),
        ),
    );
    let bundle = ByteSapling::decode_bundle(
        wire,
        BundleContext::new(
            TxVersion::V7,
            BranchId::Nu8,
            BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
            0,
        ),
    )
    .unwrap();
    let sapling = ShieldedSigningData::from_part::<ByteSapling, _>(&bundle).unwrap();
    let cache = V7SighashData::prepare(
        || Ok(TxId::from_bytes([0; 32])),
        &TransparentSigningContext::new(vec![], vec![]),
        None,
        Some(sapling),
        Some(ShieldedSigningData::variant0(1)),
        None,
    )
    .unwrap();
    assert!(matches!(
        cache.signature_hash(&V7SignatureContext::SaplingBinding),
        Err(SighashError::UnsupportedSighashInfo { .. })
    ));
    assert!(
        cache
            .signature_hash(&V7SignatureContext::OrchardAction { index: 0 })
            .is_ok()
    );
}
