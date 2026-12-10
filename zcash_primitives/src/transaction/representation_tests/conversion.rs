use alloc::vec;
use core::{cell::Cell, convert::Infallible, marker::PhantomData};

use blake2b_simd::Hash;
use corez::io;
use transparent::bundle::{OutPoint, pq};
use zcash_protocol::{consensus::BranchId, value::Zatoshis};

use super::{EXPIRY_HEIGHT, LOCK_TIME, data::zip_0244};
use crate::transaction::{
    BundleMapError, RepresentationConversionError, RepresentationSlot, Transaction,
    TransactionData, TransparentDigests, TxVersion,
    bytes::{
        LegacyTransparentBundleBytes, LegacyTransparentInputBytes, OpaqueAuthBundleBytes,
        OpaqueEffectBundleBytes, TransactionBodyBytes, TransactionBytes, TransparentAuthBytes,
        TransparentBundleBytes, TransparentEffectsBytes, TransparentInputAuthBytes,
        TransparentInputEffectingBytes, TransparentScriptBytes, V5TransactionBodyBytes,
        V6TransactionBodyBytes, V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes,
    },
    parts::{
        Absent, AuthDigest, BundleCodecError, BundleContext, BundleSet, ByteBundles, ByteIronwood,
        ByteOrchard, ByteSapling, ByteSprout, ByteTransparent, CheckLegacyEffects, CheckV7Effects,
        DecodeBundle, EncodeBundle, TransparentAccounting, TransparentEffectDigest,
        TransparentPart, TransparentWire,
    },
    txid::to_txid,
    uninterpreted,
    zip248::{BundleId, BundleType, BundleVariant, CoinbaseBundle, V7DigestError, ValuePoolDeltas},
};

type CheckedTransparent = <ByteTransparent as TransparentPart>::Bundle;
type Converted<T> = BundleSet<T, ByteSprout, ByteSapling, ByteOrchard, ByteIronwood>;

trait WireTransform {
    fn transform(wire: TransparentWire) -> TransparentWire;
}

struct Identity;
struct ChangeAuthorization;
struct ChangeEffects;
struct Codec<T>(PhantomData<T>);

impl WireTransform for Identity {
    fn transform(wire: TransparentWire) -> TransparentWire {
        wire
    }
}

fn changed_script(script: &TransparentScriptBytes) -> TransparentScriptBytes {
    let mut bytes = script.as_bytes().to_vec();
    bytes.push(0x51);
    TransparentScriptBytes::from_bytes(bytes)
}

impl WireTransform for ChangeAuthorization {
    fn transform(wire: TransparentWire) -> TransparentWire {
        match wire {
            TransparentWire::Legacy(wire) => {
                let mut inputs = wire.inputs().to_vec();
                let input = inputs.first_mut().expect("a corpus input is present");
                *input = LegacyTransparentInputBytes::from_parts(
                    *input.prevout(),
                    changed_script(input.script_sig()),
                    input.sequence(),
                );
                TransparentWire::Legacy(LegacyTransparentBundleBytes::from_parts(
                    inputs,
                    wire.outputs().to_vec(),
                ))
            }
            TransparentWire::V7(wire) => {
                let (effects, auth) = wire.into_parts();
                let auth = auth.expect("the corpus input has authorization");
                let mut inputs = auth.inputs().to_vec();
                let input = inputs.first_mut().expect("a corpus input is present");
                *input = TransparentInputAuthBytes::from_parts(
                    input.sighash_info().clone(),
                    changed_script(input.script_sig()),
                );
                TransparentWire::V7(
                    TransparentBundleBytes::from_parts(
                        effects,
                        Some(TransparentAuthBytes::from_parts(
                            inputs,
                            auth.pq_inputs().to_vec(),
                        )),
                    )
                    .unwrap(),
                )
            }
        }
    }
}

impl WireTransform for ChangeEffects {
    fn transform(wire: TransparentWire) -> TransparentWire {
        match wire {
            TransparentWire::Legacy(wire) => {
                let mut inputs = wire.inputs().to_vec();
                let input = inputs.first_mut().expect("a corpus input is present");
                *input = LegacyTransparentInputBytes::from_parts(
                    *input.prevout(),
                    input.script_sig().clone(),
                    input.sequence() ^ 1,
                );
                TransparentWire::Legacy(LegacyTransparentBundleBytes::from_parts(
                    inputs,
                    wire.outputs().to_vec(),
                ))
            }
            TransparentWire::V7(wire) => {
                let (effects, auth) = wire.into_parts();
                let mut inputs = effects.inputs().to_vec();
                let input = inputs.first_mut().expect("a corpus input is present");
                *input = TransparentInputEffectingBytes::from_parts(
                    *input.prevout(),
                    input.sequence() ^ 1,
                );
                TransparentWire::V7(
                    TransparentBundleBytes::from_parts(
                        TransparentEffectsBytes::from_parts(
                            inputs,
                            effects.outputs().to_vec(),
                            effects.pq_inputs().to_vec(),
                            effects.pq_outputs().to_vec(),
                            effects.lock_time(),
                        ),
                        auth,
                    )
                    .unwrap(),
                )
            }
        }
    }
}

impl<T> TransparentPart for Codec<T> {
    type Bundle = CheckedTransparent;
}

impl<T: WireTransform> DecodeBundle<TransparentWire, CheckedTransparent> for Codec<T> {
    fn decode_bundle(
        wire: TransparentWire,
        context: BundleContext,
    ) -> Result<CheckedTransparent, BundleCodecError> {
        ByteTransparent::decode_bundle(T::transform(wire), context)
    }
}

impl<T> EncodeBundle<TransparentWire, CheckedTransparent> for Codec<T> {
    fn encode_bundle(
        bundle: &CheckedTransparent,
        context: BundleContext,
    ) -> Result<TransparentWire, BundleCodecError> {
        ByteTransparent::encode_bundle(bundle, context)
    }
}

impl<T> TransparentAccounting for Codec<T> {
    fn input_count(bundle: &CheckedTransparent) -> usize {
        ByteTransparent::input_count(bundle)
    }

    fn prevouts(bundle: &CheckedTransparent) -> impl Iterator<Item = OutPoint> + '_ {
        ByteTransparent::prevouts(bundle)
    }

    fn output_values(bundle: &CheckedTransparent) -> impl Iterator<Item = Zatoshis> + '_ {
        ByteTransparent::output_values(bundle)
    }

    fn pq_output_protocols(
        bundle: &CheckedTransparent,
    ) -> impl Iterator<Item = (pq::Format, pq::Scheme)> + '_ {
        ByteTransparent::pq_output_protocols(bundle)
    }

    fn has_pq(bundle: &CheckedTransparent) -> bool {
        ByteTransparent::has_pq(bundle)
    }

    fn embedded_lock_time(bundle: &CheckedTransparent) -> Option<u32> {
        ByteTransparent::embedded_lock_time(bundle)
    }
}

impl<T> CheckLegacyEffects<CheckedTransparent> for Codec<T> {
    fn check_legacy_effects(
        bundle: &CheckedTransparent,
        version: TxVersion,
        branch: BranchId,
    ) -> io::Result<()> {
        ByteTransparent::check_legacy_effects(bundle, version, branch)
    }
}

impl<T> CheckV7Effects<CheckedTransparent> for Codec<T> {
    fn check_v7_effects(
        bundle: &CheckedTransparent,
        context: BundleContext,
    ) -> Result<(), V7DigestError> {
        ByteTransparent::check_v7_effects(bundle, context)
    }
}

impl<T> TransparentEffectDigest for Codec<T> {
    fn effect_digest(
        bundle: &CheckedTransparent,
        context: BundleContext,
    ) -> Result<TransparentDigests<Hash>, V7DigestError> {
        ByteTransparent::effect_digest(bundle, context)
    }
}

impl<T> AuthDigest<CheckedTransparent> for Codec<T> {
    fn auth_digest(
        bundle: &CheckedTransparent,
        context: BundleContext,
    ) -> Result<Option<Hash>, V7DigestError> {
        ByteTransparent::auth_digest(bundle, context)
    }
}

fn corpus_transparent() -> LegacyTransparentBundleBytes {
    zip_0244::make_test_vectors()
        .into_iter()
        .find_map(|vector| {
            let raw = TransactionBytes::read(vector.tx.as_slice()).unwrap();
            let transparent = raw.body().as_v5().unwrap().transparent();
            (!transparent.inputs().is_empty() && !transparent.outputs().is_empty())
                .then(|| transparent.clone())
        })
        .expect("the ZIP 244 corpus contains transparent inputs and outputs")
}

pub(super) fn source(version: TxVersion) -> TransactionData<ByteBundles> {
    let transparent = corpus_transparent();
    let (branch, body) = match version {
        TxVersion::V5 => (
            BranchId::Nu5,
            TransactionBodyBytes::V5(V5TransactionBodyBytes::from_parts(transparent, None, None)),
        ),
        TxVersion::V6 => (
            BranchId::Nu6_3,
            TransactionBodyBytes::V6(V6TransactionBodyBytes::from_parts(
                transparent,
                None,
                None,
                None,
            )),
        ),
        TxVersion::V7 => {
            let native = transparent.to_authorized().unwrap().unwrap();
            let (effects, auth) =
                TransparentBundleBytes::from_bundle(&native, LOCK_TIME).into_parts();
            (
                BranchId::Nu8,
                TransactionBodyBytes::V7(
                    V7TransactionBodyBytes::from_parts(
                        vec![],
                        vec![V7EffectBundleBytes::Transparent(effects)],
                        vec![V7AuthBundleBytes::Transparent(auth.unwrap())],
                    )
                    .unwrap(),
                ),
            )
        }
        _ => unreachable!("conversion fixtures cover V5 through V7"),
    };
    let raw = match body {
        TransactionBodyBytes::V7(body) => {
            TransactionBytes::from_v7_parts(branch.into(), EXPIRY_HEIGHT, body)
        }
        body => TransactionBytes::from_parts(
            version,
            Some(branch.into()),
            LOCK_TIME,
            EXPIRY_HEIGHT,
            body,
        ),
    }
    .unwrap();
    let source = TransactionData::from_bytes(raw, BranchId::Sprout).unwrap();
    assert!(ByteTransparent::input_count(source.transparent_bundle().unwrap()) > 0);
    source
}

#[test]
fn pure_conversion_rejects_authorization_changes_even_when_txid_is_unchanged() {
    type Target = Converted<Codec<ChangeAuthorization>>;

    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let source = source(version);
        let before = source.to_bytes().unwrap();
        let altered =
            TransactionData::<Target>::from_bytes(before.clone(), BranchId::Sprout).unwrap();
        assert_ne!(altered.to_bytes().unwrap(), before);
        let complete = source.clone().freeze().unwrap();
        assert_eq!(
            to_txid(
                version,
                altered.consensus_branch_id(),
                &altered.txid_digests(&()).unwrap()
            )
            .unwrap(),
            complete.txid()
        );

        assert!(matches!(
            source.try_convert_bundles::<Target>(),
            Err(RepresentationConversionError::Changed {
                slot: RepresentationSlot::Transparent,
            })
        ));
        assert!(matches!(
            complete.try_convert_bundles::<Target>(),
            Err(RepresentationConversionError::Changed {
                slot: RepresentationSlot::Transparent,
            })
        ));
    }
}

#[test]
fn pure_conversion_rejects_effect_changes() {
    type Target = Converted<Codec<ChangeEffects>>;

    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let source = source(version);
        let before = source.to_bytes().unwrap();
        let altered =
            TransactionData::<Target>::from_bytes(before.clone(), BranchId::Sprout).unwrap();
        assert_ne!(altered.to_bytes().unwrap(), before);
        let complete = source.clone().freeze().unwrap();
        assert_ne!(
            to_txid(
                version,
                altered.consensus_branch_id(),
                &altered.txid_digests(&()).unwrap()
            )
            .unwrap(),
            complete.txid()
        );

        assert!(matches!(
            source.try_convert_bundles::<Target>(),
            Err(RepresentationConversionError::Changed {
                slot: RepresentationSlot::Transparent,
            })
        ));
        assert!(matches!(
            complete.try_convert_bundles::<Target>(),
            Err(RepresentationConversionError::Changed {
                slot: RepresentationSlot::Transparent,
            })
        ));
    }
}

#[test]
fn pure_conversion_checks_codecs_when_interpreting_recognized_retained_entries() {
    let mut source = source(TxVersion::V7);
    let bundle = source.transparent_bundle.take().unwrap().into_wire();
    let TransparentWire::V7(bundle) = bundle else {
        unreachable!("the fixture is V7")
    };
    let (effects, auth) = bundle.into_parts();
    source.uninterpreted_bundles.insert(
        BundleType::TRANSPARENT,
        uninterpreted::Bundle::from_parts(
            V7EffectBundleBytes::Transparent(effects),
            auth.map(V7AuthBundleBytes::Transparent),
        )
        .unwrap(),
    );
    for policy in [
        crate::transaction::parts::UnsupportedSighashInfoPolicy::Decode,
        crate::transaction::parts::UnsupportedSighashInfoPolicy::Retain,
    ] {
        assert!(matches!(
            source
                .clone()
                .try_convert_bundles_with_policy::<Converted<Codec<ChangeAuthorization>>>(policy),
            Err(RepresentationConversionError::Changed {
                slot: RepresentationSlot::Transparent,
            })
        ));
        assert!(matches!(
            source
                .clone()
                .try_convert_bundles_with_policy::<Converted<Codec<ChangeEffects>>>(policy),
            Err(RepresentationConversionError::Changed {
                slot: RepresentationSlot::Transparent,
            })
        ));
        let interpreted = source
            .clone()
            .try_convert_bundles_with_policy::<Converted<Codec<Identity>>>(policy)
            .unwrap();
        assert!(interpreted.transparent_bundle().is_some());
        assert!(interpreted.uninterpreted_bundles().is_empty());
    }
}

#[test]
fn pure_conversion_rejects_a_present_bundle_in_an_absent_target_slot() {
    type Target = Converted<Absent>;

    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let source = source(version);
        let complete = source.clone().freeze().unwrap();
        let unavailable = |error| {
            assert!(matches!(
                error,
                RepresentationConversionError::Codec {
                    slot: RepresentationSlot::Transparent,
                    source: BundleCodecError::BundleUnavailable { bundle },
                } if bundle == BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT)
            ));
        };
        unavailable(source.try_convert_bundles::<Target>().unwrap_err());
        unavailable(complete.try_convert_bundles::<Target>().unwrap_err());
    }
}

#[test]
fn pure_conversion_preserves_cached_id_and_complete_wire() {
    type Target = Converted<Codec<Identity>>;

    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let source = source(version);
        let wire = source.to_bytes().unwrap();
        let complete = source.clone().freeze().unwrap();
        let converted = source.try_convert_bundles::<Target>().unwrap();
        assert_eq!(converted.to_bytes().unwrap(), wire);
        let converted: Transaction<Target> =
            complete.clone().try_convert_bundles::<Target>().unwrap();
        assert_eq!(converted.txid(), complete.txid());
        assert_eq!(converted.to_bytes().unwrap(), wire);
    }
}

#[test]
fn authorization_mapping_changes_authorization_but_calls_only_present_slots() {
    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let source = source(version);
        let before = source.to_bytes().unwrap();
        let context = BundleContext::new(
            version,
            source.consensus_branch_id(),
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            source.lock_time(),
        );
        let expected_txid = source.clone().freeze().unwrap().txid();
        let calls = Cell::new(0);
        let mapped = source
            .try_map_authorization_checked::<ByteBundles, Infallible>(
                &(),
                |bundle| {
                    calls.set(calls.get() + 1);
                    Ok(
                        Codec::<ChangeAuthorization>::decode_bundle(bundle.into_wire(), context)
                            .unwrap(),
                    )
                },
                |_| panic!("an absent Sprout slot must not call its authorizer"),
                |_| panic!("an absent Sapling slot must not call its authorizer"),
                |_| panic!("an absent Orchard slot must not call its authorizer"),
                |_| panic!("an absent Ironwood slot must not call its authorizer"),
            )
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_ne!(mapped.to_bytes().unwrap(), before);
        assert_eq!(mapped.freeze().unwrap().txid(), expected_txid);
    }
}

#[test]
fn authorization_mapping_rejects_effect_changes_and_propagates_callback_failure() {
    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let source = source(version);
        let context = BundleContext::new(
            version,
            source.consensus_branch_id(),
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            source.lock_time(),
        );
        assert!(matches!(
            source
                .clone()
                .try_map_authorization_checked::<ByteBundles, Infallible>(
                    &(),
                    |bundle| Ok(
                        Codec::<ChangeEffects>::decode_bundle(bundle.into_wire(), context).unwrap()
                    ),
                    |_| panic!("an absent Sprout slot must not call its authorizer"),
                    |_| panic!("an absent Sapling slot must not call its authorizer"),
                    |_| panic!("an absent Orchard slot must not call its authorizer"),
                    |_| panic!("an absent Ironwood slot must not call its authorizer"),
                ),
            Err(BundleMapError::EffectsChanged)
        ));
        assert!(matches!(
            source.try_map_authorization_checked::<ByteBundles, _>(
                &(),
                |_| Err("authorizer rejected"),
                |_| panic!("an absent Sprout slot must not call its authorizer"),
                |_| panic!("an absent Sapling slot must not call its authorizer"),
                |_| panic!("an absent Orchard slot must not call its authorizer"),
                |_| panic!("an absent Ironwood slot must not call its authorizer"),
            ),
            Err(BundleMapError::Mapper("authorizer rejected"))
        ));
    }
}

#[test]
fn pure_conversion_preserves_explicit_accounting_coinbase_and_retained_without_a_provider() {
    type Target = Converted<Codec<Identity>>;

    let source = source(TxVersion::V7);
    let unknown_type = BundleType::new(99).unwrap();
    let unknown = BundleId::new(unknown_type, BundleVariant::new(1).unwrap());
    let retained = uninterpreted::Bundle::from_parts(
        V7EffectBundleBytes::Opaque(
            OpaqueEffectBundleBytes::from_parts(unknown, vec![1, 2, 3]).unwrap(),
        ),
        Some(V7AuthBundleBytes::Opaque(
            OpaqueAuthBundleBytes::from_parts(unknown, vec![4, 5]).unwrap(),
        )),
    )
    .unwrap();
    let coinbase = CoinbaseBundle::from_parts(
        EXPIRY_HEIGHT,
        Zatoshis::const_from_u64(50),
        vec![],
        vec![0x51, 0x52],
        None,
    )
    .unwrap();
    let deltas = ValuePoolDeltas::from_entries([
        (
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            zcash_protocol::value::ZatBalance::const_from_i64(-60),
        ),
        (
            BundleId::new(BundleType::COINBASE, BundleVariant::DEFAULT),
            zcash_protocol::value::ZatBalance::const_from_i64(50),
        ),
        (
            unknown,
            zcash_protocol::value::ZatBalance::const_from_i64(10),
        ),
    ])
    .unwrap();
    let source = TransactionData::<ByteBundles>::from_parts_with_value_pool_deltas(
        TxVersion::V7,
        BranchId::Nu8,
        LOCK_TIME,
        EXPIRY_HEIGHT,
        deltas.clone(),
        source.transparent_bundle().cloned(),
        None,
        None,
        None,
        None,
        Some(coinbase.clone()),
        [(unknown_type, retained.clone())].into_iter().collect(),
    )
    .unwrap();
    assert!(source.transparent_bundle().is_some());
    assert!(!source.value_pool_deltas().is_empty());
    assert!(retained.auth().is_some());
    let expected_wire = source.transparent_bundle().unwrap().wire().clone();
    let cached_id = crate::transaction::TxId::from_bytes([0xff; 32]);
    let cached = Transaction {
        txid: cached_id,
        data: source.clone(),
    };
    let cached = cached.try_convert_bundles::<Target>().unwrap();
    assert_eq!(cached.txid(), cached_id);
    assert_eq!(cached.coinbase_bundle(), Some(&coinbase));
    assert_eq!(
        cached.uninterpreted_bundles(),
        source.uninterpreted_bundles()
    );

    let converted = source.try_convert_bundles::<Target>().unwrap();
    assert_eq!(converted.version(), TxVersion::V7);
    assert_eq!(converted.consensus_branch_id(), BranchId::Nu8);
    assert_eq!(converted.lock_time(), LOCK_TIME);
    assert_eq!(converted.expiry_height(), EXPIRY_HEIGHT);
    assert_eq!(
        converted.value_pool_deltas().to_wire_entries(),
        deltas.to_wire_entries()
    );
    assert_eq!(converted.coinbase_bundle(), Some(&coinbase));
    assert_eq!(
        converted.uninterpreted_bundles(),
        &[(unknown_type, retained)].into_iter().collect()
    );
    assert_eq!(
        converted.transparent_bundle().unwrap().wire(),
        &expected_wire
    );
}

#[test]
fn pure_conversion_preserves_retained_coinbase_without_applying_consensus_rules() {
    let mut source = source(TxVersion::V7);
    let key = BundleId::new(BundleType::COINBASE, BundleVariant::DEFAULT);
    let coinbase = CoinbaseBundle::from_parts(
        EXPIRY_HEIGHT,
        Zatoshis::const_from_u64(50),
        vec![],
        vec![0x51],
        None,
    )
    .unwrap();
    let retained = uninterpreted::Bundle::from_parts(
        V7EffectBundleBytes::Coinbase(crate::transaction::bytes::CoinbaseBundleBytes::from(
            &coinbase,
        )),
        Some(V7AuthBundleBytes::Opaque(
            OpaqueAuthBundleBytes::from_parts(key, vec![0x12, 0x34]).unwrap(),
        )),
    )
    .unwrap();
    source
        .uninterpreted_bundles
        .insert(BundleType::COINBASE, retained.clone());
    for policy in [
        crate::transaction::parts::UnsupportedSighashInfoPolicy::Decode,
        crate::transaction::parts::UnsupportedSighashInfoPolicy::Retain,
    ] {
        let converted = source
            .clone()
            .try_convert_bundles_with_policy::<Converted<Codec<Identity>>>(policy)
            .unwrap();
        assert!(converted.coinbase_bundle().is_none());
        assert_eq!(
            converted.uninterpreted_bundles()[&BundleType::COINBASE],
            retained
        );
    }
}
