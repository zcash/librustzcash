//! The downstream library whose selected transaction types do not change.

#![no_std]

extern crate alloc;

use alloc::collections::BTreeMap;
use core::convert::Infallible;

use blake2b_simd::Hash as Blake2bHash;
use corez::io;
use transparent::bundle::OutPoint;
use zcash_primitives::block::Block;
use zcash_primitives::transaction::{
    BundleMapError, EffectsTransactionError, Transaction, TransactionBalanceError, TransactionData,
    TransactionDigest, TransactionPartsError, TransparentDigests, TxVersion, V7MapAccounting,
    Zip244Digests,
    bytes::{CheckedTransparentBundle, SighashInfo, TransparentInputEffectingBytes},
    parts::{
        Absent, AuthDigest, BundleCodecError, BundleContext, BundleSet, Bundles, ByteTransparent,
        CheckLegacyEffects, CheckV7Effects, DecodeBundle, EncodeBundle, TransparentEffectDigest,
        TransparentEffects, TransparentInputEffects, TransparentPart, TransparentPqOutput,
        TransparentWire, V7ByteEffectsBundles,
    },
    sighash::V7TransparentSigningPart,
    uninterpreted,
    zip248::{BundleType, CoinbaseBundle, V7DigestError, ValuePoolDeltas},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::{ZatBalance, Zatoshis},
};

#[cfg(not(all(feature = "sapling", feature = "orchard")))]
use zcash_primitives::transaction::bytes::CheckedShieldedBundle;
#[cfg(feature = "sapling")]
use zcash_primitives::transaction::parts::Sapling;
#[cfg(not(feature = "orchard"))]
use zcash_primitives::transaction::parts::{ByteIronwood, ByteOrchard, OrchardWire};
#[cfg(not(feature = "sapling"))]
use zcash_primitives::transaction::parts::{ByteSapling, SaplingWire};
#[cfg(feature = "orchard")]
use zcash_primitives::transaction::parts::{Ironwood, Orchard};

#[cfg(feature = "orchard-circuits")]
pub use orchard::circuit::ProvingKey;
#[cfg(feature = "sapling-circuits")]
pub use sapling::prover::{OutputProver, SpendProver};

/// A downstream representation wrapping the built-in transparent wire data.
pub struct WrappedTransparent;

/// Storage owned by the downstream crate, rather than a primitives bundle type.
pub struct WrappedBundle(CheckedTransparentBundle<TransparentWire>);

impl TransparentPart for WrappedTransparent {
    type Bundle = WrappedBundle;
}

impl TransparentInputEffects for WrappedTransparent {
    fn legacy_input_effects(
        bundle: &WrappedBundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        ByteTransparent::legacy_input_effects(&bundle.0)
    }

    fn pq_input_effects(
        bundle: &WrappedBundle,
    ) -> impl ExactSizeIterator<Item = TransparentInputEffectingBytes> + '_ {
        ByteTransparent::pq_input_effects(&bundle.0)
    }
}

impl TransparentEffects for WrappedTransparent {
    fn legacy_outputs(
        bundle: &WrappedBundle,
    ) -> impl ExactSizeIterator<Item = (Zatoshis, &[u8])> + '_ {
        ByteTransparent::legacy_outputs(&bundle.0)
    }

    fn pq_outputs(
        bundle: &WrappedBundle,
    ) -> impl ExactSizeIterator<Item = TransparentPqOutput<'_>> + '_ {
        ByteTransparent::pq_outputs(&bundle.0)
    }

    fn embedded_lock_time(bundle: &WrappedBundle) -> Option<u32> {
        <ByteTransparent as TransparentEffects>::embedded_lock_time(&bundle.0)
    }
}

impl V7TransparentSigningPart for WrappedTransparent {
    fn v7_legacy_signing_info(
        bundle: &WrappedBundle,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        ByteTransparent::v7_legacy_signing_info(&bundle.0)
    }

    fn v7_pq_signing_info(
        bundle: &WrappedBundle,
    ) -> Result<impl ExactSizeIterator<Item = Option<&SighashInfo>>, V7DigestError> {
        ByteTransparent::v7_pq_signing_info(&bundle.0)
    }
}

impl DecodeBundle<TransparentWire, WrappedBundle> for WrappedTransparent {
    fn decode_bundle(
        wire: TransparentWire,
        context: BundleContext,
    ) -> Result<WrappedBundle, BundleCodecError> {
        ByteTransparent::decode_bundle(wire, context).map(WrappedBundle)
    }
}

impl EncodeBundle<TransparentWire, WrappedBundle> for WrappedTransparent {
    fn encode_bundle(
        bundle: &WrappedBundle,
        context: BundleContext,
    ) -> Result<TransparentWire, BundleCodecError> {
        ByteTransparent::encode_bundle(&bundle.0, context)
    }
}

impl TransparentEffectDigest for WrappedTransparent {
    fn effect_digest(
        bundle: &WrappedBundle,
        context: BundleContext,
    ) -> Result<TransparentDigests<Blake2bHash>, V7DigestError> {
        ByteTransparent::effect_digest(&bundle.0, context)
    }
}

impl CheckV7Effects<WrappedBundle> for WrappedTransparent {
    fn check_v7_effects(
        bundle: &WrappedBundle,
        context: BundleContext,
    ) -> Result<(), V7DigestError> {
        ByteTransparent::check_v7_effects(&bundle.0, context)
    }
}

impl CheckLegacyEffects<WrappedBundle> for WrappedTransparent {
    fn check_legacy_effects(
        bundle: &WrappedBundle,
        version: TxVersion,
        branch_id: BranchId,
    ) -> io::Result<()> {
        ByteTransparent::check_legacy_effects(&bundle.0, version, branch_id)
    }
}

impl AuthDigest<WrappedBundle> for WrappedTransparent {
    fn auth_digest(
        bundle: &WrappedBundle,
        context: BundleContext,
    ) -> Result<Option<Blake2bHash>, V7DigestError> {
        ByteTransparent::auth_digest(&bundle.0, context)
    }
}

#[cfg(not(feature = "sapling"))]
type SelectedSapling = ByteSapling;
#[cfg(feature = "sapling")]
type SelectedSapling = Sapling<sapling::bundle::Authorized>;

#[cfg(not(feature = "orchard"))]
type SelectedOrchard = ByteOrchard;
#[cfg(feature = "orchard")]
type SelectedOrchard = Orchard<orchard::bundle::Authorized>;

#[cfg(not(feature = "orchard"))]
type SelectedIronwood = ByteIronwood;
#[cfg(feature = "orchard")]
type SelectedIronwood = Ironwood<orchard::bundle::Authorized>;

#[cfg(not(feature = "sapling"))]
type SaplingBundle = CheckedShieldedBundle<SaplingWire>;
#[cfg(feature = "sapling")]
type SaplingBundle = sapling::Bundle<sapling::bundle::Authorized, ZatBalance>;

#[cfg(not(feature = "orchard"))]
type OrchardBundle = CheckedShieldedBundle<OrchardWire>;
#[cfg(feature = "orchard")]
type OrchardBundle = orchard::Bundle<orchard::bundle::Authorized, ZatBalance>;

#[cfg(not(feature = "orchard"))]
type IronwoodBundle = CheckedShieldedBundle<OrchardWire>;
#[cfg(feature = "orchard")]
type IronwoodBundle = orchard::Bundle<orchard::bundle::Authorized, ZatBalance>;

/// The subject's explicit selection changes only with its own feature flags.
pub struct Selection;

impl Bundles for Selection {
    type Transparent = WrappedTransparent;
    type Sprout = Absent;
    type Sapling = SelectedSapling;
    type Orchard = SelectedOrchard;
    type Ironwood = SelectedIronwood;
}

type Data = TransactionData<Selection>;
type PrevoutLookup = fn(&OutPoint) -> Option<Zatoshis>;
type Mapped =
    BundleSet<ByteTransparent, Absent, SelectedSapling, SelectedOrchard, SelectedIronwood>;

#[cfg(feature = "orchard")]
type RetainOnlyOrchard = BundleSet<
    Absent,
    Absent,
    Absent,
    zcash_primitives::transaction::parts::ByteOrchard,
    Ironwood<orchard::bundle::Authorized>,
>;
#[cfg(feature = "orchard")]
type RetainOnlyIronwood = BundleSet<
    Absent,
    Absent,
    Absent,
    Orchard<orchard::bundle::Authorized>,
    zcash_primitives::transaction::parts::ByteIronwood,
>;

/// Confirms that the native Orchard and Ironwood slots can be independently replaced.
#[cfg(feature = "orchard")]
pub fn independent_orchard_slots(
    orchard_as_bytes: &TransactionData<RetainOnlyOrchard>,
    ironwood_as_bytes: &TransactionData<RetainOnlyIronwood>,
) {
    let _: Option<&zcash_primitives::transaction::bytes::CheckedShieldedBundle<_>> =
        orchard_as_bytes.orchard_bundle();
    let _: Option<&IronwoodBundle> = orchard_as_bytes.ironwood_bundle();
    let _: Option<&OrchardBundle> = ironwood_as_bytes.orchard_bundle();
    let _: Option<&zcash_primitives::transaction::bytes::CheckedShieldedBundle<_>> =
        ironwood_as_bytes.ironwood_bundle();
}

const _: fn(
    TxVersion,
    BranchId,
    u32,
    BlockHeight,
    Option<WrappedBundle>,
    Option<Infallible>,
    Option<SaplingBundle>,
    Option<OrchardBundle>,
) -> Result<Data, TransactionBalanceError> = Data::from_parts;

const _: fn(
    BranchId,
    u32,
    BlockHeight,
    Option<WrappedBundle>,
    Option<SaplingBundle>,
    Option<OrchardBundle>,
    Option<IronwoodBundle>,
) -> Data = Data::from_parts_v6;

const _: fn(
    BranchId,
    u32,
    BlockHeight,
    ZatBalance,
    PrevoutLookup,
    Zatoshis,
    Zatoshis,
    Option<WrappedBundle>,
    Option<SaplingBundle>,
    Option<OrchardBundle>,
    Option<IronwoodBundle>,
) -> Result<Data, TransactionBalanceError> = Data::from_parts_v7;

const _: fn(
    BranchId,
    u32,
    BlockHeight,
    ZatBalance,
    PrevoutLookup,
    Zatoshis,
    Option<WrappedBundle>,
    Option<SaplingBundle>,
    Option<OrchardBundle>,
    Option<IronwoodBundle>,
) -> Result<Data, TransactionBalanceError> = Data::from_parts_v7_balanced;

const _: fn(
    TxVersion,
    BranchId,
    u32,
    BlockHeight,
    ValuePoolDeltas,
    Option<WrappedBundle>,
    Option<Infallible>,
    Option<SaplingBundle>,
    Option<OrchardBundle>,
    Option<IronwoodBundle>,
    Option<CoinbaseBundle>,
    BTreeMap<BundleType, uninterpreted::Bundle>,
) -> Result<Data, TransactionPartsError> = Data::from_parts_with_value_pool_deltas;

/// Checks that every accessor exposes the subject's selected bundle type.
pub fn check_accessors(tx: &Data) {
    let _: Option<&WrappedBundle> = tx.transparent_bundle();
    let _: Option<&Infallible> = tx.sprout_bundle();
    let _: Option<&SaplingBundle> = tx.sapling_bundle();
    let _: Option<&OrchardBundle> = tx.orchard_bundle();
    let _: Option<&IronwoodBundle> = tx.ironwood_bundle();
    let _: &ValuePoolDeltas = tx.value_pool_deltas();
    let _: Option<Zatoshis> = tx.fee_amount();
}

/// Checks that the transaction carries the same explicit bundle selection.
pub fn check_transaction(tx: Transaction<Selection>) -> Data {
    tx.into_data()
}

/// Infers the transaction representation from byte-backed effecting data.
pub fn check_inferred_effects_constructor(
    data: TransactionData<V7ByteEffectsBundles>,
) -> Result<Transaction<V7ByteEffectsBundles>, EffectsTransactionError> {
    Transaction::from_effects(data, &())
}

/// Infers the block representation from the default byte-backed block argument.
pub fn check_inferred_block_write<W: io::Write>(block: &Block, writer: W) -> io::Result<()> {
    Block::write(block, writer)
}

/// Maps the downstream wrapper into the standard wire representation.
pub fn check_mapping(
    tx: Data,
    accounting: Option<V7MapAccounting<'_>>,
) -> Result<TransactionData<Mapped>, BundleMapError<Infallible>> {
    tx.try_map_bundles::<Mapped, Infallible>(
        accounting,
        |bundle: Option<WrappedBundle>| Ok(bundle.map(|bundle| bundle.0)),
        |bundle: Option<Infallible>| Ok(bundle),
        |bundle: Option<SaplingBundle>| Ok(bundle),
        |bundle: Option<OrchardBundle>| Ok(bundle),
        |bundle: Option<IronwoodBundle>| Ok(bundle),
    )
}

/// Uses the downstream wrapper as the destination of checked mapping.
pub fn check_mapping_into_custom(
    tx: TransactionData<Mapped>,
    accounting: Option<V7MapAccounting<'_>>,
    map_transparent: impl FnOnce(
        Option<CheckedTransparentBundle<TransparentWire>>,
    ) -> Option<WrappedBundle>,
) -> Result<Data, BundleMapError<Infallible>> {
    tx.try_map_bundles::<Selection, Infallible>(
        accounting,
        |bundle| Ok(map_transparent(bundle)),
        |bundle: Option<Infallible>| Ok(bundle),
        |bundle: Option<SaplingBundle>| Ok(bundle),
        |bundle: Option<OrchardBundle>| Ok(bundle),
        |bundle: Option<IronwoodBundle>| Ok(bundle),
    )
}

/// Binds the effect digest API to the subject's selection and a downstream strategy.
pub fn check_digests<D: TransactionDigest<Selection>>(
    tx: &Data,
    digester: D,
) -> Result<D::Digest, V7DigestError> {
    let _: Result<Zip244Digests<Blake2bHash>, V7DigestError> = tx.txid_digests(&());
    tx.digest(digester, &())
}

/// Probes run with and without a sibling enabling native features.
#[cfg(feature = "runtime")]
pub mod acceptance;

/// Probes run with and without a sibling enabling native features.
#[cfg(feature = "runtime")]
pub mod runtime {
    use alloc::{vec, vec::Vec};
    use core::{convert::Infallible, error::Error};

    use transparent::{address::Script, bundle::TxOut, sighash::TransparentSigningContext};

    use zcash_primitives::transaction::{
        TxId,
        bytes::{
            TransactionBytes, V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes,
            ValuePoolDeltaBytes,
            transparent::{
                TransparentAuthBytes, TransparentBundleBytes, TransparentEffectsBytes,
                TransparentInputAuthBytes, TransparentInputEffectingBytes,
                TransparentOutPointBytes, TransparentOutputBytes, TransparentOutputValueBytes,
                TransparentScriptBytes, TransparentSighashInfo,
            },
        },
        parts::{
            Absent, BundleCodecError, BundleContext, ByteTransparent, DecodeBundle,
            TransparentAccounting, TransparentEffects, TransparentInputEffects,
            TransparentSigningPart,
        },
        sighash::{V7SighashData, V7SignatureContext},
        txid::to_txid,
        zip248::{BundleId, BundleVariant},
    };
    use zcash_protocol::value::MAX_MONEY;

    use super::{
        BlockHeight, BranchId, BundleMapError, BundleType, Data, Mapped, TransactionBalanceError,
        TransactionData, TransparentWire, TxVersion, V7ByteEffectsBundles, V7MapAccounting,
        WrappedBundle, WrappedTransparent, ZatBalance, Zatoshis,
        check_inferred_effects_constructor, check_mapping, check_mapping_into_custom,
    };

    const LOCK_TIME: u32 = 37;
    const OUTPUT_VALUE: i64 = 5;

    fn transparent(output_value: i64) -> TransparentBundleBytes {
        let prevout = TransparentOutPointBytes::from_parts(TxId::from_bytes([1; 32]), 0);
        let output = TransparentOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(output_value),
            TransparentScriptBytes::from_bytes(Vec::new()),
        );
        let effects = TransparentEffectsBytes::from_parts(
            vec![TransparentInputEffectingBytes::from_parts(
                prevout,
                u32::MAX - 1,
            )],
            vec![output],
            vec![],
            vec![],
            0,
        )
        .with_lock_time(LOCK_TIME);
        let auth = TransparentAuthBytes::from_parts(
            vec![TransparentInputAuthBytes::from_parts(
                TransparentSighashInfo::V0,
                TransparentScriptBytes::from_bytes(Vec::new()),
            )],
            vec![],
        );
        TransparentBundleBytes::from_parts(effects, Some(auth)).unwrap()
    }

    fn transparent_context() -> BundleContext {
        let id = BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT);
        BundleContext::new(TxVersion::V7, BranchId::Nu8, id, LOCK_TIME)
    }

    fn checked_transparent() -> WrappedBundle {
        WrappedTransparent::decode_bundle(
            TransparentWire::V7(transparent(OUTPUT_VALUE)),
            transparent_context(),
        )
        .unwrap()
    }

    fn roundtrip(
        expiry: BlockHeight,
        deltas: Vec<ValuePoolDeltaBytes>,
        transparent: TransparentBundleBytes,
    ) -> TransactionBytes {
        let body = V7TransactionBodyBytes::from_parts(
            deltas,
            vec![V7EffectBundleBytes::Transparent(
                transparent.effects().clone(),
            )],
            vec![V7AuthBundleBytes::Transparent(
                transparent.auth().unwrap().clone(),
            )],
        )
        .unwrap();
        let bytes = TransactionBytes::from_v7_parts(BranchId::Nu8.into(), expiry, body).unwrap();
        let mut wire = vec![];
        bytes.write(&mut wire).unwrap();
        let parsed = TransactionBytes::read(wire.as_slice()).unwrap();
        assert_eq!(parsed, bytes);
        parsed
    }

    /// Checks V7 construction, accounting, mapping, parsing, and digest agreement.
    pub fn custom_part_can_account_and_digest_v7() {
        let branch = BranchId::Nu8;
        let expiry = BlockHeight::from_u32(1);
        let balance = ZatBalance::const_from_i64(3);
        let zip233 = Zatoshis::const_from_u64(1);
        let fee = Zatoshis::const_from_u64(2);
        let mut prevout_value = |_: &super::OutPoint| {
            Zatoshis::from_nonnegative_i64(OUTPUT_VALUE + i64::from(balance)).ok()
        };
        let explicit = move |lock_time, fee| {
            Data::from_parts_v7(
                branch,
                lock_time,
                expiry,
                balance,
                prevout_value,
                zip233,
                fee,
                Some(checked_transparent()),
                None,
                None,
                None,
            )
        };
        let tx = explicit(LOCK_TIME, fee).unwrap();
        let bundle = tx.transparent_bundle().unwrap();
        assert_eq!(
            WrappedTransparent::legacy_input_effects(bundle).collect::<Vec<_>>(),
            ByteTransparent::legacy_input_effects(&bundle.0).collect::<Vec<_>>(),
        );
        assert_eq!(
            WrappedTransparent::pq_input_effects(bundle).collect::<Vec<_>>(),
            ByteTransparent::pq_input_effects(&bundle.0).collect::<Vec<_>>(),
        );
        assert_eq!(
            WrappedTransparent::prevouts(bundle).collect::<Vec<_>>(),
            ByteTransparent::prevouts(&bundle.0).collect::<Vec<_>>(),
        );
        assert_eq!(
            WrappedTransparent::output_values(bundle).collect::<Vec<_>>(),
            ByteTransparent::output_values(&bundle.0).collect::<Vec<_>>(),
        );
        assert_eq!(
            WrappedTransparent::signing_outputs(bundle).collect::<Vec<_>>(),
            WrappedTransparent::legacy_outputs(bundle).collect::<Vec<_>>(),
        );
        let derived = Data::from_parts_v7_balanced(
            branch,
            LOCK_TIME,
            expiry,
            balance,
            prevout_value,
            zip233,
            Some(checked_transparent()),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(tx.lock_time(), LOCK_TIME);
        assert_eq!(tx.fee_amount(), Some(fee));
        assert!(
            tx.value_pool_deltas()
                .iter()
                .eq(derived.value_pool_deltas().iter())
        );
        assert_eq!(
            tx.value_pool_deltas().value_delta(BundleType::TRANSPARENT),
            Some(balance)
        );
        assert_eq!(tx.value_pool_deltas().zip233_amount(), Some(zip233));
        let digests = tx.txid_digests(&()).unwrap();
        let parsed = roundtrip(
            expiry,
            tx.value_pool_deltas().to_wire_entries(),
            transparent(OUTPUT_VALUE),
        );
        assert_eq!(parsed.lock_time(), LOCK_TIME);
        let txid = parsed.v7_txid(&()).unwrap();
        assert_eq!(txid, to_txid(TxVersion::V7, branch, &digests).unwrap());
        let coins = TransparentSigningContext::new(
            vec![(
                super::OutPoint::new([1; 32], 0),
                TxOut::new(
                    prevout_value(&super::OutPoint::new([1; 32], 0)).unwrap(),
                    Script::default(),
                ),
            )],
            vec![],
        );
        let byte_cache = parsed.v7_sighash_data(&(), &coins).unwrap();
        let custom_cache = V7SighashData::from_transaction(&tx, &(), &coins).unwrap();
        let signature = V7SignatureContext::Transparent { index: 0 };
        assert_eq!(
            byte_cache.signature_hash(&signature).unwrap().as_ref(),
            custom_cache.signature_hash(&signature).unwrap().as_ref(),
        );
        let effects = TransactionData::<V7ByteEffectsBundles>::from_effects_bytes(parsed).unwrap();
        assert_eq!(
            check_inferred_effects_constructor(effects).unwrap().txid(),
            txid
        );
        let mapped = check_mapping(
            tx,
            Some(V7MapAccounting::new(
                balance,
                &mut prevout_value,
                zip233,
                fee,
            )),
        )
        .unwrap();
        let mapped = check_mapping_into_custom(
            mapped,
            Some(V7MapAccounting::new(
                balance,
                &mut prevout_value,
                zip233,
                fee,
            )),
            |bundle| bundle.map(WrappedBundle),
        )
        .unwrap();
        assert!(
            mapped
                .value_pool_deltas()
                .iter()
                .eq(derived.value_pool_deltas().iter())
        );

        assert!(matches!(
            explicit(LOCK_TIME, Zatoshis::ZERO),
            Err(TransactionBalanceError::ValueImbalance)
        ));
        assert!(matches!(
            explicit(0, fee),
            Err(TransactionBalanceError::TransparentLockTimeMismatch {
                transaction_lock_time: 0,
                bundle_lock_time: LOCK_TIME,
            })
        ));
        assert!(matches!(
            check_mapping(explicit(LOCK_TIME, fee).unwrap(), None),
            Err(BundleMapError::Balance(
                TransactionBalanceError::V7AccountingRequired
            ))
        ));
        assert!(matches!(
            Data::from_parts(TxVersion::V7, branch, 0, expiry, None, None, None, None),
            Err(TransactionBalanceError::V7AccountingRequired)
        ));
    }

    /// Checks that raw amounts survive wire parsing but cannot enter checked storage.
    pub fn invalid_money_is_preserved_only_in_raw_bytes() {
        for value in [-1, i64::try_from(MAX_MONEY).unwrap() + 1] {
            let parsed = roundtrip(BlockHeight::from_u32(1), vec![], transparent(value));
            let body = parsed.body().as_v7().unwrap();
            let effects = body.transparent().unwrap();
            assert_eq!(effects.outputs()[0].value().to_i64(), value);
            let bundle = TransparentBundleBytes::from_parts(
                effects.clone(),
                body.transparent_auth().cloned(),
            )
            .unwrap();
            let failure =
                ByteTransparent::decode_bundle(TransparentWire::V7(bundle), transparent_context())
                    .err()
                    .expect("invalid money must not enter checked bundle storage");
            assert!(matches!(&failure, BundleCodecError::InvalidEncoding(_)));
            assert!(failure.source().is_some());
        }
    }

    /// Checks that the downstream destination rejects effects from the wrong format.
    pub fn legacy_mapping_rejects_v7_effects() {
        let legacy = TransactionData::<Mapped>::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            BlockHeight::from_u32(1),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(
            check_mapping_into_custom(legacy, None, |_| Some(checked_transparent())),
            Err(BundleMapError::LegacyEffects(_))
        ));
    }

    /// Checks that an absent slot rejects rather than drops a present wire bundle.
    pub fn absent_part_rejects_a_present_bundle() {
        let context = transparent_context();
        let result: Result<Infallible, BundleCodecError> =
            Absent::decode_bundle(TransparentWire::V7(transparent(OUTPUT_VALUE)), context);
        assert!(matches!(
            result,
            Err(BundleCodecError::BundleUnavailable { bundle: rejected }) if rejected == context.bundle_id()
        ));
    }
}
