//! A downstream transaction consumer, built with a fixed set of direct dependencies.

use std::{borrow::Cow, collections::BTreeMap, convert::Infallible, fmt::Write};

use blake2b_simd::{Hash, Params};
use corez::io::{self, Write as IoWrite};
use zcash_primitives::transaction::{
    Authorization, Authorized, EffectsOnly, RetainedAuthorized, RetainedTransaction, Transaction,
    TransactionData, TransactionDigest, TxId, TxVersion,
    bytes::{
        LegacyTransactionBodyBytes, LegacyTransparentBundleBytes, LegacyTransparentInputBytes,
        OpaqueAuthBundleBytes, OpaqueEffectBundleBytes, OrchardActionBytes, OrchardBundleBytes,
        OrchardSignatureBytes, SaplingBundleBytes, SaplingOutputBytes, SaplingOutputV4Bytes,
        SaplingSignatureBytes, SaplingSpendBytes, SaplingSpendV4Bytes, SighashInfoBytes,
        SproutBundleBytes, SproutJoinSplitBytes, SproutProofBytes, TransactionBodyBytes,
        TransactionBytes, TransparentAuthBytes, TransparentBundleBytes, TransparentEffectsBytes,
        TransparentInputAuthBytes, TransparentInputEffectingBytes, TransparentOutPointBytes,
        TransparentOutputBytes, TransparentOutputValueBytes, TransparentScriptBytes,
        V4SaplingBundleBytes, V5TransactionBodyBytes, V6TransactionBodyBytes, V7AuthBundleBytes,
        V7EffectBundleBytes, V7OrchardAuthBytes, V7OrchardBundleBytes, V7SaplingAuthBytes,
        V7SaplingBundleBytes, V7TransactionBodyBytes, ValuePoolDeltaBytes,
    },
    components::{
        Bundles, MapSaplingAuth, OrchardPart, RejectOrchard, RejectSapling, RejectSprout,
        RetainEntries, RetainSprout, SaplingPart, SproutPart,
    },
    parts::{
        CompleteSapling, CompleteSprout, CompleteTransparent, MapTransparentAuth,
        RejectTransparent, RetainOrchard, RetainSapling, RetainTransparent, RetainedSapling,
        RetainedSaplingPart, RetainedTransparent, RetainedTransparentPart, TransparentPart,
    },
    sighash::{PrecomputedSighashData, SignableInput, SproutV4Part, V7SignatureContext},
    txid::{BlockTxCommitmentDigester, to_txid},
    uninterpreted,
    zip248::{
        BundleDigestProvider, BundleId, BundleType, BundleVariant, CoinbaseBundle,
        SuppliedBundleDigests, V7DigestError, ValuePoolDeltas,
    },
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::{ZatBalance, Zatoshis},
};
use zcash_transparent::{
    address::Script,
    bundle::{self as transparent, OutPoint, TxOut},
    sighash::{SighashType, SignableInput as TransparentSignableInput, TransparentSigningContext},
};

#[cfg(feature = "sapling")]
use zcash_primitives::transaction::components::Sapling;

#[cfg(all(feature = "sapling", feature = "orchard"))]
use zcash_primitives::transaction::V7ValidationError;

#[cfg(feature = "orchard")]
use zcash_primitives::transaction::components::Orchard;

#[cfg(not(feature = "sapling"))]
use zcash_primitives::transaction::components::NoSapling;

#[cfg(not(feature = "orchard"))]
use zcash_primitives::transaction::components::NoOrchard;

const EXPIRY: BlockHeight = BlockHeight::from_u32(100);
const ZERO_FIELD: [u8; 32] = [0; 32];
const DUMMY_SIGNATURE: [u8; 64] = [0; 64];
const DUMMY_SAPLING_PROOF: [u8; 192] = [0; 192];
/// The canonical ZIP 248 Orchard proof length for one action.
const ORCHARD_PROOF_SIZE: usize = 2720 + 2272;
/// A non-canonical field or point encoding for Sapling and Orchard.
const MALFORMED_POINT: [u8; 32] = [0xff; 32];
/// Orchard and Ironwood flag byte with spends and outputs disabled.
const ORCHARD_FLAGS: u8 = 0;
/// Orchard and Ironwood flag byte enabling both spends and outputs in v7.
const V7_ORCHARD_FLAGS: u8 = 0b11;
const SEQUENCE: u32 = 0;
const PREVOUT_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000);
const EXTENSION_EFFECTS: &[u8] = b"extension effects";
const EXTENSION_AUTH: &[u8] = b"extension authorization";

/// Compressed Sapling spending-key generator, a non-small-order Jubjub point.
const SAPLING_POINT: [u8; 32] = [
    0x30, 0xb5, 0xf2, 0xaa, 0xad, 0x32, 0x56, 0x30, 0xbc, 0xdd, 0xdb, 0xce, 0x4d, 0x67, 0x65, 0x6d,
    0x05, 0xfd, 0x1c, 0xc2, 0xd0, 0x37, 0xbb, 0x53, 0x75, 0xb6, 0xe9, 0x6d, 0x9e, 0x01, 0xa1, 0x57,
];
/// Compressed Pallas generator (-1, 2), a non-identity Orchard point.
const ORCHARD_POINT: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xed, 0x30, 0x2d, 0x99, 0x1b, 0xf9, 0x4c, 0x09, 0xfc, 0x98, 0x46, 0x22,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
];

// These cfgs describe the consumer's own direct requests, not unified features.
#[cfg(feature = "sapling")]
type SelectedSapling = Sapling<sapling::bundle::Authorized>;
#[cfg(not(feature = "sapling"))]
type SelectedSapling = NoSapling;
#[cfg(feature = "orchard")]
type SelectedOrchard = Orchard<orchard::bundle::Authorized>;
#[cfg(not(feature = "orchard"))]
type SelectedOrchard = NoOrchard;
type SelectedAuth = Authorized<SelectedSapling, SelectedOrchard, SelectedOrchard>;

#[cfg(feature = "sapling")]
type SaplingEffects = Sapling<sapling::bundle::EffectsOnly>;
#[cfg(not(feature = "sapling"))]
type SaplingEffects = NoSapling;
#[cfg(feature = "orchard")]
type OrchardEffects = Orchard<orchard::bundle::EffectsOnly>;
#[cfg(not(feature = "orchard"))]
type OrchardEffects = NoOrchard;
pub type SelectedEffects = EffectsOnly<SaplingEffects, OrchardEffects, OrchardEffects>;

struct ConsumerAuth;

impl Bundles for ConsumerAuth {
    type Transparent = zcash_primitives::transaction::parts::Transparent<transparent::Authorized>;
    type Sprout = zcash_primitives::transaction::components::Sprout;
    type Sapling = SelectedSapling;
    type Orchard = SelectedOrchard;
    type Ironwood = SelectedOrchard;
}

impl Authorization for ConsumerAuth {}

type SaplingBundle<A> = <<A as Bundles>::Sapling as SaplingPart>::Bundle;
type OrchardBundle<A> = <<A as Bundles>::Orchard as OrchardPart>::Bundle;
type IronwoodBundle<A> = <<A as Bundles>::Ironwood as OrchardPart>::Bundle;

/// The consumer's independently implemented representation adds non-wire metadata.
#[derive(Clone, Debug)]
struct IndexedSapling {
    wire: RetainedSapling,
    spend_count: usize,
    reject_legacy_write: bool,
}

impl IndexedSapling {
    fn new(wire: RetainedSapling) -> Self {
        Self {
            spend_count: RetainSapling::spend_count(&wire),
            wire,
            reject_legacy_write: false,
        }
    }
}

struct IndexSapling;

/// A downstream representation with inspection but no complete wire codec.
pub struct RepresentationOnly;

impl SaplingPart for RepresentationOnly {
    type Bundle = RetainedSapling;
    type Retention = RetainEntries;

    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance> {
        RetainSapling::value_balance(bundle)
    }
    fn is_empty(bundle: &Self::Bundle) -> bool {
        RetainSapling::is_empty(bundle)
    }
    fn spend_count(bundle: &Self::Bundle) -> usize {
        RetainSapling::spend_count(bundle)
    }
    fn txid_digest(version: TxVersion, bundle: &Self::Bundle) -> Result<Hash, V7DigestError> {
        RetainSapling::txid_digest(version, bundle)
    }
}

impl SaplingPart for IndexSapling {
    type Bundle = IndexedSapling;
    type Retention = RetainEntries;

    fn matches_version(bundle: &IndexedSapling, version: TxVersion) -> bool {
        RetainSapling::matches_version(&bundle.wire, version)
    }

    fn validate_v7(bundle: &IndexedSapling) -> Result<(), V7DigestError> {
        RetainSapling::validate_v7(&bundle.wire)
    }

    fn value_balance(bundle: &IndexedSapling) -> Option<ZatBalance> {
        RetainSapling::value_balance(&bundle.wire)
    }

    fn is_empty(bundle: &IndexedSapling) -> bool {
        RetainSapling::is_empty(&bundle.wire)
    }

    fn spend_count(bundle: &IndexedSapling) -> usize {
        bundle.spend_count
    }

    fn txid_digest(version: TxVersion, bundle: &IndexedSapling) -> Result<Hash, V7DigestError> {
        assert_eq!(bundle.spend_count, RetainSapling::spend_count(&bundle.wire));
        RetainSapling::txid_digest(version, &bundle.wire)
    }
}

impl CompleteSapling for IndexSapling {
    type Effects = RetainedSaplingPart;

    fn read_v4(
        bundle: Option<V4SaplingBundleBytes>,
        sig: Option<[u8; 64]>,
    ) -> io::Result<Option<IndexedSapling>> {
        Ok(RetainSapling::read_v4(bundle, sig)?.map(IndexedSapling::new))
    }

    fn read_v5(bundle: Option<SaplingBundleBytes>) -> io::Result<Option<IndexedSapling>> {
        Ok(RetainSapling::read_v5(bundle)?.map(IndexedSapling::new))
    }

    fn read_v7(
        effects: &V7SaplingBundleBytes,
        auth: Option<&V7SaplingAuthBytes>,
        balance: ZatBalance,
    ) -> io::Result<IndexedSapling> {
        RetainSapling::read_v7(effects, auth, balance).map(IndexedSapling::new)
    }

    fn write_v4(bundle: &IndexedSapling) -> io::Result<(V4SaplingBundleBytes, Option<[u8; 64]>)> {
        RetainSapling::write_v4(&bundle.wire)
    }

    fn write_v5<W: IoWrite>(writer: W, bundle: Option<&IndexedSapling>) -> io::Result<()> {
        if bundle.is_some_and(|bundle| bundle.reject_legacy_write) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "custom codec refused bundle",
            ));
        }
        RetainSapling::write_v5(writer, bundle.map(|b| &b.wire))
    }

    fn write_v7(
        bundle: &IndexedSapling,
    ) -> io::Result<(V7SaplingBundleBytes, Option<V7SaplingAuthBytes>)> {
        RetainSapling::write_v7(&bundle.wire)
    }

    fn into_effects(
        bundle: IndexedSapling,
        retain_anchor: bool,
    ) -> io::Result<<RetainedSaplingPart as SaplingPart>::Bundle> {
        RetainSapling::into_effects(bundle.wire, retain_anchor)
    }

    fn witness_digest(
        version: TxVersion,
        bundle: Option<&IndexedSapling>,
    ) -> Result<(Hash, Option<Hash>), V7DigestError> {
        RetainSapling::witness_digest(version, bundle.map(|b| &b.wire))
    }
}

struct Index;

impl MapSaplingAuth<RetainSapling, IndexSapling> for Index {
    fn map_bundle(&mut self, bundle: RetainedSapling) -> IndexedSapling {
        IndexedSapling::new(bundle)
    }
}

struct CustomSprout;

#[derive(Clone, Debug)]
struct CountedJoinSplits(SproutBundleBytes, usize);

impl SproutPart for CustomSprout {
    type Bundle = CountedJoinSplits;
    type Retention = RetainEntries;

    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance> {
        RetainSprout::value_balance(&bundle.0)
    }
}

impl CompleteSprout for CustomSprout {
    fn read_legacy(bundle: Option<SproutBundleBytes>) -> io::Result<Option<Self::Bundle>> {
        Ok(bundle.map(|bundle| {
            let count = bundle.joinsplits().len();
            CountedJoinSplits(bundle, count)
        }))
    }

    fn write_legacy(bundle: &Self::Bundle) -> io::Result<Cow<'_, SproutBundleBytes>> {
        assert_eq!(bundle.1, bundle.0.joinsplits().len());
        Ok(Cow::Borrowed(&bundle.0))
    }
}

impl SproutV4Part for CustomSprout {
    fn joinsplits_digest(bundle: &Self::Bundle) -> Option<Hash> {
        RetainSprout::joinsplits_digest(&bundle.0)
    }
}

struct CustomTransparent;

#[derive(Clone, Debug)]
struct IndexedTransparent(RetainedTransparent, usize);

impl IndexedTransparent {
    fn new(bundle: RetainedTransparent) -> Self {
        let outputs = RetainTransparent::output_count(&bundle);
        Self(bundle, outputs)
    }
}

impl TransparentPart for CustomTransparent {
    type Bundle = IndexedTransparent;
    type Retention = RetainEntries;

    fn matches_version(bundle: &Self::Bundle, version: TxVersion) -> bool {
        RetainTransparent::matches_version(&bundle.0, version)
    }
    fn v7_lock_time(bundle: &Self::Bundle) -> Option<u32> {
        RetainTransparent::v7_lock_time(&bundle.0)
    }
    fn input_count(bundle: &Self::Bundle) -> usize {
        RetainTransparent::input_count(&bundle.0)
    }
    fn output_count(bundle: &Self::Bundle) -> usize {
        bundle.1
    }
    fn input(bundle: &Self::Bundle, index: usize) -> Option<(OutPoint, u32)> {
        RetainTransparent::input(&bundle.0, index)
    }
    fn output_value(bundle: &Self::Bundle, index: usize) -> Option<Zatoshis> {
        RetainTransparent::output_value(&bundle.0, index)
    }
    fn write_output<W: IoWrite>(bundle: &Self::Bundle, index: usize, writer: W) -> io::Result<()> {
        RetainTransparent::write_output(&bundle.0, index, writer)
    }
}

impl CompleteTransparent for CustomTransparent {
    type Effects = RetainedTransparentPart;

    fn read_legacy(bundle: LegacyTransparentBundleBytes) -> io::Result<Option<Self::Bundle>> {
        Ok(RetainTransparent::read_legacy(bundle)?.map(IndexedTransparent::new))
    }
    fn read_v7(bundle: TransparentBundleBytes) -> io::Result<Option<Self::Bundle>> {
        Ok(RetainTransparent::read_v7(bundle)?.map(IndexedTransparent::new))
    }
    fn legacy_bytes(bundle: &Self::Bundle) -> io::Result<Cow<'_, LegacyTransparentBundleBytes>> {
        RetainTransparent::legacy_bytes(&bundle.0)
    }
    fn v7_bytes(bundle: &Self::Bundle, lock_time: u32) -> io::Result<TransparentBundleBytes> {
        RetainTransparent::v7_bytes(&bundle.0, lock_time)
    }
    fn into_effects(bundle: Self::Bundle) -> TransparentEffectsBytes {
        RetainTransparent::into_effects(bundle.0)
    }
    fn auth_digest(version: TxVersion, bundle: &Self::Bundle) -> Option<Hash> {
        RetainTransparent::auth_digest(version, &bundle.0)
    }
}

impl MapTransparentAuth<RetainTransparent, CustomTransparent> for Index {
    fn map_bundle(self, bundle: RetainedTransparent) -> IndexedTransparent {
        IndexedTransparent::new(bundle)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Inventory {
    version: TxVersion,
    transparent: Option<(usize, usize)>,
    sapling: bool,
    orchard: bool,
    ironwood: bool,
    retained: Vec<BundleId>,
}

struct InventoryDigester;

impl<A: Authorization> TransactionDigest<A> for InventoryDigester {
    type HeaderDigest = TxVersion;
    type TransparentDigest = Option<(usize, usize)>;
    type SaplingDigest = bool;
    type OrchardDigest = bool;
    type IronwoodDigest = bool;
    type CoinbaseDigest = ();
    type ValuePoolDeltasDigest = ();
    type UnrecognizedBundleDigest = Vec<BundleId>;
    type Digest = Inventory;

    fn digest_header(
        &self,
        version: TxVersion,
        _: BranchId,
        _: u32,
        _: BlockHeight,
    ) -> Self::HeaderDigest {
        version
    }

    fn digest_transparent(
        &self,
        _: TxVersion,
        bundle: Option<&<A::Transparent as TransparentPart>::Bundle>,
        _: u32,
    ) -> Self::TransparentDigest {
        bundle.map(|bundle| {
            (
                A::Transparent::input_count(bundle),
                A::Transparent::output_count(bundle),
            )
        })
    }

    fn digest_sapling(
        &self,
        _: TxVersion,
        bundle: Option<&SaplingBundle<A>>,
    ) -> Result<Self::SaplingDigest, V7DigestError> {
        Ok(bundle.is_some())
    }

    fn digest_orchard(
        &self,
        _: TxVersion,
        bundle: Option<&OrchardBundle<A>>,
    ) -> Result<Self::OrchardDigest, V7DigestError> {
        Ok(bundle.is_some())
    }

    fn digest_ironwood(
        &self,
        _: TxVersion,
        bundle: Option<&IronwoodBundle<A>>,
    ) -> Result<Self::IronwoodDigest, V7DigestError> {
        Ok(bundle.is_some())
    }

    fn digest_coinbase(&self, _: TxVersion, _: Option<&CoinbaseBundle>) {}

    fn digest_value_pool_deltas(&self, _: TxVersion, _: &ValuePoolDeltas) {}

    fn digest_unrecognized_bundles(
        &self,
        bundles: &BTreeMap<BundleType, uninterpreted::Bundle>,
        _: &impl BundleDigestProvider,
    ) -> Result<Self::UnrecognizedBundleDigest, V7DigestError> {
        Ok(bundles.values().map(uninterpreted::Bundle::id).collect())
    }

    fn combine(
        &self,
        version: Self::HeaderDigest,
        transparent: Self::TransparentDigest,
        sapling: Self::SaplingDigest,
        orchard: Self::OrchardDigest,
        ironwood: Self::IronwoodDigest,
        (): Self::CoinbaseDigest,
        (): Self::ValuePoolDeltasDigest,
        retained: Self::UnrecognizedBundleDigest,
    ) -> Inventory {
        Inventory {
            version,
            transparent,
            sapling,
            orchard,
            ironwood,
            retained,
        }
    }
}

fn extension_id() -> BundleId {
    BundleId::new(BundleType::new(99).unwrap(), BundleVariant::new(7).unwrap())
}

fn prevout() -> TransparentOutPointBytes {
    TransparentOutPointBytes::from_parts(TxId::from_bytes([1; 32]), 0)
}

fn transparent_output() -> TransparentOutputBytes {
    TransparentOutputBytes::from_parts(
        TransparentOutputValueBytes::from_i64(750),
        TransparentScriptBytes::from_bytes(vec![0x51]),
    )
}

fn sapling_spend(cv: [u8; 32]) -> SaplingSpendBytes {
    SaplingSpendBytes::from_parts(cv, ZERO_FIELD, SAPLING_POINT)
}

fn sapling_output() -> SaplingOutputBytes {
    SaplingOutputBytes::from_parts(SAPLING_POINT, ZERO_FIELD, SAPLING_POINT, [0; 580], [0; 80])
}

fn orchard_action(cv: [u8; 32]) -> OrchardActionBytes {
    OrchardActionBytes::from_parts(
        cv,
        ZERO_FIELD,
        ORCHARD_POINT,
        ZERO_FIELD,
        ORCHARD_POINT,
        [0; 580],
        [0; 80],
    )
}

/// Non-empty legacy bundles with well-formed encodings but dummy proofs and signatures.
fn legacy_wire(version: TxVersion, include: impl Fn(BundleType) -> bool) -> TransactionBytes {
    legacy_wire_with_fields(version, include, None)
}

fn legacy_wire_with_fields(
    version: TxVersion,
    include: impl Fn(BundleType) -> bool,
    malformed: Option<BundleType>,
) -> TransactionBytes {
    let transparent = LegacyTransparentBundleBytes::from_parts(
        vec![LegacyTransparentInputBytes::from_parts(
            prevout(),
            TransparentScriptBytes::from_bytes(vec![]),
            SEQUENCE,
        )],
        vec![transparent_output()],
    );
    let sapling = include(BundleType::SAPLING).then(|| {
        SaplingBundleBytes::from_parts(
            vec![sapling_spend(if malformed == Some(BundleType::SAPLING) {
                MALFORMED_POINT
            } else {
                SAPLING_POINT
            })],
            vec![sapling_output()],
            if malformed == Some(BundleType::SAPLING) {
                i64::MAX
            } else {
                5
            },
            Some(ZERO_FIELD),
            vec![DUMMY_SAPLING_PROOF],
            vec![DUMMY_SIGNATURE],
            vec![DUMMY_SAPLING_PROOF],
            Some(DUMMY_SIGNATURE),
        )
        .unwrap()
    });
    let orchard = |kind, balance| {
        include(kind).then(|| {
            OrchardBundleBytes::from_parts(
                vec![orchard_action(if malformed == Some(kind) {
                    MALFORMED_POINT
                } else {
                    ORCHARD_POINT
                })],
                ORCHARD_FLAGS,
                if malformed == Some(kind) {
                    i64::MIN
                } else {
                    balance
                },
                ZERO_FIELD,
                vec![0; ORCHARD_PROOF_SIZE],
                vec![DUMMY_SIGNATURE],
                DUMMY_SIGNATURE,
            )
            .unwrap()
        })
    };
    let orchard_bundle = orchard(BundleType::ORCHARD, -6);
    let body = match version {
        TxVersion::V5 => TransactionBodyBytes::V5(V5TransactionBodyBytes::from_parts(
            transparent,
            sapling,
            orchard_bundle,
        )),
        TxVersion::V6 => TransactionBodyBytes::V6(V6TransactionBodyBytes::from_parts(
            transparent,
            sapling,
            orchard_bundle,
            orchard(BundleType::IRONWOOD, 7),
        )),
        _ => unreachable!("the fixture only exercises ZIP 244 and ZIP 229"),
    };
    TransactionBytes::from_parts(version, Some(BranchId::Nu7.into()), 0, EXPIRY, body).unwrap()
}

/// ZIP 248 bundles with dummy authorization. An optional defect invalidates only
/// native interpretation, not the wire framing.
fn v7_wire(
    malformed: Option<BundleType>,
    include: impl Fn(BundleType) -> bool,
) -> TransactionBytes {
    v7_wire_with_sighash_info(malformed, include, |_, _| SighashInfoBytes::v0())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SighashPosition {
    /// Transparent input, Sapling spend, or Orchard-family action.
    Input,
    Binding,
}

fn v7_wire_with_sighash_info(
    malformed: Option<BundleType>,
    include: impl Fn(BundleType) -> bool,
    sighash_info: impl Fn(BundleType, SighashPosition) -> SighashInfoBytes,
) -> TransactionBytes {
    let point = |kind, valid| {
        if malformed == Some(kind) {
            MALFORMED_POINT
        } else {
            valid
        }
    };
    let transparent = TransparentEffectsBytes::from_parts(
        vec![TransparentInputEffectingBytes::from_parts(
            prevout(),
            SEQUENCE,
        )],
        vec![transparent_output()],
    );
    let transparent_auth =
        TransparentAuthBytes::from_parts(vec![TransparentInputAuthBytes::from_parts(
            sighash_info(BundleType::TRANSPARENT, SighashPosition::Input),
            TransparentScriptBytes::from_bytes(vec![]),
        )]);
    let sapling = V7SaplingBundleBytes::from_parts(
        vec![sapling_spend(point(BundleType::SAPLING, SAPLING_POINT))],
        vec![sapling_output()],
    );
    let sapling_sig = |position| {
        SaplingSignatureBytes::from_parts(
            sighash_info(BundleType::SAPLING, position),
            DUMMY_SIGNATURE,
        )
    };
    let sapling_auth = V7SaplingAuthBytes::from_parts(
        Some(ZERO_FIELD),
        vec![DUMMY_SAPLING_PROOF],
        vec![sapling_sig(SighashPosition::Input)],
        vec![DUMMY_SAPLING_PROOF],
        Some(sapling_sig(SighashPosition::Binding)),
    );

    let orchard = |kind| {
        V7OrchardBundleBytes::from_parts(
            vec![orchard_action(point(kind, ORCHARD_POINT))],
            V7_ORCHARD_FLAGS,
        )
    };
    let orchard_auth = |kind| {
        let sig = |position| {
            OrchardSignatureBytes::from_parts(sighash_info(kind, position), DUMMY_SIGNATURE)
        };
        V7OrchardAuthBytes::from_parts(
            Some(ZERO_FIELD),
            vec![0; ORCHARD_PROOF_SIZE],
            vec![sig(SighashPosition::Input)],
            Some(sig(SighashPosition::Binding)),
        )
    };

    let body = V7TransactionBodyBytes::from_parts(
        vec![],
        [
            V7EffectBundleBytes::Transparent(transparent),
            V7EffectBundleBytes::Sapling(sapling),
            V7EffectBundleBytes::Orchard(orchard(BundleType::ORCHARD)),
            V7EffectBundleBytes::Ironwood(orchard(BundleType::IRONWOOD)),
            V7EffectBundleBytes::Opaque(
                OpaqueEffectBundleBytes::from_parts(extension_id(), EXTENSION_EFFECTS.to_vec())
                    .unwrap(),
            ),
        ]
        .into_iter()
        .filter(|bundle| include(bundle.bundle_type()))
        .collect(),
        [
            V7AuthBundleBytes::Transparent(transparent_auth),
            V7AuthBundleBytes::Sapling(sapling_auth),
            V7AuthBundleBytes::Orchard(orchard_auth(BundleType::ORCHARD)),
            V7AuthBundleBytes::Ironwood(orchard_auth(BundleType::IRONWOOD)),
            V7AuthBundleBytes::Opaque(
                OpaqueAuthBundleBytes::from_parts(extension_id(), EXTENSION_AUTH.to_vec()).unwrap(),
            ),
        ]
        .into_iter()
        .filter(|bundle| include(bundle.bundle_type()))
        .collect(),
    )
    .unwrap();
    TransactionBytes::from_v7_parts(BranchId::Nu8.into(), EXPIRY, body).unwrap()
}

fn selected(kind: BundleType) -> bool {
    match kind {
        BundleType::SAPLING => cfg!(feature = "sapling"),
        BundleType::ORCHARD | BundleType::IRONWOOD => cfg!(feature = "orchard"),
        BundleType::TRANSPARENT => true,
        _ => false,
    }
}

fn bytes_and_round_trip(bytes: &TransactionBytes) -> Vec<u8> {
    let mut encoded = Vec::new();
    bytes.write(&mut encoded).unwrap();
    assert_eq!(TransactionBytes::read(encoded.as_slice()).unwrap(), *bytes);
    encoded
}

fn hash(data: &[u8]) -> Hash {
    Params::new().hash_length(32).hash(data)
}

fn extension_digests() -> SuppliedBundleDigests {
    let mut supplied = SuppliedBundleDigests::new();
    supplied
        .insert_effects(extension_id(), hash(EXTENSION_EFFECTS))
        .unwrap();
    supplied
        .insert_auth(extension_id(), hash(EXTENSION_AUTH))
        .unwrap();
    supplied
}

fn sighashes<A: Authorization>(
    data: TransactionData<A>,
    provider: &impl BundleDigestProvider,
) -> Vec<[u8; 32]> {
    let script = Script::default();
    let output = TxOut::new(PREVOUT_VALUE, script.clone());
    let context = TransparentSigningContext::new(vec![(prevout().into(), output)]);
    let precomputed =
        PrecomputedSighashData::new_zip244_with_context(data, provider, &context).unwrap();
    let tx = precomputed.tx();
    let transparent_input = TransparentSignableInput::from_input_count(
        tx.transparent_input_count(),
        SighashType::ALL,
        0,
        &script,
        &script,
        PREVOUT_VALUE,
    )
    .unwrap();
    let mut signable = vec![SignableInput::transparent(tx.version(), transparent_input)];
    if tx.version() == TxVersion::V7 {
        for (kind, spend, binding) in [
            (
                BundleType::SAPLING,
                V7SignatureContext::SaplingSpend { index: 0 },
                V7SignatureContext::SaplingBinding,
            ),
            (
                BundleType::ORCHARD,
                V7SignatureContext::OrchardAction { index: 0 },
                V7SignatureContext::OrchardBinding,
            ),
            (
                BundleType::IRONWOOD,
                V7SignatureContext::IronwoodAction { index: 0 },
                V7SignatureContext::IronwoodBinding,
            ),
        ] {
            let typed = match kind {
                BundleType::SAPLING => tx.sapling_bundle().is_some(),
                BundleType::ORCHARD => tx.orchard_bundle().is_some(),
                BundleType::IRONWOOD => tx.ironwood_bundle().is_some(),
                _ => unreachable!(),
            };
            if typed || tx.uninterpreted_bundles().contains_key(&kind) {
                signable.extend([SignableInput::V7(spend), SignableInput::V7(binding)]);
            }
        }
    } else {
        signable.push(SignableInput::Shielded);
    }
    signable
        .iter()
        .map(|input| *precomputed.signature_hash(input).unwrap().as_ref())
        .collect()
}

fn check_constructed(bytes: &TransactionBytes, report: &mut String) {
    let wire = bytes_and_round_trip(bytes);
    let parsed = Transaction::<SelectedAuth>::read(wire.as_slice(), BranchId::Sprout).unwrap();
    let tx = parsed.clone().into_data();
    let transparent = tx.transparent_bundle().cloned();
    let sapling = tx.sapling_bundle().cloned();
    let orchard = tx.orchard_bundle().cloned();
    let ironwood = tx.ironwood_bundle().cloned();
    let rebuilt = match tx.version() {
        TxVersion::V5 => TransactionData::<ConsumerAuth>::from_parts(
            tx.version(),
            tx.consensus_branch_id(),
            tx.lock_time(),
            tx.expiry_height(),
            transparent,
            None,
            sapling,
            orchard,
        ),
        TxVersion::V6 => TransactionData::<ConsumerAuth>::from_parts_v6(
            tx.consensus_branch_id(),
            tx.lock_time(),
            tx.expiry_height(),
            transparent,
            sapling,
            orchard,
            ironwood,
        ),
        TxVersion::V7 => TransactionData::<ConsumerAuth>::from_parts_v7(
            tx.consensus_branch_id(),
            tx.lock_time(),
            tx.expiry_height(),
            transparent,
            sapling,
            orchard,
            ironwood,
        ),
        _ => unreachable!(),
    };
    assert_eq!(
        rebuilt.digest(InventoryDigester, &()).unwrap(),
        Inventory {
            version: tx.version(),
            transparent: Some((1, 1)),
            sapling: selected(BundleType::SAPLING),
            orchard: selected(BundleType::ORCHARD),
            ironwood: tx.version() != TxVersion::V5 && selected(BundleType::IRONWOOD),
            retained: vec![],
        },
    );
    let txid = to_txid(
        rebuilt.version(),
        rebuilt.consensus_branch_id(),
        &rebuilt.txid_digests(&()).unwrap(),
    )
    .unwrap();
    assert_eq!(txid, parsed.txid());
    let mut orchard_calls = 0;
    let mut ironwood_calls = 0;
    let mapped = rebuilt.map_bundles::<SelectedAuth>(
        |bundle| bundle,
        |bundle| bundle,
        |bundle| {
            orchard_calls += 1;
            bundle
        },
        |bundle| {
            ironwood_calls += 1;
            bundle
        },
    );
    assert_eq!((orchard_calls, ironwood_calls), (1, 1));
    let round_tripped = mapped
        .try_map_bundles::<ConsumerAuth, Infallible>(Ok, Ok, Ok, Ok)
        .unwrap()
        .try_map_bundles::<SelectedAuth, Infallible>(Ok, Ok, Ok, Ok)
        .unwrap()
        .freeze()
        .unwrap();
    assert_eq!(round_tripped.txid(), txid);
    let mut reencoded = Vec::new();
    round_tripped.write(&mut reencoded).unwrap();
    assert_eq!(reencoded, wire);
    let effects: Transaction<SelectedEffects> = round_tripped.into_effects().unwrap();
    assert_eq!(effects.txid(), txid);
    let sigs = sighashes(tx, &());
    assert_eq!(sighashes(effects.into_data(), &()), sigs);
    let auth = parsed.auth_commitment(&()).unwrap();
    writeln!(
        report,
        "{:?} constructed: wire={} txid={txid} auth={} sighashes={sigs:02x?}",
        bytes.version(),
        hash(&wire).to_hex(),
        auth.to_hex(),
    )
    .unwrap();
}

fn check_retained(
    bytes: &TransactionBytes,
    supplied: &SuppliedBundleDigests,
    report: &mut String,
) -> Vec<[u8; 32]> {
    let wire = bytes_and_round_trip(bytes);
    let tx = Transaction::<Authorized>::read_with_bundle_digests(
        wire.as_slice(),
        BranchId::Sprout,
        supplied,
    )
    .unwrap();
    // An explicit non-native type does not turn into a native transaction just
    // because another package activates a protocol.
    let _: Option<&Infallible> = tx.sapling_bundle();
    let _: Option<&Infallible> = tx.orchard_bundle();
    let _: Option<&Infallible> = tx.ironwood_bundle();
    let body = bytes.body().as_v7().unwrap();
    let retained = tx.uninterpreted_bundles();
    assert_eq!(retained.len(), body.effect_bundles().len() - 1);
    assert_eq!(
        tx.digest(InventoryDigester, supplied).unwrap().retained,
        body.effect_bundles()
            .iter()
            .filter(|effects| effects.bundle_type() != BundleType::TRANSPARENT)
            .map(V7EffectBundleBytes::digest_key)
            .collect::<Vec<_>>(),
    );
    for effects in body.effect_bundles() {
        let kind = effects.bundle_type();
        if kind != BundleType::TRANSPARENT {
            let bundle = &retained[&kind];
            assert_eq!(bundle.id(), effects.digest_key());
            assert_eq!(bundle.effects(), effects);
            assert_eq!(bundle.auth(), body.auth_bundle(kind));
        }
    }
    let mut not_serializable = Vec::new();
    assert!(tx.write(&mut not_serializable).is_err());
    assert!(not_serializable.is_empty());

    let txid = tx.txid();
    assert_eq!(txid, bytes.v7_txid(supplied).unwrap());
    let auth = tx.auth_commitment(supplied).unwrap();
    assert_eq!(auth, bytes.v7_auth_commitment(supplied).unwrap());
    if retained.contains_key(&extension_id().bundle_type()) {
        assert!(matches!(
            tx.txid_digests(&()),
            Err(V7DigestError::MissingEffectsDigest { key }) if key == extension_id()
        ));
        assert!(matches!(
            tx.auth_commitment(&()),
            Err(V7DigestError::MissingAuthDigest { key }) if key == extension_id()
        ));
    }

    let data = tx.into_data();
    let mapped = data
        .clone()
        .map_bundles::<Authorized>(|b| b, |b| b, |b| b, |b| b);
    assert_eq!(data.uninterpreted_bundles(), mapped.uninterpreted_bundles());
    let sigs = sighashes(mapped, supplied);
    let pruned = TransactionData::<EffectsOnly>::from_effects_bytes(
        TransactionBytes::from_v7_parts(
            BranchId::Nu8.into(),
            EXPIRY,
            V7TransactionBodyBytes::from_parts(
                body.value_pool_deltas().to_vec(),
                body.effect_bundles().to_vec(),
                vec![],
            )
            .unwrap(),
        )
        .unwrap(),
        BranchId::Sprout,
    )
    .unwrap();
    let projected = data.into_effects().unwrap();
    assert_eq!(
        pruned.uninterpreted_bundles(),
        projected.uninterpreted_bundles()
    );
    assert!(
        pruned
            .uninterpreted_bundles()
            .values()
            .all(|b| b.auth().is_none())
    );
    let effects = Transaction::<EffectsOnly>::from_effects(pruned, supplied).unwrap();
    assert_eq!(effects.txid(), txid);
    assert_eq!(sighashes(effects.into_data(), supplied), sigs);
    writeln!(
        report,
        "retained: wire={} txid={txid} auth={} sighashes={sigs:02x?}",
        hash(&wire).to_hex(),
        auth.to_hex(),
    )
    .unwrap();
    sigs
}

#[cfg(feature = "orchard")]
fn check_independent_orchard_slots(bytes: &TransactionBytes, supplied: &impl BundleDigestProvider) {
    type NativeOrchard = Authorized<RetainSapling, SelectedOrchard, RetainOrchard>;
    type NativeIronwood = Authorized<RetainSapling, RetainOrchard, SelectedOrchard>;

    let orchard =
        TransactionData::<NativeOrchard>::from_bytes(bytes.clone(), BranchId::Sprout).unwrap();
    let ironwood =
        TransactionData::<NativeIronwood>::from_bytes(bytes.clone(), BranchId::Sprout).unwrap();
    assert!(orchard.orchard_bundle().is_some());
    assert!(orchard.ironwood_bundle().is_some());
    assert!(ironwood.orchard_bundle().is_some());
    assert!(ironwood.ironwood_bundle().is_some());
    assert!(
        !orchard
            .uninterpreted_bundles()
            .contains_key(&BundleType::IRONWOOD)
    );
    assert!(
        !ironwood
            .uninterpreted_bundles()
            .contains_key(&BundleType::ORCHARD)
    );
    assert_eq!(orchard.to_transaction_bytes().unwrap(), *bytes);
    assert_eq!(ironwood.to_transaction_bytes().unwrap(), *bytes);

    let retained = RetainedTransaction::read_with_bundle_digests(
        bytes_and_round_trip(bytes).as_slice(),
        BranchId::Sprout,
        supplied,
    )
    .unwrap();
    let expected = retained.txid();
    let expected_auth = retained.auth_commitment(supplied).unwrap();
    assert_eq!(
        orchard.digest(BlockTxCommitmentDigester, supplied).unwrap(),
        expected_auth
    );
    assert_eq!(
        ironwood
            .digest(BlockTxCommitmentDigester, supplied)
            .unwrap(),
        expected_auth
    );
    let orchard_effects =
        Transaction::from_effects(orchard.into_effects().unwrap(), supplied).unwrap();
    let ironwood_effects =
        Transaction::from_effects(ironwood.into_effects().unwrap(), supplied).unwrap();
    assert_eq!(orchard_effects.txid(), expected);
    assert_eq!(ironwood_effects.txid(), expected);
}

fn check_lossless_shielded_retention(
    bytes: &TransactionBytes,
    provider: &impl BundleDigestProvider,
    report: &mut String,
) {
    type Custom =
        Authorized<IndexSapling, RetainOrchard, RetainOrchard, RetainSprout, CustomTransparent>;
    let wire = bytes_and_round_trip(bytes);
    let data =
        TransactionData::<RetainedAuthorized>::from_bytes(bytes.clone(), BranchId::Sprout).unwrap();
    let auth = data.digest(BlockTxCommitmentDigester, provider).unwrap();
    let digests = data.txid_digests(provider).unwrap();
    let txid = to_txid(data.version(), data.consensus_branch_id(), &digests).unwrap();
    let sigs = sighashes(data.clone(), provider);
    assert_eq!(data.to_transaction_bytes().unwrap(), *bytes);
    let expected_ironwood = bytes.version() != TxVersion::V5;
    assert_eq!(data.ironwood_bundle().is_some(), expected_ironwood);
    assert!(data.sapling_bundle().is_some() && data.orchard_bundle().is_some());

    let custom = TransactionData::<Custom>::from_bytes(bytes.clone(), BranchId::Sprout).unwrap();
    assert_eq!(custom.sapling_bundle().unwrap().spend_count, 1);
    assert_eq!(custom.to_transaction_bytes().unwrap(), *bytes);
    let identity = data
        .clone()
        .map_authorization::<RetainedAuthorized>((), (), (), ());
    assert_eq!(
        bytes_and_round_trip(&identity.to_transaction_bytes().unwrap()),
        wire
    );
    let custom = data.map_authorization::<Custom>(Index, Index, (), ());
    assert_eq!(custom.to_transaction_bytes().unwrap(), *bytes);
    assert_eq!(
        custom.digest(BlockTxCommitmentDigester, provider).unwrap(),
        auth
    );
    assert_eq!(sighashes(custom, provider), sigs);

    let projected = Transaction::from_effects(identity.into_effects().unwrap(), provider).unwrap();
    assert_eq!(projected.txid(), txid);
    assert_eq!(sighashes(projected.into_data(), provider), sigs);
    if bytes.version() == TxVersion::V7 {
        let custom = TransactionData::<Custom>::from_bytes(bytes.clone(), BranchId::Sprout)
            .unwrap()
            .map_bundles::<Custom>(
                |b| b,
                |b| {
                    b.map(|mut bundle| {
                        let (effects, _) = bundle.wire.v7().unwrap();
                        let invalid_auth =
                            V7SaplingAuthBytes::from_parts(None, vec![], vec![], vec![], None);
                        bundle.wire = RetainSapling::read_v7(
                            effects,
                            Some(&invalid_auth),
                            RetainSapling::value_balance(&bundle.wire).unwrap(),
                        )
                        .unwrap();
                        bundle
                    })
                },
                |b| b,
                |b| b,
            );
        assert_eq!(
            custom.digest(InventoryDigester, provider).unwrap_err(),
            V7DigestError::InvalidV7Bundle {
                key: BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
            },
        );
        assert_eq!(bytes.v7_txid(provider).unwrap(), txid);
        assert_eq!(bytes.v7_auth_commitment(provider).unwrap(), auth);
    } else {
        let unencodable = TransactionData::<Custom>::from_bytes(bytes.clone(), BranchId::Sprout)
            .unwrap()
            .map_bundles::<Custom>(
                |b| b,
                |b| {
                    b.map(|mut bundle| {
                        bundle.reject_legacy_write = true;
                        bundle
                    })
                },
                |b| b,
                |b| b,
            );
        assert!(unencodable.txid_digests(provider).is_ok());
        let error = unencodable
            .freeze()
            .err()
            .expect("a digestible bundle can still be unencodable");
        assert_eq!(error.to_string(), "custom codec refused bundle");

        let tx = RetainedTransaction::read(wire.as_slice(), BranchId::Sprout).unwrap();
        assert_eq!(tx.txid(), txid);
        let mut roundtrip = Vec::new();
        tx.write(&mut roundtrip).unwrap();
        assert_eq!(wire, roundtrip);
        #[cfg(all(feature = "sapling", feature = "orchard"))]
        {
            let native =
                Transaction::<SelectedAuth>::read(wire.as_slice(), BranchId::Sprout).unwrap();
            assert_eq!(native.txid(), txid);
            assert_eq!(native.auth_commitment(provider).unwrap(), auth);
            assert_eq!(sighashes(native.into_data(), provider), sigs);
        }
    }
    writeln!(
        report,
        "retained shielded {:?}: txid={txid} auth={} sighashes={sigs:02x?}",
        bytes.version(),
        auth.to_hex()
    )
    .unwrap();
}

fn early_wire(version: TxVersion, malformed: bool) -> TransactionBytes {
    let transparent = LegacyTransparentBundleBytes::from_parts(
        vec![LegacyTransparentInputBytes::from_parts(
            prevout(),
            TransparentScriptBytes::default(),
            SEQUENCE,
        )],
        vec![TransparentOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(if malformed {
                -1
            } else {
                i64::from(ZatBalance::from(PREVOUT_VALUE))
            }),
            TransparentScriptBytes::default(),
        )],
    );
    let with_sapling = version == TxVersion::V4;
    let sapling = with_sapling.then(|| {
        V4SaplingBundleBytes::from_parts(
            if malformed { i64::MAX } else { 0 },
            vec![SaplingSpendV4Bytes::from_parts(
                if malformed {
                    MALFORMED_POINT
                } else {
                    SAPLING_POINT
                },
                ZERO_FIELD,
                ZERO_FIELD,
                SAPLING_POINT,
                DUMMY_SAPLING_PROOF,
                DUMMY_SIGNATURE,
            )],
            vec![SaplingOutputV4Bytes::from_parts(
                SAPLING_POINT,
                ZERO_FIELD,
                SAPLING_POINT,
                [0; 580],
                [0; 80],
                DUMMY_SAPLING_PROOF,
            )],
        )
    });
    let sprout = version.has_sprout().then(|| {
        SproutBundleBytes::from_parts(
            vec![SproutJoinSplitBytes::from_parts(
                if malformed { u64::MAX } else { 0 },
                0,
                ZERO_FIELD,
                [ZERO_FIELD; 2],
                [ZERO_FIELD; 2],
                ZERO_FIELD,
                ZERO_FIELD,
                [ZERO_FIELD; 2],
                if with_sapling {
                    SproutProofBytes::Groth(DUMMY_SAPLING_PROOF)
                } else {
                    SproutProofBytes::Phgr([0; 296])
                },
                [[0; 601]; 2],
            )],
            ZERO_FIELD,
            DUMMY_SIGNATURE,
        )
        .unwrap()
    });
    let body = LegacyTransactionBodyBytes::from_parts(
        transparent,
        sapling,
        sprout,
        with_sapling.then_some(DUMMY_SIGNATURE),
    )
    .unwrap();
    TransactionBytes::from_parts(
        version,
        None,
        0,
        if version.has_overwinter() {
            EXPIRY
        } else {
            0.into()
        },
        TransactionBodyBytes::Legacy(body),
    )
    .unwrap()
}

fn check_early_formats(report: &mut String) {
    type Custom =
        Authorized<RetainSapling, RetainOrchard, RetainOrchard, CustomSprout, CustomTransparent>;
    type WithoutSprout =
        Authorized<RetainSapling, RetainOrchard, RetainOrchard, RejectSprout, RetainTransparent>;
    type WithoutTransparent =
        Authorized<RetainSapling, RetainOrchard, RetainOrchard, RetainSprout, RejectTransparent>;
    for version in [
        TxVersion::Sprout(1),
        TxVersion::Sprout(2),
        TxVersion::V3,
        TxVersion::V4,
    ] {
        let branch = match version {
            TxVersion::V3 => BranchId::Overwinter,
            TxVersion::V4 => BranchId::Sapling,
            _ => BranchId::Sprout,
        };
        let bytes = early_wire(version, false);
        let wire = bytes_and_round_trip(&bytes);
        let tx = RetainedTransaction::read(wire.as_slice(), branch).unwrap();
        assert_eq!(tx.to_transaction_bytes().unwrap(), bytes);
        assert_eq!(
            Transaction::<Custom>::read(wire.as_slice(), branch)
                .unwrap()
                .txid(),
            tx.txid()
        );
        assert!(TransactionData::<WithoutTransparent>::from_bytes(bytes.clone(), branch).is_err());
        assert_eq!(
            TransactionData::<WithoutSprout>::from_bytes(bytes.clone(), branch).is_err(),
            version.has_sprout(),
        );
        assert_eq!(
            tx.try_reinterpret::<RetainSapling, RetainOrchard, RetainOrchard, CustomSprout, CustomTransparent>()
                .unwrap().to_transaction_bytes().unwrap(),
            bytes,
        );
        assert!(tx.auth_commitment(&()).is_err());
        assert!(tx.txid_digests(&()).is_err());
        let txid = tx.txid();
        let data = tx.into_data();
        let mut sig = None;
        if version.has_overwinter() {
            let precomputed = PrecomputedSighashData::new_zip143(data.clone()).unwrap();
            let custom = TransactionData::<Custom>::from_bytes(bytes.clone(), branch).unwrap();
            let custom = PrecomputedSighashData::new_zip143(custom).unwrap();
            let script = Script::default();
            let input = SignableInput::Transparent(
                TransparentSignableInput::from_input_count(
                    1,
                    SighashType::ALL,
                    0,
                    &script,
                    &script,
                    PREVOUT_VALUE,
                )
                .unwrap(),
            );
            for input in [input, SignableInput::Shielded] {
                assert_eq!(
                    precomputed.signature_hash(&input).unwrap().as_ref(),
                    custom.signature_hash(&input).unwrap().as_ref()
                );
            }
            sig = Some(
                *precomputed
                    .signature_hash(&SignableInput::Shielded)
                    .unwrap()
                    .as_ref(),
            );
        }
        assert!(data.into_effects().is_err());

        let malformed = early_wire(version, true);
        let raw = bytes_and_round_trip(&malformed);
        let round_trip = RetainedTransaction::read(raw.as_slice(), branch).unwrap();
        assert_eq!(round_trip.to_transaction_bytes().unwrap(), malformed);
        assert!(Transaction::<SelectedAuth>::read(raw.as_slice(), branch).is_err());
        writeln!(
            report,
            "retained {version:?}: txid={txid} shielded_sighash={sig:02x?}"
        )
        .unwrap();
    }
}

fn check_legacy_rejections(version: TxVersion) {
    type RejectS = Authorized<RejectSapling, RetainOrchard, RetainOrchard>;
    type RejectO = Authorized<RetainSapling, RejectOrchard, RetainOrchard>;
    type RejectI = Authorized<RetainSapling, RetainOrchard, RejectOrchard>;
    let mixed = legacy_wire(version, |_| true);
    assert!(TransactionData::<RejectS>::from_bytes(mixed.clone(), BranchId::Sprout).is_err());
    assert!(TransactionData::<RejectO>::from_bytes(mixed.clone(), BranchId::Sprout).is_err());
    assert_eq!(
        TransactionData::<RejectI>::from_bytes(mixed, BranchId::Sprout).is_err(),
        version == TxVersion::V6,
    );
    for kind in [
        BundleType::SAPLING,
        BundleType::ORCHARD,
        BundleType::IRONWOOD,
    ] {
        if kind == BundleType::IRONWOOD && version == TxVersion::V5 {
            continue;
        }
        let bytes = legacy_wire_with_fields(version, |candidate| candidate == kind, Some(kind));
        let wire = bytes_and_round_trip(&bytes);
        let retained = RetainedTransaction::read(wire.as_slice(), BranchId::Sprout).unwrap();
        assert_eq!(retained.to_transaction_bytes().unwrap(), bytes);
        assert!(
            retained
                .fee_paid::<zcash_protocol::value::BalanceError, _>(|_| Ok(Some(PREVOUT_VALUE)))
                .is_err()
        );
        assert_eq!(
            retained.clone().into_effects().unwrap().txid(),
            retained.txid()
        );
        assert!(Transaction::<SelectedAuth>::read(wire.as_slice(), BranchId::Sprout).is_err());
    }
}

fn check_v7_slot_policies() {
    type NoT =
        Authorized<RetainSapling, RetainOrchard, RetainOrchard, RetainSprout, RejectTransparent>;
    type NoI =
        Authorized<RetainSapling, RetainOrchard, RejectOrchard, RetainSprout, RetainTransparent>;
    let mixed = v7_wire(None, |kind| kind != extension_id().bundle_type());
    let body = mixed.body().as_v7().unwrap();
    let pruned = TransactionBytes::from_v7_parts(
        BranchId::Nu8.into(),
        EXPIRY,
        V7TransactionBodyBytes::from_parts(vec![], body.effect_bundles().to_vec(), vec![]).unwrap(),
    )
    .unwrap();
    let tx = RetainedTransaction::read(bytes_and_round_trip(&pruned).as_slice(), BranchId::Sprout)
        .unwrap();
    assert_eq!(tx.to_transaction_bytes().unwrap(), pruned);
    assert_eq!(
        tx.auth_commitment(&()).unwrap(),
        pruned.v7_auth_commitment(&()).unwrap()
    );
    assert!(tx.try_reinterpret::<RetainSapling, RetainOrchard, RetainOrchard, RetainSprout, RejectTransparent>().is_err());

    for kind in [BundleType::TRANSPARENT, BundleType::IRONWOOD] {
        let variant = BundleVariant::new(1).unwrap();
        let id = BundleId::new(kind, variant);
        let delta = ValuePoolDeltaBytes::from_parts(
            kind,
            variant,
            i64::from(ZatBalance::from(PREVOUT_VALUE)),
        )
        .unwrap();
        let cases = [
            V7TransactionBodyBytes::from_parts(vec![delta], vec![], vec![]).unwrap(),
            V7TransactionBodyBytes::from_parts(
                vec![],
                vec![V7EffectBundleBytes::Opaque(
                    OpaqueEffectBundleBytes::from_parts(id, EXTENSION_EFFECTS.to_vec()).unwrap(),
                )],
                vec![],
            )
            .unwrap(),
        ];
        for body in cases {
            let bytes =
                TransactionBytes::from_v7_parts(BranchId::Nu8.into(), EXPIRY, body).unwrap();
            if kind == BundleType::TRANSPARENT {
                assert!(TransactionData::<NoT>::from_bytes(bytes, BranchId::Sprout).is_err());
            } else {
                assert!(TransactionData::<NoI>::from_bytes(bytes, BranchId::Sprout).is_err());
            }
        }
    }
}

fn check_v7_sighash_info_retention(report: &mut String) {
    let known = |kind| kind != extension_id().bundle_type();
    let baseline = v7_wire(None, known);
    #[cfg(all(feature = "sapling", feature = "orchard"))]
    baseline.validate_v7().unwrap();
    let baseline_txid = baseline.v7_txid(&()).unwrap();
    let baseline_auth = baseline.v7_auth_commitment(&()).unwrap();

    for (kind, position) in [
        (BundleType::TRANSPARENT, SighashPosition::Input),
        (BundleType::SAPLING, SighashPosition::Input),
        (BundleType::SAPLING, SighashPosition::Binding),
        (BundleType::ORCHARD, SighashPosition::Input),
        (BundleType::ORCHARD, SighashPosition::Binding),
        (BundleType::IRONWOOD, SighashPosition::Input),
        (BundleType::IRONWOOD, SighashPosition::Binding),
    ] {
        let expected_error = match position {
            SighashPosition::Input if kind == BundleType::TRANSPARENT => {
                "transparent sighash variant"
            }
            SighashPosition::Input => "spend authorization sighash",
            SighashPosition::Binding => "binding signature sighash",
        };
        for (label, raw_info) in [
            ("unknown version", [0x01, 0xa5]),
            ("version zero with associated data", [0x00, 0x5a]),
        ] {
            let bytes = v7_wire_with_sighash_info(None, known, |candidate, candidate_position| {
                if (candidate, candidate_position) == (kind, position) {
                    SighashInfoBytes::from_bytes(raw_info.to_vec())
                } else {
                    SighashInfoBytes::v0()
                }
            });
            let wire = bytes_and_round_trip(&bytes);
            let retained = RetainedTransaction::read(wire.as_slice(), BranchId::Sprout).unwrap();
            let roundtrip = retained.to_transaction_bytes().unwrap();
            assert_eq!(roundtrip, bytes);
            assert_eq!(bytes_and_round_trip(&roundtrip), wire);
            assert!(retained.uninterpreted_bundles().is_empty());

            // Sighash info is committed to by authorization, not effects.
            let txid = retained.txid();
            assert_eq!(txid, bytes.v7_txid(&()).unwrap());
            assert_eq!(txid, baseline_txid);
            let auth = retained.auth_commitment(&()).unwrap();
            assert_eq!(auth, bytes.v7_auth_commitment(&()).unwrap());
            assert_ne!(auth, baseline_auth);

            // Retention does not establish that the encoded sighash info is supported.
            if selected(kind) {
                let native: io::Result<TransactionData<SelectedAuth>> = retained.try_reinterpret();
                let err = native.unwrap_err();
                assert!(
                    err.to_string().contains(expected_error),
                    "{kind:?} {position:?} ({label}): {err}"
                );
            }
            #[cfg(all(feature = "sapling", feature = "orchard"))]
            assert!(
                matches!(
                    roundtrip.validate_v7(),
                    Err(V7ValidationError::InvalidBundle { message })
                        if message.contains(expected_error)
                ),
                "{kind:?} {position:?} ({label})",
            );

            writeln!(
                report,
                "{kind:?} {position:?} ({label}): txid={txid} auth={}",
                auth.to_hex(),
            )
            .unwrap();
        }
    }
}

/// Asserts the API contracts and returns commitments for comparison across dependency graphs.
pub fn probe() -> String {
    let mut report = String::new();
    check_early_formats(&mut report);
    check_v7_slot_policies();
    check_v7_sighash_info_retention(&mut report);
    for version in [TxVersion::V5, TxVersion::V6] {
        let mixed = legacy_wire(version, |_| true);
        check_lossless_shielded_retention(&mixed, &(), &mut report);
        check_legacy_rejections(version);
        #[cfg(feature = "orchard")]
        if version == TxVersion::V6 {
            check_independent_orchard_slots(&mixed, &());
        }
        let mixed_wire = bytes_and_round_trip(&mixed);
        // Legacy formats have no retention state for unselected shielded data.
        assert!(Transaction::<Authorized>::read(mixed_wire.as_slice(), BranchId::Sprout).is_err());
        check_constructed(&legacy_wire(version, selected), &mut report);
    }
    check_constructed(&v7_wire(None, selected), &mut report);

    let supplied = extension_digests();
    let mixed = v7_wire(None, |_| true);
    check_lossless_shielded_retention(&mixed, &supplied, &mut report);
    #[cfg(feature = "orchard")]
    check_independent_orchard_slots(&mixed, &supplied);
    let retained_sighashes = check_retained(&mixed, &supplied, &mut report);
    let absent = v7_wire(None, |kind| kind != BundleType::SAPLING);
    let absent_data =
        TransactionData::<Authorized<RejectSapling>>::from_bytes(absent, BranchId::Sprout).unwrap();
    assert!(absent_data.sapling_bundle().is_none());
    assert!(
        !absent_data
            .uninterpreted_bundles()
            .contains_key(&BundleType::SAPLING)
    );
    assert!(
        absent_data
            .uninterpreted_bundles()
            .contains_key(&BundleType::ORCHARD)
    );
    assert!(
        TransactionData::<Authorized<RejectSapling>>::from_bytes(mixed.clone(), BranchId::Sprout)
            .is_err()
    );
    assert!(
        TransactionData::<EffectsOnly<RejectSapling, RejectOrchard, RejectOrchard>>::from_effects_bytes(
            mixed.clone(),
            BranchId::Sprout,
        )
        .is_err()
    );

    let native =
        TransactionData::<SelectedAuth>::from_bytes(mixed.clone(), BranchId::Sprout).unwrap();
    assert_eq!(
        native.sapling_bundle().is_some(),
        selected(BundleType::SAPLING)
    );
    assert_eq!(
        native.orchard_bundle().is_some(),
        selected(BundleType::ORCHARD)
    );
    assert_eq!(
        native.ironwood_bundle().is_some(),
        selected(BundleType::IRONWOOD)
    );
    assert_eq!(
        to_txid(
            native.version(),
            native.consensus_branch_id(),
            &native.txid_digests(&supplied).unwrap(),
        )
        .unwrap(),
        mixed.v7_txid(&supplied).unwrap(),
    );
    assert_eq!(
        native.digest(BlockTxCommitmentDigester, &supplied).unwrap(),
        mixed.v7_auth_commitment(&supplied).unwrap(),
    );
    assert_eq!(sighashes(native, &supplied), retained_sighashes);
    for malformed in [
        BundleType::SAPLING,
        BundleType::ORCHARD,
        BundleType::IRONWOOD,
    ] {
        let bytes = v7_wire(Some(malformed), |_| true);
        check_retained(&bytes, &supplied, &mut report);
        let result = TransactionData::<SelectedAuth>::from_bytes(bytes, BranchId::Sprout);
        if selected(malformed) {
            let error = result.unwrap_err();
            writeln!(report, "native rejected {malformed:?}: {error}").unwrap();
        } else {
            assert!(
                result
                    .unwrap()
                    .uninterpreted_bundles()
                    .contains_key(&malformed)
            );
        }
    }
    report
}
