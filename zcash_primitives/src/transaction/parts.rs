//! Representations of the protocol-specific bundles in a transaction.

mod authorization;
mod effects;
mod transparent_effects;
mod validation;

pub use self::{
    authorization::{
        KeepAuthorization, MapIronwoodAuthorization, MapOrchardAuthorization,
        MapSaplingAuthorization, MapSproutAuthorization, MapTransparentAuthorization,
        NativeAuthorizationMap,
    },
    effects::{
        EffectsOnlyPart, ProjectEffectsBundles, ProjectIronwoodEffects, ProjectOrchardEffects,
        ProjectSaplingEffects, ProjectSproutEffects, ProjectTransparentEffects,
    },
    transparent_effects::{TransparentEffects, TransparentInputEffects, TransparentPqOutput},
    validation::{
        BundleFieldValidationError, BundleFieldValidators, NativeTransparentFields,
        UnavailableFields, ValidateBundleFields,
    },
};

#[cfg(feature = "sapling")]
pub use self::validation::NativeSaplingFields;

#[cfg(feature = "orchard")]
pub use self::validation::{NativeIronwoodFields, NativeOrchardFields};

use core::{convert::Infallible, fmt, marker::PhantomData};

use blake2b_simd::Hash as Blake2bHash;
use corez::io;
use transparent::bundle::{Authorization, Bundle, OutPoint, pq};
use zcash_protocol::{
    consensus::BranchId,
    value::{BalanceError, ZatBalance, Zatoshis},
};

use super::{
    TransparentDigests, TxVersion,
    bytes::{
        CheckedShieldedBundle, CheckedTransparentBundle, LegacyTransparentBundleBytes,
        OrchardBundleBytes, SaplingBundleBytes, SproutBundleBytes, TransparentBundleBytes,
        TransparentEffectsBytes, V4SaplingBundleBytes, V7OrchardAuthBytes, V7OrchardBundleBytes,
        V7SaplingAuthBytes, V7SaplingBundleBytes,
    },
    components::sprout,
    zip248::{BundleId, V7DigestError},
};

/// The representation selected for each protocol-specific transaction slot.
///
/// Implementations are trusted to keep committed bundle effects stable while a
/// transaction holds a cached identifier. This includes effects stored behind
/// shared handles or interior mutability. Codec and digest implementations for
/// a representation must agree on its canonical encoding.
pub trait Bundles {
    /// The transparent bundle representation.
    type Transparent: TransparentPart;
    /// The Sprout bundle representation.
    type Sprout: SproutPart;
    /// The Sapling bundle representation.
    type Sapling: SaplingPart;
    /// The Orchard bundle representation.
    type Orchard: OrchardPart;
    /// The Ironwood bundle representation.
    type Ironwood: IronwoodPart;
}

/// A bundle set that represents transaction effects without authorization.
///
/// Implement this only for representations that cannot encode a complete
/// transaction in any of their supported formats. The effects-only identifier
/// constructor trusts this contract and does not check authorization.
pub trait EffectsOnlyBundles: Bundles {
    /// Returns whether every selected representation supports effects in `version`,
    /// regardless of actual slot presence.
    ///
    /// Versions before V5 always require authorization for their identifier.
    /// Use [`Self::supports_effects`] to check a particular transaction.
    fn supports_effects_version(version: TxVersion) -> bool;

    /// Returns whether the present slots support effects in the transaction's format.
    ///
    /// Empty slots impose no representation-specific version restriction. Versions
    /// before V5 always return `false`. This does not validate effects or anchors.
    fn supports_effects(data: &super::TransactionData<Self>) -> bool
    where
        Self: Sized;
}

/// A selection of parts in transparent, Sprout, Sapling, Orchard, Ironwood order.
pub struct BundleSet<T, Sp, Sa, O, I>(PhantomData<(T, Sp, Sa, O, I)>);

impl<T: TransparentPart, Sp: SproutPart, Sa: SaplingPart, O: OrchardPart, I: IronwoodPart> Bundles
    for BundleSet<T, Sp, Sa, O, I>
{
    type Transparent = T;
    type Sprout = Sp;
    type Sapling = Sa;
    type Orchard = O;
    type Ironwood = I;
}

/// The representation of the transparent slot.
pub trait TransparentPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// The representation of the Sprout slot.
pub trait SproutPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// The representation of the Sapling slot.
pub trait SaplingPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// The representation of the Orchard slot.
pub trait OrchardPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// The representation of the Ironwood slot.
pub trait IronwoodPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// A slot that cannot hold a bundle.
pub struct Absent;

impl TransparentPart for Absent {
    type Bundle = Infallible;
}

impl SproutPart for Absent {
    type Bundle = Infallible;
}

impl SaplingPart for Absent {
    type Bundle = Infallible;
}

impl OrchardPart for Absent {
    type Bundle = Infallible;
}

impl IronwoodPart for Absent {
    type Bundle = Infallible;
}

/// A native transparent bundle with authorization `A`.
pub struct Transparent<A>(PhantomData<A>);

impl<A: Authorization> TransparentPart for Transparent<A> {
    type Bundle = Bundle<A, Zatoshis>;
}

/// A native Sprout bundle.
pub struct Sprout;

impl SproutPart for Sprout {
    type Bundle = sprout::Bundle;
}

/// A native Sapling bundle with authorization `A`.
#[cfg(feature = "sapling")]
pub struct Sapling<A>(PhantomData<A>);

#[cfg(feature = "sapling")]
impl<A: sapling::bundle::Authorization> SaplingPart for Sapling<A> {
    type Bundle = sapling::Bundle<A, ZatBalance>;
}

/// A native Orchard bundle with authorization `A`.
#[cfg(feature = "orchard")]
pub struct Orchard<A>(PhantomData<A>);

/// A native Ironwood bundle with authorization `A`.
#[cfg(feature = "orchard")]
pub struct Ironwood<A>(PhantomData<A>);

#[cfg(feature = "orchard")]
impl<A: orchard::bundle::Authorization> OrchardPart for Orchard<A> {
    type Bundle = orchard::Bundle<A, ZatBalance>;
}

#[cfg(feature = "orchard")]
impl<A: orchard::bundle::Authorization> IronwoodPart for Ironwood<A> {
    type Bundle = orchard::Bundle<A, ZatBalance>;
}

/// All native bundle representations for transaction authorization `A`.
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub type NativeBundles<A> = BundleSet<
    Transparent<<A as super::Authorization>::TransparentAuth>,
    Sprout,
    Sapling<<A as super::Authorization>::SaplingAuth>,
    Orchard<<A as super::Authorization>::OrchardAuth>,
    Ironwood<<A as super::Authorization>::OrchardAuth>,
>;

/// Native effect-only slots for V5, V6, and V7, with Sprout statically absent.
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub type NativeEffectsBundles = BundleSet<
    Transparent<transparent::bundle::EffectsOnly>,
    Absent,
    Sapling<sapling::bundle::EffectsOnly>,
    Orchard<orchard::bundle::EffectsOnly>,
    Ironwood<orchard::bundle::EffectsOnly>,
>;

/// Wire data for a present transparent slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransparentWire {
    /// The combined input and output encoding of a pre-V7 transaction.
    Legacy(LegacyTransparentBundleBytes),
    /// V7 effects and authorizing data.
    V7(TransparentBundleBytes),
}

/// V7 shielded effects and the corresponding transaction value pool delta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V7ShieldedEffects<E> {
    effects: E,
    value_balance: ZatBalance,
}

impl<E> V7ShieldedEffects<E> {
    /// Associates parsed effects with the corresponding value pool delta.
    pub const fn new(effects: E, value_balance: ZatBalance) -> Self {
        Self {
            effects,
            value_balance,
        }
    }

    /// Returns the parsed effecting payload.
    pub const fn effects(&self) -> &E {
        &self.effects
    }

    /// Returns the value balance from the transaction's delta map.
    pub const fn value_balance(&self) -> ZatBalance {
        self.value_balance
    }

    /// Separates the parsed payload from the corresponding value balance.
    pub fn into_parts(self) -> (E, ZatBalance) {
        (self.effects, self.value_balance)
    }
}

/// Wire data for a present Sapling slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaplingWire {
    /// V4 components and the binding signature that follows the Sprout slot.
    V4(V4SaplingBundleBytes, [u8; 64]),
    /// The combined V5 or V6 Sapling encoding.
    V5OrV6(SaplingBundleBytes),
    /// V7 effects, value balance, and authorizing data.
    V7(V7ShieldedEffects<V7SaplingBundleBytes>, V7SaplingAuthBytes),
}

/// Wire data for a present Orchard or Ironwood slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrchardWire {
    /// The combined V5 or V6 bundle encoding.
    V5OrV6(OrchardBundleBytes),
    /// V7 effects, value balance, and authorizing data.
    V7(V7ShieldedEffects<V7OrchardBundleBytes>, V7OrchardAuthBytes),
}

/// Byte-backed transparent bundles.
pub struct ByteTransparent;

impl TransparentPart for ByteTransparent {
    type Bundle = CheckedTransparentBundle<TransparentWire>;
}

/// Byte-backed Sprout bundles.
pub struct ByteSprout;

impl SproutPart for ByteSprout {
    type Bundle = SproutBundleBytes;
}

/// Byte-backed Sapling bundles.
pub struct ByteSapling;

impl SaplingPart for ByteSapling {
    type Bundle = CheckedShieldedBundle<SaplingWire>;
}

/// Byte-backed Orchard bundles.
pub struct ByteOrchard;

impl OrchardPart for ByteOrchard {
    type Bundle = CheckedShieldedBundle<OrchardWire>;
}

/// Byte-backed Ironwood bundles.
pub struct ByteIronwood;

impl IronwoodPart for ByteIronwood {
    type Bundle = CheckedShieldedBundle<OrchardWire>;
}

/// Byte-backed transparent effects for V7.
pub struct V7ByteTransparentEffects;

impl TransparentPart for V7ByteTransparentEffects {
    type Bundle = CheckedTransparentBundle<TransparentEffectsBytes>;
}

/// Byte-backed Sapling effects for V7.
pub struct V7ByteSaplingEffects;

impl SaplingPart for V7ByteSaplingEffects {
    type Bundle = V7ShieldedEffects<V7SaplingBundleBytes>;
}

/// Byte-backed Orchard effects for V7.
pub struct V7ByteOrchardEffects;

impl OrchardPart for V7ByteOrchardEffects {
    type Bundle = V7ShieldedEffects<V7OrchardBundleBytes>;
}

/// Byte-backed Ironwood effects for V7.
pub struct V7ByteIronwoodEffects;

impl IronwoodPart for V7ByteIronwoodEffects {
    type Bundle = V7ShieldedEffects<V7OrchardBundleBytes>;
}

/// All complete byte-backed bundle representations.
pub type ByteBundles =
    BundleSet<ByteTransparent, ByteSprout, ByteSapling, ByteOrchard, ByteIronwood>;

/// Byte-backed effecting bundles for V7, with no authorizing data.
pub type V7ByteEffectsBundles = BundleSet<
    V7ByteTransparentEffects,
    Absent,
    V7ByteSaplingEffects,
    V7ByteOrchardEffects,
    V7ByteIronwoodEffects,
>;

/// The format, branch, and slot of a bundle being encoded or interpreted.
#[derive(Clone, Copy, Debug)]
pub struct BundleContext {
    version: TxVersion,
    branch_id: BranchId,
    bundle_id: BundleId,
    lock_time: u32,
}

impl BundleContext {
    /// Constructs the context for a present bundle.
    pub const fn new(
        version: TxVersion,
        branch_id: BranchId,
        bundle_id: BundleId,
        lock_time: u32,
    ) -> Self {
        Self {
            version,
            branch_id,
            bundle_id,
            lock_time,
        }
    }

    /// Returns the selected transaction format.
    pub const fn version(&self) -> TxVersion {
        self.version
    }

    /// Returns the transaction consensus branch.
    pub const fn branch_id(&self) -> BranchId {
        self.branch_id
    }

    /// Returns the slot identifier.
    pub const fn bundle_id(&self) -> BundleId {
        self.bundle_id
    }

    /// Returns the transaction lock time used by the transparent effecting encoding.
    pub const fn lock_time(&self) -> u32 {
        self.lock_time
    }
}

/// The format and consensus branch of a legacy Sprout bundle.
///
/// Sprout does not have a ZIP 248 bundle identifier.
#[derive(Clone, Copy, Debug)]
pub struct LegacySproutContext {
    version: TxVersion,
    branch_id: BranchId,
}

impl LegacySproutContext {
    /// Constructs the context for the Sprout slot of a legacy transaction.
    pub const fn new(version: TxVersion, branch_id: BranchId) -> Self {
        Self { version, branch_id }
    }

    /// Returns the selected transaction format.
    pub const fn version(&self) -> TxVersion {
        self.version
    }

    /// Returns the transaction consensus branch.
    pub const fn branch_id(&self) -> BranchId {
        self.branch_id
    }
}

/// A failure to convert a present bundle between wire and slot representations.
#[derive(Debug)]
#[non_exhaustive]
pub enum BundleCodecError {
    /// The selected representation cannot hold a present bundle.
    BundleUnavailable {
        /// The identifier of the present bundle.
        bundle: BundleId,
    },
    /// The selected representation cannot hold a present legacy Sprout bundle.
    SproutUnavailable,
    /// The payload cannot be represented in the requested format.
    InvalidEncoding(io::Error),
}

impl fmt::Display for BundleCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BundleUnavailable { bundle } => {
                write!(f, "the selected representation cannot hold {bundle:?}")
            }
            Self::SproutUnavailable => {
                f.write_str("the selected representation cannot hold a Sprout bundle")
            }
            Self::InvalidEncoding(source) => source.fmt(f),
        }
    }
}

impl core::error::Error for BundleCodecError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::BundleUnavailable { .. } | Self::SproutUnavailable => None,
            Self::InvalidEncoding(source) => Some(source),
        }
    }
}

impl From<io::Error> for BundleCodecError {
    fn from(source: io::Error) -> Self {
        Self::InvalidEncoding(source)
    }
}

/// How complete V7 conversion handles unsupported signature-hash metadata.
///
/// This policy applies to recognized bundles and does not change wire parsing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnsupportedSighashInfoPolicy {
    /// Send the bundle to the selected slot decoder with its metadata intact.
    ///
    /// The decoder can represent the metadata or reject the bundle; there is
    /// no retention fallback.
    Decode,
    /// Keep recognized unsupported declarations' effecting and authorizing
    /// entries together outside the selected slot, including byte-backed slots.
    ///
    /// An unavailable slot still rejects a recognized present bundle.
    Retain,
}

/// Whether a slot representation can decode a present bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleAvailability {
    /// The slot decoder handles present bundles.
    Available,
    /// Present bundles are rejected by this representation.
    Unavailable,
}

/// Interprets a present wire bundle in the selected slot representation.
pub trait DecodeBundle<W, B> {
    /// Whether this slot can hold a present bundle.
    ///
    /// Conversion rejects a recognized present bundle in an unavailable slot
    /// before requiring authorizing data or applying the metadata policy. This
    /// does not affect retention of unknown bundle types or variants.
    const AVAILABILITY: BundleAvailability = BundleAvailability::Available;

    /// Converts a present bundle without changing its wire effects or authorization.
    ///
    /// Returns an error if the representation cannot hold the bundle or its fields.
    fn decode_bundle(wire: W, context: BundleContext) -> Result<B, BundleCodecError>;
}

/// Converts a present bundle into its canonical wire representation.
pub trait EncodeBundle<W, B> {
    /// Converts a present bundle without changing its effects or authorization.
    ///
    /// Returns an error if the bundle cannot be encoded in the requested format.
    fn encode_bundle(bundle: &B, context: BundleContext) -> Result<W, BundleCodecError>;
}

/// Streaming serialization of a present bundle's contiguous wire fields.
///
/// Implementations write exactly the canonical encoding returned by
/// [`EncodeBundle::encode_bundle`], excluding the V4 Sapling binding signature.
/// They must not omit fields or change bytes according to the representation.
pub trait WriteBundle<W, B>: EncodeBundle<W, B> {
    /// Writes the canonical contiguous fields for `context`.
    ///
    /// Returns an error for unrepresentable fields or a failed write.
    fn write_contiguous_bundle<T: io::Write>(
        bundle: &B,
        context: BundleContext,
        writer: T,
    ) -> io::Result<()>;
}

/// The non-contiguous binding signature in the V4 Sapling layout.
pub trait WriteV4Sapling<B>: EncodeBundle<SaplingWire, B> {
    /// Writes the V4 Sapling binding signature after the Sprout slot.
    ///
    /// Returns an error for another format, unrepresentable fields, or a failed write.
    fn write_v4_binding_sig<T: io::Write>(
        bundle: &B,
        context: BundleContext,
        writer: T,
    ) -> io::Result<()>;
}

impl<W> DecodeBundle<W, Infallible> for Absent {
    const AVAILABILITY: BundleAvailability = BundleAvailability::Unavailable;

    fn decode_bundle(_: W, context: BundleContext) -> Result<Infallible, BundleCodecError> {
        Err(BundleCodecError::BundleUnavailable {
            bundle: context.bundle_id(),
        })
    }
}

impl<W> EncodeBundle<W, Infallible> for Absent {
    fn encode_bundle(bundle: &Infallible, _: BundleContext) -> Result<W, BundleCodecError> {
        match *bundle {}
    }
}

impl<W> WriteBundle<W, Infallible> for Absent {
    fn write_contiguous_bundle<T: io::Write>(
        bundle: &Infallible,
        _: BundleContext,
        _: T,
    ) -> io::Result<()> {
        match *bundle {}
    }
}

impl WriteV4Sapling<Infallible> for Absent {
    fn write_v4_binding_sig<T: io::Write>(
        bundle: &Infallible,
        _: BundleContext,
        _: T,
    ) -> io::Result<()> {
        match *bundle {}
    }
}

/// Interprets a present legacy Sprout bundle in the selected slot representation.
pub trait DecodeSprout: SproutPart {
    /// Converts the wire bundle without changing its effects or authorization.
    ///
    /// Empty JoinSplit vectors are not passed to the decoder. Returns an error
    /// if the selected representation cannot hold the bundle or its fields.
    fn decode_sprout(
        wire: SproutBundleBytes,
        context: LegacySproutContext,
    ) -> Result<Self::Bundle, BundleCodecError>;
}

/// Converts a present legacy Sprout bundle to its canonical wire representation.
pub trait EncodeSprout: SproutPart {
    /// Converts the bundle without changing its effects or authorization.
    ///
    /// Returns an error if the bundle cannot be encoded in the requested format.
    fn encode_sprout(
        bundle: &Self::Bundle,
        context: LegacySproutContext,
    ) -> Result<SproutBundleBytes, BundleCodecError>;
}

/// Streaming serialization of a present legacy Sprout bundle.
pub trait WriteSprout: EncodeSprout {
    /// Writes a present Sprout bundle using the canonical legacy encoding.
    ///
    /// Writes exactly the encoding returned by [`EncodeSprout::encode_sprout`].
    /// Returns an error for unrepresentable fields or a failed write.
    fn write_sprout<T: io::Write>(
        bundle: &Self::Bundle,
        context: LegacySproutContext,
        writer: T,
    ) -> io::Result<()>;
}

impl DecodeSprout for Absent {
    fn decode_sprout(
        _: SproutBundleBytes,
        _: LegacySproutContext,
    ) -> Result<Infallible, BundleCodecError> {
        Err(BundleCodecError::SproutUnavailable)
    }
}

impl EncodeSprout for Absent {
    fn encode_sprout(
        bundle: &Infallible,
        _: LegacySproutContext,
    ) -> Result<SproutBundleBytes, BundleCodecError> {
        match *bundle {}
    }
}

impl WriteSprout for Absent {
    fn write_sprout<T: io::Write>(
        bundle: &Infallible,
        _: LegacySproutContext,
        _: T,
    ) -> io::Result<()> {
        match *bundle {}
    }
}

/// Transparent bundle information needed for transaction value accounting.
///
/// All views describe the same canonical effects. `input_count` equals the
/// length of `prevouts`; legacy inputs precede PQ inputs. `output_values`
/// contains all legacy values followed by all PQ values, and `pq_output_protocols`
/// has one entry per PQ output in the same order. `has_pq` is true exactly when
/// either PQ list is nonempty. An embedded lock time must equal the enclosing
/// transaction's lock time whenever present.
pub trait TransparentAccounting: TransparentPart {
    /// Returns the total number of legacy and PQ inputs.
    fn input_count(bundle: &Self::Bundle) -> usize;

    /// Returns one outpoint per input, in wire order with legacy inputs before PQ inputs.
    fn prevouts(bundle: &Self::Bundle) -> impl Iterator<Item = OutPoint> + '_;

    /// Returns encoded commitment formats and schemes in PQ output order.
    fn pq_output_protocols(
        bundle: &Self::Bundle,
    ) -> impl Iterator<Item = (pq::Format, pq::Scheme)> + '_;

    /// Returns the values of all outputs, with legacy outputs before PQ outputs.
    fn output_values(bundle: &Self::Bundle) -> impl Iterator<Item = Zatoshis> + '_;

    /// Returns whether the bundle contains PQ inputs or outputs.
    fn has_pq(bundle: &Self::Bundle) -> bool;

    /// Returns a lock time stored with the effects, if this representation stores one.
    ///
    /// Return `None` for representations that use the enclosing transaction's
    /// lock time and for V7 bundles without inputs.
    fn embedded_lock_time(bundle: &Self::Bundle) -> Option<u32>;
}

/// A Sapling, Orchard, or Ironwood bundle's signed value balance.
pub trait ShieldedBalance<B> {
    /// Returns the bundle balance, positive for value entering the transaction.
    fn value_balance(bundle: &B) -> ZatBalance;
}

/// Checked value accounting for a legacy Sprout bundle.
pub trait SproutBalance: SproutPart {
    /// Returns the net value entering the transaction.
    ///
    /// Returns an error if the balance is outside the monetary range.
    fn value_balance(bundle: &Self::Bundle) -> Result<ZatBalance, BalanceError>;
}

impl SproutBalance for Sprout {
    fn value_balance(bundle: &Self::Bundle) -> Result<ZatBalance, BalanceError> {
        bundle.value_balance().ok_or(BalanceError::Overflow)
    }
}

impl SproutBalance for Absent {
    fn value_balance(bundle: &Infallible) -> Result<ZatBalance, BalanceError> {
        match *bundle {}
    }
}

impl ShieldedBalance<Infallible> for Absent {
    fn value_balance(bundle: &Infallible) -> ZatBalance {
        match *bundle {}
    }
}

#[cfg(feature = "sapling")]
impl<A: sapling::bundle::Authorization> ShieldedBalance<sapling::Bundle<A, ZatBalance>>
    for Sapling<A>
{
    fn value_balance(bundle: &sapling::Bundle<A, ZatBalance>) -> ZatBalance {
        *bundle.value_balance()
    }
}

#[cfg(feature = "orchard")]
impl<A: orchard::bundle::Authorization> ShieldedBalance<orchard::Bundle<A, ZatBalance>>
    for Orchard<A>
{
    fn value_balance(bundle: &orchard::Bundle<A, ZatBalance>) -> ZatBalance {
        *bundle.value_balance()
    }
}

#[cfg(feature = "orchard")]
impl<A: orchard::bundle::Authorization> ShieldedBalance<orchard::Bundle<A, ZatBalance>>
    for Ironwood<A>
{
    fn value_balance(bundle: &orchard::Bundle<A, ZatBalance>) -> ZatBalance {
        *bundle.value_balance()
    }
}

/// Checked transparent effect digests for a present bundle.
pub trait TransparentEffectDigest: TransparentPart {
    /// Computes the effecting digests, rejecting effects not encodable in `context`.
    fn effect_digest(
        bundle: &Self::Bundle,
        context: BundleContext,
    ) -> Result<TransparentDigests<Blake2bHash>, V7DigestError>;
}

/// The V7 effect encodability and per-entry size check for a present bundle.
pub trait CheckV7Effects<B> {
    /// Checks effect fields and their encoded payload length, ignoring authorizing data.
    ///
    /// Returns an error for an empty or invalid effect payload or a payload above
    /// the V7 effecting-entry length limit.
    fn check_v7_effects(bundle: &B, context: BundleContext) -> Result<(), V7DigestError>;
}

/// The effect encodability check for a present pre-V7 bundle.
pub trait CheckLegacyEffects<B> {
    /// Checks whether the effects can be encoded in the selected pre-V7 format.
    ///
    /// Checks the slot's version and domain, effect fields, and effect encoding
    /// bounds without requiring proofs, signatures, or other authorizing data.
    /// Returns an error for effects not representable in `version` and `branch_id`.
    fn check_legacy_effects(bundle: &B, version: TxVersion, branch_id: BranchId) -> io::Result<()>;
}

impl CheckLegacyEffects<Infallible> for Absent {
    fn check_legacy_effects(bundle: &Infallible, _: TxVersion, _: BranchId) -> io::Result<()> {
        match *bundle {}
    }
}

impl CheckV7Effects<Infallible> for Absent {
    fn check_v7_effects(bundle: &Infallible, _: BundleContext) -> Result<(), V7DigestError> {
        match *bundle {}
    }
}

/// A checked effect digest for a present Sapling, Orchard, or Ironwood bundle.
pub trait ShieldedEffectDigest<B> {
    /// Computes the effecting digest, rejecting effects not encodable in `context`.
    fn effect_digest(bundle: &B, context: BundleContext) -> Result<Blake2bHash, V7DigestError>;
}

/// A checked authorizing digest for a present bundle.
pub trait AuthDigest<B> {
    /// Computes the authorizing digest, rejecting authorization not encodable in `context`.
    ///
    /// The result is absent if this complete bundle has no authorizing contribution
    /// in the selected format.
    fn auth_digest(
        bundle: &B,
        context: BundleContext,
    ) -> Result<Option<Blake2bHash>, V7DigestError>;
}

/// Transparent effect fields needed for signature hashing.
///
/// Output values and scripts describe the same legacy outputs as the accounting
/// view. Implementing [`TransparentEffects`] derives this capability.
pub trait TransparentSigningPart: TransparentInputEffects {
    /// Returns legacy values and scripts in legacy output order.
    fn signing_outputs(bundle: &Self::Bundle) -> impl Iterator<Item = (Zatoshis, &[u8])> + '_;
}

/// Sapling proof and effects commitments needed by V4 signature hashing.
pub trait SaplingV4SigningPart: SaplingPart {
    /// Computes the ZIP 243 Sapling spend and output digests, respectively.
    ///
    /// Returns an error if a required V4 effecting field or proof is unavailable.
    fn v4_sighash_digests(
        bundle: &Self::Bundle,
    ) -> Result<(Option<Blake2bHash>, Option<Blake2bHash>), V7DigestError>;
}

/// Sapling effect counts used by transaction-local V7 rules.
///
/// Counts must describe the same canonical effects as the slot's codec and balance.
pub trait SaplingV7Rules: SaplingPart {
    /// Returns the number of spends and outputs, respectively.
    fn counts(bundle: &Self::Bundle) -> (usize, usize);
}

impl SaplingV7Rules for Absent {
    fn counts(bundle: &Infallible) -> (usize, usize) {
        match *bundle {}
    }
}

#[cfg(feature = "sapling")]
impl<A: sapling::bundle::Authorization> SaplingV7Rules for Sapling<A> {
    fn counts(bundle: &Self::Bundle) -> (usize, usize) {
        (
            bundle.shielded_spends().len(),
            bundle.shielded_outputs().len(),
        )
    }
}

/// Orchard-family effect facts used by transaction-local V7 rules.
#[derive(Clone, Copy, Debug, Default)]
pub struct OrchardV7Facts {
    pub(super) action_count: usize,
    pub(super) spends_enabled: bool,
    pub(super) outputs_enabled: bool,
    pub(super) cross_address_enabled: bool,
    pub(super) matching_bundle_version: bool,
}

impl OrchardV7Facts {
    /// Describes an Orchard-family bundle's effects and slot compatibility.
    pub const fn new(
        action_count: usize,
        spends_enabled: bool,
        outputs_enabled: bool,
        cross_address_enabled: bool,
        matching_bundle_version: bool,
    ) -> Self {
        Self {
            action_count,
            spends_enabled,
            outputs_enabled,
            cross_address_enabled,
            matching_bundle_version,
        }
    }

    /// Returns the number of actions.
    pub const fn action_count(&self) -> usize {
        self.action_count
    }

    /// Returns whether spending is enabled.
    pub const fn spends_enabled(&self) -> bool {
        self.spends_enabled
    }

    /// Returns whether outputs are enabled.
    pub const fn outputs_enabled(&self) -> bool {
        self.outputs_enabled
    }

    /// Returns whether cross-address transfers are enabled.
    pub const fn cross_address_enabled(&self) -> bool {
        self.cross_address_enabled
    }

    /// Returns whether the bundle version matches its selected protocol slot.
    pub const fn matching_bundle_version(&self) -> bool {
        self.matching_bundle_version
    }
}

/// Orchard-family facts that agree with the slot's canonical effects and balance.
pub trait OrchardV7Rules<B> {
    /// Returns the facts for a present bundle in this protocol slot.
    fn facts(bundle: &B) -> OrchardV7Facts;
}

impl OrchardV7Rules<Infallible> for Absent {
    fn facts(bundle: &Infallible) -> OrchardV7Facts {
        match *bundle {}
    }
}

#[cfg(feature = "orchard")]
impl<A: orchard::bundle::Authorization> OrchardV7Rules<orchard::Bundle<A, ZatBalance>>
    for Orchard<A>
{
    fn facts(bundle: &orchard::Bundle<A, ZatBalance>) -> OrchardV7Facts {
        orchard_facts(bundle, orchard::bundle::BundleVersion::orchard_v3())
    }
}

#[cfg(feature = "orchard")]
impl<A: orchard::bundle::Authorization> OrchardV7Rules<orchard::Bundle<A, ZatBalance>>
    for Ironwood<A>
{
    fn facts(bundle: &orchard::Bundle<A, ZatBalance>) -> OrchardV7Facts {
        orchard_facts(bundle, orchard::bundle::BundleVersion::ironwood_v3())
    }
}

#[cfg(feature = "orchard")]
fn orchard_facts(
    bundle: &orchard::Bundle<impl orchard::bundle::Authorization, ZatBalance>,
    expected: orchard::bundle::BundleVersion,
) -> OrchardV7Facts {
    OrchardV7Facts {
        action_count: bundle.actions().len(),
        spends_enabled: bundle.flags().spends_enabled(),
        outputs_enabled: bundle.flags().outputs_enabled(),
        cross_address_enabled: bundle.flags().cross_address_enabled(),
        matching_bundle_version: bundle.bundle_version() == expected,
    }
}
