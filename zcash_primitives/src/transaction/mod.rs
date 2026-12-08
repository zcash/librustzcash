//! Structs and methods for handling Zcash transactions.
//!
//! The byte layer ([`bytes`]) is always available and does not require the
//! Sapling or Orchard protocol crates. [`components::Bundles`] selects the
//! Transparent, Sprout, Sapling, Orchard, and Ironwood slots independently.
//! [`RetainedTransaction`] preserves their recognized wire encodings without
//! native interpretation. Unknown v7 types and variants are held separately.
//! `AllTransaction` (with `sapling` and `orchard`) uses native bundles in
//! all five slots. Retention and native interpretation do not establish
//! consensus validity.
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub mod builder;
pub mod bytes;
pub mod coinbase;
pub mod components;
pub mod fees;
pub mod parts;
pub mod sighash;
mod sighash_v4;
mod sighash_v5;
mod sighash_v6;
mod sighash_v7;

pub mod txid;
pub mod uninterpreted;
pub mod util;
pub mod zip248;

#[cfg(all(
    any(test, feature = "test-dependencies"),
    feature = "sapling",
    feature = "orchard"
))]
pub mod tests;

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
mod zakura_tests;

#[cfg(test)]
mod zip248_vectors;

use alloc::boxed::Box;

use crate::encoding::{ReadBytesExt, WriteBytesExt};
use corez::io::{self, Read, Write};
use zcash_protocol::consensus::BranchId;
// `valid_in_branch` matches on every branch by bare name.
use zcash_protocol::consensus::BranchId::*;

use zcash_protocol::consensus::BlockHeight;

#[allow(unused_imports)]
use ::transparent::bundle::{self as transparent, OutPoint, TxIn, TxOut};

use {
    blake2b_simd::Hash as Blake2bHash,
    core::convert::TryFrom,
    core::fmt,
    core::ops::Deref,
    zcash_protocol::value::{BalanceError, ZatBalance, Zatoshis},
};

#[cfg(all(feature = "sapling", feature = "orchard"))]
use alloc::string::String;
use alloc::{borrow::Cow, collections::BTreeMap, vec::Vec};

use core::marker::PhantomData;

use self::bytes::{
    CoinbaseBundleBytes, V4SaplingBundleBytes, V7AuthBundleBytes, V7EffectBundleBytes,
    V7TransactionBodyBytes, transparent::TransparentBundleBytes,
};
use self::components::{
    AuthorizedOrchardPart, AuthorizedSaplingPart, Bundles, EffectsOrchardPart, EffectsSaplingPart,
    MapOrchardAuth, MapOrchardTo, MapSaplingAuth, MapSaplingTo, MapTransparentTo, NoOrchard,
    NoSapling, OrchardPart, RejectSprout, RetentionPolicy, SaplingPart, Sprout as NativeSprout,
    SproutPart, TransparentPart,
};

#[cfg(all(feature = "sapling", feature = "temporary-zcashd"))]
use self::components::sapling as sapling_serialization;
#[cfg(all(feature = "sapling", feature = "orchard"))]
use self::components::{Orchard, Sapling};
use self::{
    bytes::{LegacyTransparentBundleBytes, TransactionBodyBytes, TransactionBytes},
    parts::{
        CompleteSprout, CompleteTransparent, MapTransparentAuth, ProjectTransparent, Transparent,
    },
    txid::{BlockTxCommitmentDigester, TxIdDigester, to_txid},
    util::sha256d::{HashReader, HashWriter},
    zip248::{
        BundleDigestProvider, BundleId, BundleType, BundleVariant, V7DigestError, ValuePoolDeltas,
    },
};

#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
use ::sapling::builder as sapling_builder;

use zcash_protocol::constants::{
    V3_TX_VERSION, V3_VERSION_GROUP_ID, V4_TX_VERSION, V4_VERSION_GROUP_ID, V5_TX_VERSION,
    V5_VERSION_GROUP_ID,
};

use zcash_protocol::constants::{V6_TX_VERSION, V6_VERSION_GROUP_ID};
use zcash_protocol::constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID};

pub use zcash_protocol::TxId;

/// The set of defined transaction format versions.
///
/// This is serialized in the first four or eight bytes of the transaction format, and
/// represents valid combinations of the `(overwintered, version, version_group_id)`
/// transaction fields. Note that this is not dependent on epoch, only on transaction encoding.
/// For example, if a particular epoch defines a new transaction version but also allows the
/// previous version, then only the new version would be added to this enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxVersion {
    /// Transaction versions allowed prior to Overwinter activation. The argument MUST be
    /// in the range `1..=0x7FFFFFFF`. Only versions 1 and 2 are defined; `3..=0x7FFFFFFF`
    /// was allowed by consensus but considered equivalent to 2. This is specified in
    /// [§ 7.1 Transaction Encoding and Consensus](https://zips.z.cash/protocol/protocol.pdf#txnencoding).
    Sprout(u32),
    /// Transaction version 3, which was introduced by the Overwinter network upgrade
    /// and allowed until Sapling activation. It is specified in
    /// [§ 7.1 Transaction Encoding and Consensus](https://zips.z.cash/protocol/protocol.pdf#txnencoding).
    V3,
    /// Transaction version 4, which was introduced by the Sapling network upgrade.
    /// It is specified in [§ 7.1 Transaction Encoding and Consensus](https://zips.z.cash/protocol/protocol.pdf#txnencoding).
    V4,
    /// Transaction version 5, which was introduced by the NU5 network upgrade.
    /// It is specified in [§ 7.1 Transaction Encoding and Consensus](https://zips.z.cash/protocol/protocol.pdf#txnencoding)
    /// and [ZIP 225](https://zips.z.cash/zip-0225).
    V5,
    /// Transaction version 6, specified in [ZIP 229](https://zips.z.cash/zip-0229).
    V6,
    /// Transaction version 7, supported from NU8.
    /// It is specified in [ZIP 248](https://zips.z.cash/zip-0248).
    V7,
}

impl TxVersion {
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let header = reader.read_u32_le()?;
        let overwintered = (header >> 31) == 1;
        let version = header & 0x7FFFFFFF;

        if overwintered {
            match (version, reader.read_u32_le()?) {
                (V3_TX_VERSION, V3_VERSION_GROUP_ID) => Ok(TxVersion::V3),
                (V4_TX_VERSION, V4_VERSION_GROUP_ID) => Ok(TxVersion::V4),
                (V5_TX_VERSION, V5_VERSION_GROUP_ID) => Ok(TxVersion::V5),
                (V6_TX_VERSION, V6_VERSION_GROUP_ID) => Ok(TxVersion::V6),
                (V7_TX_VERSION, V7_VERSION_GROUP_ID) => Ok(TxVersion::V7),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Unknown transaction format",
                )),
            }
        } else if version >= 1 {
            Ok(TxVersion::Sprout(version))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unknown transaction format",
            ))
        }
    }

    pub fn header(&self) -> u32 {
        // After Sprout, the overwintered bit is always set.
        let overwintered = match self {
            TxVersion::Sprout(_) => 0,
            _ => 1 << 31,
        };

        overwintered
            | match self {
                TxVersion::Sprout(v) => *v,
                TxVersion::V3 => V3_TX_VERSION,
                TxVersion::V4 => V4_TX_VERSION,
                TxVersion::V5 => V5_TX_VERSION,
                TxVersion::V6 => V6_TX_VERSION,
                TxVersion::V7 => V7_TX_VERSION,
            }
    }

    pub fn version_group_id(&self) -> u32 {
        match self {
            TxVersion::Sprout(_) => 0,
            TxVersion::V3 => V3_VERSION_GROUP_ID,
            TxVersion::V4 => V4_VERSION_GROUP_ID,
            TxVersion::V5 => V5_VERSION_GROUP_ID,
            TxVersion::V6 => V6_VERSION_GROUP_ID,
            TxVersion::V7 => V7_VERSION_GROUP_ID,
        }
    }

    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_u32_le(self.header())?;
        match self {
            TxVersion::Sprout(_) => Ok(()),
            _ => writer.write_u32_le(self.version_group_id()),
        }
    }

    /// Returns `true` if this transaction version supports the Sprout protocol.
    pub fn has_sprout(&self) -> bool {
        match self {
            TxVersion::Sprout(v) => *v >= 2u32,
            TxVersion::V3 | TxVersion::V4 => true,
            TxVersion::V5 => false,
            TxVersion::V6 => false,
            TxVersion::V7 => false,
        }
    }

    pub fn has_overwinter(&self) -> bool {
        !matches!(self, TxVersion::Sprout(_))
    }

    /// Returns `true` if this transaction version supports the Sapling protocol.
    pub fn has_sapling(&self) -> bool {
        match self {
            TxVersion::Sprout(_) | TxVersion::V3 => false,
            TxVersion::V4 => true,
            TxVersion::V5 => true,
            TxVersion::V6 => true,
            TxVersion::V7 => true,
        }
    }

    /// Returns `true` if this transaction version supports the Orchard protocol.
    pub fn has_orchard(&self) -> bool {
        match self {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => false,
            TxVersion::V5 => true,
            TxVersion::V6 => true,
            TxVersion::V7 => true,
        }
    }

    /// Returns `true` if this transaction version supports the Ironwood protocol.
    pub fn has_ironwood(&self) -> bool {
        match self {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 => false,
            TxVersion::V6 => true,
            TxVersion::V7 => true,
        }
    }

    #[cfg(all(feature = "zip-233", zcash_unstable = "zip233"))]
    /// Returns whether this format and encoded branch can represent ZIP 233.
    ///
    /// Network activation additionally requires parameters and the containing
    /// or target block height.
    pub fn has_zip233(&self, _consensus_branch_id: BranchId) -> bool {
        if *self == TxVersion::V7 {
            return self.valid_in_branch(_consensus_branch_id);
        }
        false
    }

    /// Suggests the transaction version that should be used in the given Zcash epoch.
    pub fn suggested_for_branch(consensus_branch_id: BranchId) -> Self {
        match consensus_branch_id {
            BranchId::Sprout => TxVersion::Sprout(2),
            BranchId::Overwinter => TxVersion::V3,
            BranchId::Sapling | BranchId::Blossom | BranchId::Heartwood | BranchId::Canopy => {
                TxVersion::V4
            }
            BranchId::Nu5 => TxVersion::V5,
            BranchId::Nu6 => TxVersion::V5,
            BranchId::Nu6_1 => TxVersion::V5,
            BranchId::Nu6_2 => TxVersion::V5,
            BranchId::Nu6_3 => TxVersion::V6,
            BranchId::Nu7 => TxVersion::V6,
            BranchId::Nu8 => TxVersion::V6,
            // NuTachyon follows NU8, so it also defaults to the oldest valid
            // format. V7 remains an explicit opt-in.
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => TxVersion::V6,
        }
    }

    /// Returns `true` if this transaction version is valid for us in the specified consensus
    /// branch, `false` otherwise.
    pub fn valid_in_branch(&self, consensus_branch_id: BranchId) -> bool {
        // Note: we intentionally use `match` expressions instead of the `matches!`
        // macro below because we want exhaustivity.
        match self {
            TxVersion::Sprout(_) => consensus_branch_id == Sprout,
            TxVersion::V3 => consensus_branch_id == Overwinter,
            TxVersion::V4 => match consensus_branch_id {
                Sprout | Overwinter => false,
                Sapling | Blossom | Heartwood | Canopy | Nu5 | Nu6 | Nu6_1 | Nu6_2 => true,
                Nu6_3 => true,
                Nu7 => false, // ZIP 2003
                Nu8 => false,
                #[cfg(zcash_unstable = "nutachyon")]
                NuTachyon => false,
            },
            TxVersion::V5 => match consensus_branch_id {
                Sprout | Overwinter | Sapling | Blossom | Heartwood | Canopy => false,
                Nu5 | Nu6 | Nu6_1 | Nu6_2 => true,
                Nu6_3 => true,
                Nu7 => true,
                Nu8 => true,
                #[cfg(zcash_unstable = "nutachyon")]
                NuTachyon => true,
            },
            TxVersion::V6 => match consensus_branch_id {
                Sprout | Overwinter | Sapling | Blossom | Heartwood | Canopy | Nu5 | Nu6
                | Nu6_1 | Nu6_2 => false,
                Nu6_3 => true, // Ironwood / NU6.3
                Nu7 => true,   // NU7 retains the existing v6 transaction format.
                Nu8 => true,
                #[cfg(zcash_unstable = "nutachyon")]
                NuTachyon => true,
            },
            TxVersion::V7 => match consensus_branch_id {
                Sprout | Overwinter | Sapling | Blossom | Heartwood | Canopy | Nu5 | Nu6
                | Nu6_1 | Nu6_2 | Nu6_3 | Nu7 => false,
                Nu8 => true,
                #[cfg(zcash_unstable = "nutachyon")]
                NuTachyon => true,
            },
        }
    }
}

/// Authorization state for a bundle of transaction data.
///
/// The associated bundle parts select which protocol representations the
/// transaction uses. Cargo features make implementations available without
/// changing a transaction's selected parts.
pub trait Authorization: Bundles {
    /// Whether this state can retain uninterpreted authorizing entries.
    ///
    /// This does not guarantee their presence. An effects-only state must set
    /// this to `false`.
    const RETAINED_AUTHORIZATION: bool = true;
}

/// Authorization of a complete transaction, with independently selected parts.
///
/// The type arguments select Sapling, Orchard, Ironwood, Sprout and Transparent,
/// in that order. By default, Sprout and Transparent are native and the other
/// slots retain only v7 entries. Use [`RetainedAuthorized`] to retain recognized
/// encodings for every version. Cargo features only expose additional part types.
/// Retained v7 entries may lack authorizing data. This marker does not
/// establish consensus validity.
#[derive(Clone, Debug)]
#[allow(clippy::type_complexity)]
pub struct Authorized<
    S = NoSapling,
    O = NoOrchard,
    I = NoOrchard,
    J = NativeSprout,
    T = Transparent<transparent::Authorized>,
>(PhantomData<(S, O, I, J, T)>);

impl<
    S: AuthorizedSaplingPart,
    O: AuthorizedOrchardPart,
    I: AuthorizedOrchardPart,
    J: CompleteSprout,
    T: CompleteTransparent,
> Bundles for Authorized<S, O, I, J, T>
{
    type Transparent = T;
    type Sprout = J;
    type Sapling = S;
    type Orchard = O;
    type Ironwood = I;
}

impl<
    S: AuthorizedSaplingPart,
    O: AuthorizedOrchardPart,
    I: AuthorizedOrchardPart,
    J: CompleteSprout,
    T: CompleteTransparent,
> Authorization for Authorized<S, O, I, J, T>
{
}

/// Complete authorization with native Sapling, Orchard, and Ironwood bundles.
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub type AllAuthorized = Authorized<
    Sapling<sapling::bundle::Authorized>,
    Orchard<orchard::bundle::Authorized>,
    Orchard<orchard::bundle::Authorized>,
    NativeSprout,
    Transparent<transparent::Authorized>,
>;

/// A complete transaction using all native shielded protocols.
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub type AllTransaction = Transaction<AllAuthorized>;

/// Complete authorization retaining recognized wire data in each protocol slot.
pub type RetainedAuthorized = Authorized<
    parts::RetainSapling,
    parts::RetainOrchard,
    parts::RetainOrchard,
    components::RetainSprout,
    parts::RetainTransparent,
>;

/// A transaction retaining recognized wire data in all five protocol slots.
pub type RetainedTransaction = Transaction<RetainedAuthorized>;

/// [`Authorization`] marker for transaction effects without native Sapling,
/// Orchard, Ironwood, or transparent authorization.
///
/// The defaults retain v7 shielded effects without native interpretation.
/// Sprout JoinSplit bundles cannot be represented in this state.
///
/// This state is available without `circuits`. Native shielded bundles permit
/// absent anchors. Projection and PCZT extraction omit authorizing anchors in
/// version 6 and later; earlier formats retain genuine effecting anchors.
///
/// For version 5 or later, transaction identifiers and signature hashes can be
/// computed with a [`zip248::BundleDigestProvider`]:
///
/// ```
/// use transparent::sighash::TransparentSigningContext;
/// use zcash_primitives::transaction::{
///     EffectsOnly, TransactionData, sighash::PrecomputedSighashData,
/// };
///
/// fn digests(tx: TransactionData<EffectsOnly>, context: &TransparentSigningContext<zcash_protocol::value::Zatoshis>) {
///     let _ = tx.txid_digests(&());
///     let _ = PrecomputedSighashData::new_zip244_with_context(tx, &(), context);
/// }
/// ```
///
/// Freezing, complete-transaction writing, and authorizing commitments require
/// [`Authorized`]:
///
/// ```compile_fail
/// use zcash_primitives::transaction::{EffectsOnly, TransactionData};
/// fn freeze(tx: TransactionData<EffectsOnly>) {
///     tx.freeze();
/// }
/// ```
///
/// ```compile_fail
/// use zcash_primitives::transaction::{EffectsOnly, TransactionData};
/// fn write(tx: TransactionData<EffectsOnly>) {
///     tx.write(Vec::new());
/// }
/// ```
///
/// ```compile_fail
/// use zcash_primitives::transaction::{
///     EffectsOnly, TransactionData, txid::BlockTxCommitmentDigester,
/// };
/// fn auth_commitment(tx: TransactionData<EffectsOnly>) {
///     tx.digest(BlockTxCommitmentDigester, &());
/// }
/// ```
///
/// Previous-output signing context is not stored in effects:
/// ```compile_fail
/// use transparent::sighash::TransparentAuthorizingContext;
/// use zcash_primitives::transaction::{EffectsOnly, TransactionData};
/// fn prevouts(tx: TransactionData<EffectsOnly>) {
///     tx.transparent_bundle().unwrap().authorization.input_amounts();
/// }
/// ```
#[derive(Clone, Debug)]
#[allow(clippy::type_complexity)]
pub struct EffectsOnly<
    S = NoSapling,
    O = NoOrchard,
    I = NoOrchard,
    T = Transparent<transparent::EffectsOnly>,
>(PhantomData<(S, O, I, T)>);

impl<S: EffectsSaplingPart, O: EffectsOrchardPart, I: EffectsOrchardPart, T: ProjectTransparent>
    Bundles for EffectsOnly<S, O, I, T>
{
    type Transparent = T;
    type Sprout = RejectSprout;
    type Sapling = S;
    type Orchard = O;
    type Ironwood = I;
}

impl<S: EffectsSaplingPart, O: EffectsOrchardPart, I: EffectsOrchardPart, T: ProjectTransparent>
    Authorization for EffectsOnly<S, O, I, T>
{
    const RETAINED_AUTHORIZATION: bool = false;
}

/// Transaction effects with native Sapling, Orchard, and Ironwood bundles.
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub type AllEffectsOnly = EffectsOnly<
    Sapling<sapling::bundle::EffectsOnly>,
    Orchard<orchard::bundle::EffectsOnly>,
    Orchard<orchard::bundle::EffectsOnly>,
>;

/// The effects-only authorization produced by discarding authorization
/// from [`Authorized`].
pub type ProjectedEffects<S, O, I = NoOrchard, T = Transparent<transparent::Authorized>> =
    EffectsOnly<
        <S as parts::CompleteSapling>::Effects,
        <O as parts::CompleteOrchard>::Effects,
        <I as parts::CompleteOrchard>::Effects,
        <T as CompleteTransparent>::Effects,
    >;

/// [`Authorization`] marker type for non-coinbase transactions without authorization data.
///
/// Currently this includes Sapling proofs because the types in this crate support v4
/// transactions, which commit to the Sapling proofs in the transaction digest.
pub struct Unauthorized;

#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
impl Authorization for Unauthorized {}

#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
impl Bundles for Unauthorized {
    type Transparent = Transparent<::transparent::builder::Unauthorized<Zatoshis>>;
    type Sprout = NativeSprout;
    type Sapling =
        Sapling<sapling_builder::InProgress<sapling_builder::Proven, sapling_builder::Unsigned>>;
    type Orchard = Orchard<
        orchard::builder::InProgress<orchard::builder::Unproven, orchard::builder::Unauthorized>,
    >;
    type Ironwood = Self::Orchard;
}

/// [`Authorization`] marker type for coinbase transactions without authorization data.
#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
struct Coinbase;

#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
impl Authorization for Coinbase {}

#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
impl Bundles for Coinbase {
    type Transparent = Transparent<coinbase::Coinbase>;
    type Sprout = NativeSprout;
    type Sapling =
        Sapling<sapling_builder::InProgress<sapling_builder::Proven, sapling_builder::Unsigned>>;
    type Orchard = Orchard<
        orchard::builder::InProgress<orchard::builder::Unproven, orchard::builder::Unauthorized>,
    >;
    type Ironwood = Self::Orchard;
}

/// A transaction with a cached identifier and immutable transaction data.
///
/// The default [`Authorized`] state retains v7 shielded entries without native
/// interpretation. Specify the authorization type when reading a transaction
/// (e.g. `Transaction::<Authorized>::read`). A transaction with pruned
/// authorization uses [`EffectsOnly`] and [`Transaction::from_effects`].
/// Equality compares identifiers within the same authorization state.
///
/// Complete writing, freezing, and authorizing commitments require authorization:
/// ```compile_fail
/// use zcash_primitives::transaction::{EffectsOnly, Transaction};
/// fn write(tx: Transaction<EffectsOnly>) {
///     tx.write(Vec::new());
/// }
/// ```
/// ```compile_fail
/// use zcash_primitives::transaction::{EffectsOnly, Transaction};
/// fn freeze(tx: Transaction<EffectsOnly>) {
///     tx.into_data().freeze();
/// }
/// ```
/// ```compile_fail
/// use zcash_primitives::transaction::{EffectsOnly, Transaction};
/// fn auth(tx: Transaction<EffectsOnly>) {
///     tx.auth_commitment(&());
/// }
/// ```
/// ```compile_fail
/// use zcash_primitives::transaction::{EffectsOnly, Transaction};
/// use zcash_protocol::consensus::BranchId;
/// let _ = Transaction::<EffectsOnly>::read(&[][..], BranchId::Nu5);
/// ```
///
/// Equality does not compare different authorization states:
/// ```compile_fail
/// use zcash_primitives::transaction::{EffectsOnly, Transaction};
/// fn compare(full: Transaction, effects: Transaction<EffectsOnly>) -> bool {
///     full == effects
/// }
/// ```
///
/// Cached transaction data cannot be mutated:
/// ```compile_fail
/// use zcash_primitives::transaction::{EffectsOnly, Transaction, TransactionData};
/// fn mutate(tx: &mut Transaction<EffectsOnly>) -> &mut TransactionData<EffectsOnly> {
///     &mut **tx
/// }
/// ```
///
/// Effects-only transactions can be cloned without changing their identifier:
/// ```
/// use zcash_primitives::transaction::{EffectsOnly, Transaction};
/// fn clone(tx: Transaction<EffectsOnly>) -> Transaction<EffectsOnly> {
///     tx.clone()
/// }
/// ```
pub struct Transaction<A: Authorization = Authorized> {
    txid: TxId,
    data: TransactionData<A>,
}

impl<A: Authorization> fmt::Debug for Transaction<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("txid", &self.txid)
            .field("data", &self.data)
            .finish()
    }
}

impl<A: Authorization> Deref for Transaction<A> {
    type Target = TransactionData<A>;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl<A: Authorization> PartialEq for Transaction<A> {
    fn eq(&self, other: &Self) -> bool {
        self.txid == other.txid
    }
}

impl<A: Authorization> Transaction<A> {
    /// Consumes this transaction, returning its data without the cached identifier.
    pub fn into_data(self) -> TransactionData<A> {
        self.data
    }

    /// Returns the transaction identifier.
    pub fn txid(&self) -> TxId {
        self.txid
    }
}

/// An error constructing a transaction from effecting data.
#[derive(Debug)]
#[non_exhaustive]
pub enum EffectsTransactionError {
    /// This format's identifier requires authorizing data.
    UnsupportedVersion(TxVersion),
    /// The effects cannot be represented by their transaction format.
    InconsistentData(io::Error),
    /// An effecting anchor or bundle digest could not be resolved.
    Digest(V7DigestError),
}

impl fmt::Display for EffectsTransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(
                    f,
                    "transaction version {version:?} requires authorizing data for its identifier"
                )
            }
            Self::InconsistentData(error) => write!(f, "inconsistent transaction effects: {error}"),
            Self::Digest(error) => write!(f, "{error}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for EffectsTransactionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnsupportedVersion(_) => None,
            Self::InconsistentData(error) => Some(error),
            Self::Digest(error) => Some(error),
        }
    }
}

impl From<V7DigestError> for EffectsTransactionError {
    fn from(error: V7DigestError) -> Self {
        Self::Digest(error)
    }
}

impl<S: EffectsSaplingPart, O: EffectsOrchardPart, I: EffectsOrchardPart, T: ProjectTransparent>
    Transaction<EffectsOnly<S, O, I, T>>
{
    /// Computes and caches a version 5, 6, or 7 transaction's identifier from its effects.
    ///
    /// Pruned version 7 bytes can be projected with
    /// [`TransactionData::from_effects_bytes`].
    /// Transparent previous outputs and authorizing data are not required.
    /// The provider is trusted as described by [`BundleDigestProvider`]; pass
    /// `&()` when no retained effecting bundle needs an external digest.
    ///
    /// This checks format consistency, not consensus validity or bundle activation.
    ///
    /// # Errors
    ///
    /// Returns [`EffectsTransactionError::UnsupportedVersion`] before version 5,
    /// [`EffectsTransactionError::InconsistentData`] for unrepresentable effects,
    /// or [`EffectsTransactionError::Digest`] for a missing effecting anchor,
    /// incompatible bundle, or unresolved retained effecting digest. Uninterpreted
    /// effects outside the selected bundle slots are only representable in v7.
    pub fn from_effects(
        data: TransactionData<EffectsOnly<S, O, I, T>>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, EffectsTransactionError> {
        if matches!(
            data.version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            return Err(EffectsTransactionError::UnsupportedVersion(data.version));
        }
        if data.has_empty_transparent_bundle() {
            return Err(EffectsTransactionError::InconsistentData(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty transparent effecting bundles must be omitted",
            )));
        }
        {
            if data.version != TxVersion::V7 && !data.uninterpreted_bundles.is_empty() {
                return Err(EffectsTransactionError::InconsistentData(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "retained effects require the version 7 transaction format",
                )));
            }
            if data.version == TxVersion::V7 && data.v7_bundle_version_mismatch().is_some() {
                return Err(V7DigestError::EffectsVersionMismatch.into());
            }
            if data.version == TxVersion::V7 && data.empty_v7_effect_bundle().is_some() {
                return Err(EffectsTransactionError::InconsistentData(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty version 7 effecting bundles must be omitted",
                )));
            }
        }
        data.validate_effects_version_consistency(data.version)
            .map_err(EffectsTransactionError::InconsistentData)?;
        let txid = to_txid(
            data.version,
            data.consensus_branch_id,
            &data.txid_digests(provider)?,
        )
        .ok_or(V7DigestError::EffectsVersionMismatch)?;
        Ok(Self { txid, data })
    }
}

type SaplingBundle<A> = <<A as Bundles>::Sapling as SaplingPart>::Bundle;
type OrchardBundle<A> = <<A as Bundles>::Orchard as OrchardPart>::Bundle;
type IronwoodBundle<A> = <<A as Bundles>::Ironwood as OrchardPart>::Bundle;
type SproutBundle<A> = <<A as Bundles>::Sprout as SproutPart>::Bundle;
type TransparentBundle<A> = <<A as Bundles>::Transparent as TransparentPart>::Bundle;

/// The information contained in a Zcash transaction.
///
/// The internal structure reflects [ZIP 248](https://zips.z.cash/zip-0248):
/// - `value_pool_deltas`: Per-bundle value contributions to the transparent transaction value pool.
/// - Per-protocol bundle fields: transparent, Sprout (pre-v5), Sapling,
///   Orchard, Ironwood, and the v7 coinbase bundle.
///
/// Uninterpreted bundle components are retained together for inspection and
/// digesting, but prevent typed serialization and freezing.
/// Value pool delta entries carry no payload, so entries for unknown bundle types or
/// variants remain in [`zip248::ValuePoolDeltas`] when their amounts are within
/// the typed monetary range. Use the byte layer ([`TransactionBytes`]) to parse
/// and re-serialize a transaction carrying opaque payloads.
///
/// The chosen [`Bundles`] parts determine which shielded bundles are interpreted.
/// Unselected version 7 bundles are retained separately from absent bundles.
pub struct TransactionData<A: Authorization> {
    version: TxVersion,
    consensus_branch_id: BranchId,
    lock_time: u32,
    expiry_height: BlockHeight,
    value_pool_deltas: zip248::ValuePoolDeltas,
    transparent_bundle: Option<TransparentBundle<A>>,
    sprout_bundle: Option<Box<SproutBundle<A>>>,
    sapling_bundle: Option<Box<SaplingBundle<A>>>,
    orchard_bundle: Option<Box<OrchardBundle<A>>>,
    ironwood_bundle: Option<Box<IronwoodBundle<A>>>,
    coinbase_bundle: Option<Box<zip248::CoinbaseBundle>>,
    uninterpreted_bundles: BTreeMap<BundleType, uninterpreted::Bundle>,
}

impl<A: Authorization> fmt::Debug for TransactionData<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("TransactionData");
        debug
            .field("version", &self.version)
            .field("consensus_branch_id", &self.consensus_branch_id)
            .field("lock_time", &self.lock_time)
            .field("expiry_height", &self.expiry_height)
            .field("value_pool_deltas", &self.value_pool_deltas)
            .field("transparent_bundle", &self.transparent_bundle)
            .field("sprout_bundle", &self.sprout_bundle);
        debug.field("sapling_bundle", &self.sapling_bundle);
        debug
            .field("orchard_bundle", &self.orchard_bundle)
            .field("ironwood_bundle", &self.ironwood_bundle);
        debug.field("coinbase_bundle", &self.coinbase_bundle);
        debug.field("uninterpreted_bundles", &self.uninterpreted_bundles);
        debug.finish()
    }
}

impl<A: Authorization> Clone for TransactionData<A>
where
    TransparentBundle<A>: Clone,
    SproutBundle<A>: Clone,
    SaplingBundle<A>: Clone,
    OrchardBundle<A>: Clone,
    IronwoodBundle<A>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            version: self.version,
            consensus_branch_id: self.consensus_branch_id,
            lock_time: self.lock_time,
            expiry_height: self.expiry_height,
            value_pool_deltas: self.value_pool_deltas.clone(),
            transparent_bundle: self.transparent_bundle.clone(),
            sprout_bundle: self.sprout_bundle.clone(),
            sapling_bundle: self.sapling_bundle.clone(),
            orchard_bundle: self.orchard_bundle.clone(),
            ironwood_bundle: self.ironwood_bundle.clone(),
            coinbase_bundle: self.coinbase_bundle.clone(),
            uninterpreted_bundles: self.uninterpreted_bundles.clone(),
        }
    }
}

impl<A: Authorization> Clone for Transaction<A>
where
    TransactionData<A>: Clone,
{
    fn clone(&self) -> Self {
        // SAFETY: We're reconstructing the Transaction from its data.
        // The txid is deterministic from the data, so cloning data and
        // re-computing txid would be equivalent.
        Transaction {
            txid: self.txid,
            data: self.data.clone(),
        }
    }
}

impl<A: Authorization> TransactionData<A> {
    fn permits_uninterpreted(bundle_type: BundleType) -> bool {
        match bundle_type {
            BundleType::TRANSPARENT => <A::Transparent as TransparentPart>::Retention::RETAIN,
            BundleType::SAPLING => <A::Sapling as SaplingPart>::Retention::RETAIN,
            BundleType::ORCHARD => <A::Orchard as OrchardPart>::Retention::RETAIN,
            BundleType::IRONWOOD => <A::Ironwood as OrchardPart>::Retention::RETAIN,
            _ => true,
        }
    }

    fn disallowed_retained_bundle(
        bundles: &BTreeMap<BundleType, uninterpreted::Bundle>,
    ) -> Option<BundleId> {
        bundles
            .values()
            .map(uninterpreted::Bundle::id)
            .find(|id| !Self::permits_uninterpreted(id.bundle_type()))
    }

    fn permits_retained_authorization(
        bundles: &BTreeMap<BundleType, uninterpreted::Bundle>,
    ) -> bool {
        A::RETAINED_AUTHORIZATION || bundles.values().all(|bundle| bundle.auth().is_none())
    }

    fn map_retained_bundles<B: Authorization>(
        bundles: BTreeMap<BundleType, uninterpreted::Bundle>,
    ) -> BTreeMap<BundleType, uninterpreted::Bundle> {
        if B::RETAINED_AUTHORIZATION {
            bundles
        } else {
            bundles
                .into_iter()
                .map(|(ty, bundle)| (ty, bundle.into_effects()))
                .collect()
        }
    }

    /// Returns an Orchard-protocol slot whose bundle has the wrong version for v7.
    fn v7_bundle_version_mismatch(&self) -> Option<BundleType> {
        [
            (
                BundleType::ORCHARD,
                self.orchard_bundle()
                    .is_some_and(|b| !A::Orchard::matches_v7_slot(b, false)),
            ),
            (
                BundleType::IRONWOOD,
                self.ironwood_bundle()
                    .is_some_and(|b| !A::Ironwood::matches_v7_slot(b, true)),
            ),
        ]
        .into_iter()
        .find_map(|(ty, mismatch)| mismatch.then_some(ty))
    }

    fn legacy_orchard_slot_mismatch(&self, body_version: TxVersion) -> bool {
        matches!(body_version, TxVersion::V5 | TxVersion::V6)
            && (self.orchard_bundle().is_some_and(|bundle| {
                !A::Orchard::matches_legacy_slot(
                    bundle,
                    body_version,
                    self.consensus_branch_id,
                    false,
                )
            }) || self.ironwood_bundle().is_some_and(|bundle| {
                !body_version.has_ironwood()
                    || !A::Ironwood::matches_legacy_slot(
                        bundle,
                        body_version,
                        self.consensus_branch_id,
                        true,
                    )
            }))
    }

    fn representation_version_mismatch(&self, version: TxVersion) -> bool {
        self.transparent_bundle().is_some_and(|bundle| {
            !A::Transparent::matches_version(bundle, version)
                || (version == TxVersion::V7
                    && A::Transparent::v7_lock_time(bundle)
                        .is_some_and(|lock_time| lock_time != self.lock_time()))
        }) || self
            .sapling_bundle()
            .is_some_and(|bundle| !A::Sapling::matches_version(bundle, version))
            || self.legacy_orchard_slot_mismatch(version)
            || (version == TxVersion::V7 && self.v7_bundle_version_mismatch().is_some())
    }

    fn typed_bundle_slots(&self) -> [(BundleType, bool); 5] {
        [
            (BundleType::TRANSPARENT, self.transparent_bundle.is_some()),
            (BundleType::COINBASE, self.coinbase_bundle.is_some()),
            (BundleType::SAPLING, self.sapling_bundle.is_some()),
            (BundleType::ORCHARD, self.orchard_bundle.is_some()),
            (BundleType::IRONWOOD, self.ironwood_bundle.is_some()),
        ]
    }

    fn v7_shielded_balances(
        &self,
    ) -> impl Iterator<Item = (BundleType, Option<ZatBalance>, ZatBalance)> + '_ {
        [
            (
                BundleType::SAPLING,
                self.sapling_bundle().map(A::Sapling::value_balance),
            ),
            (
                BundleType::ORCHARD,
                self.orchard_bundle().map(A::Orchard::value_balance),
            ),
            (
                BundleType::IRONWOOD,
                self.ironwood_bundle().map(A::Ironwood::value_balance),
            ),
        ]
        .into_iter()
        .filter_map(|(bundle_type, balance)| {
            let balance = balance?;
            let delta = self
                .value_pool_deltas
                .value_delta(bundle_type)
                .unwrap_or(ZatBalance::zero());
            Some((bundle_type, balance, delta))
        })
    }

    #[cfg(all(feature = "sapling", feature = "orchard"))]
    fn v7_shielded_balance_mismatch(&self) -> Option<(BundleType, ZatBalance, ZatBalance)> {
        self.v7_shielded_balances()
            .find_map(|(bundle_type, balance, delta)| {
                let balance = balance?;
                (balance != delta).then_some((bundle_type, balance, delta))
            })
    }

    fn has_empty_transparent_bundle(&self) -> bool {
        self.transparent_bundle.as_ref().is_some_and(|b| {
            A::Transparent::input_count(b) == 0 && A::Transparent::output_count(b) == 0
        })
    }

    fn empty_v7_effect_bundle(&self) -> Option<BundleType> {
        if self.has_empty_transparent_bundle() {
            return Some(BundleType::TRANSPARENT);
        }
        if self.sapling_bundle().is_some_and(A::Sapling::is_empty) {
            return Some(BundleType::SAPLING);
        }
        if self
            .orchard_bundle()
            .is_some_and(|bundle| A::Orchard::action_count(bundle) == 0)
        {
            return Some(BundleType::ORCHARD);
        }
        if self
            .ironwood_bundle()
            .is_some_and(|bundle| A::Ironwood::action_count(bundle) == 0)
        {
            return Some(BundleType::IRONWOOD);
        }
        None
    }

    /// Checks the v7 structure shared by digesting and typed serialization,
    /// without requiring any authorizing data or applying consensus rules.
    fn validate_v7_structure(&self) -> Result<(), V7DigestError> {
        if self.sprout_bundle.is_some() || self.representation_version_mismatch(TxVersion::V7) {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        bytes::validate_v7_branch_id(Some(self.consensus_branch_id.into()))
            .map_err(|_| V7DigestError::ZeroV7ConsensusBranchId)?;
        if !Self::permits_retained_authorization(&self.uninterpreted_bundles) {
            return Err(V7DigestError::RetainedAuthorizationNotPermitted);
        }
        if let Some(key) = Self::disallowed_retained_bundle(&self.uninterpreted_bundles) {
            return Err(V7DigestError::RetainedBundleNotPermitted { key });
        }
        let slots = self.typed_bundle_slots();
        if let Some(key) = v7_retained_bundle_collision(&slots, &self.uninterpreted_bundles) {
            return Err(V7DigestError::DuplicateBundleType { key });
        }
        if let Some(bundle_type) = self.empty_v7_effect_bundle() {
            return Err(V7DigestError::EmptyEffectBundle { bundle_type });
        }
        validate_typed_delta_variants(&slots, &self.value_pool_deltas)?;
        for (&bundle_type, &(variant, _)) in self.value_pool_deltas.iter() {
            if !Self::permits_uninterpreted(bundle_type) {
                return Err(V7DigestError::ValuePoolDeltaNotPermitted {
                    key: BundleId::new(bundle_type, variant),
                });
            }
        }
        for bundle in self.uninterpreted_bundles.values() {
            let key = bundle.id();
            if self
                .value_pool_deltas
                .bundle_variant(key.bundle_type())
                .is_some_and(|variant| variant != key.bundle_variant())
            {
                return Err(V7DigestError::MismatchedValuePoolDeltaVariant { key });
            }
            bundle
                .effects()
                .validate()
                .map_err(|_| V7DigestError::InvalidV7Bundle { key })?;
        }

        for (bundle_type, balance, delta) in self.v7_shielded_balances() {
            let balance =
                balance.ok_or(V7DigestError::ShieldedValueBalanceOutOfRange { bundle_type })?;
            if balance != delta {
                return Err(V7DigestError::ShieldedValueBalanceMismatch { bundle_type });
            }
        }
        if let Some(bundle) = self.sapling_bundle() {
            A::Sapling::validate_v7(bundle)?;
        }
        if let Some(bundle) = self.orchard_bundle() {
            A::Orchard::validate_v7(bundle, false)?;
        }
        if let Some(bundle) = self.ironwood_bundle() {
            A::Ironwood::validate_v7(bundle, true)?;
        }
        Ok(())
    }

    fn validate_legacy_transparent_bundle(&self, version: TxVersion) -> Result<(), V7DigestError> {
        // In these formats the two zero counts encode absence, but the digest
        // tree distinguishes a present bundle from an absent one.
        if matches!(version, TxVersion::V5 | TxVersion::V6) && self.has_empty_transparent_bundle() {
            return Err(V7DigestError::EmptyEffectBundle {
                bundle_type: BundleType::TRANSPARENT,
            });
        }
        Ok(())
    }

    /// Derives the shielded value pool deltas from the bundles' value
    /// balances.
    fn shielded_value_pool_deltas(
        sapling_bundle: Option<&SaplingBundle<A>>,
        orchard_bundle: Option<&OrchardBundle<A>>,
    ) -> impl Iterator<Item = (BundleId, ZatBalance)> {
        [
            None::<(BundleId, ZatBalance)>,
            sapling_bundle
                .and_then(A::Sapling::value_balance)
                .map(|balance| {
                    (
                        BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
                        balance,
                    )
                }),
            orchard_bundle
                .and_then(A::Orchard::value_balance)
                .map(|balance| {
                    (
                        BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT),
                        balance,
                    )
                }),
        ]
        .into_iter()
        .flatten()
    }

    /// Constructs a `TransactionData` from its constituent parts.
    ///
    /// The selected parts determine the bundle types, independently of Cargo
    /// feature unification.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_bundle: Option<TransparentBundle<A>>,
        sprout_bundle: Option<SproutBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
    ) -> Self {
        Self::from_parts_inner(
            version,
            consensus_branch_id,
            lock_time,
            expiry_height,
            Zatoshis::ZERO,
            transparent_bundle,
            sprout_bundle,
            sapling_bundle,
            orchard_bundle,
        )
    }

    /// Constructs a `TransactionData` containing a ZIP 233 amount from its constituent parts.
    ///
    /// The amount is carried as a ZIP 248 value pool delta. No implemented format
    /// supports a nonzero amount; [`Self::freeze`] rejects it when this data is
    /// authorized. Zero preserves the ordinary transaction format.
    #[cfg(all(feature = "zip-233", zcash_unstable = "zip233"))]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_with_zip233(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<TransparentBundle<A>>,
        sprout_bundle: Option<SproutBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
    ) -> Self {
        Self::from_parts_inner(
            version,
            consensus_branch_id,
            lock_time,
            expiry_height,
            zip233_amount,
            transparent_bundle,
            sprout_bundle,
            sapling_bundle,
            orchard_bundle,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts_inner(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<TransparentBundle<A>>,
        sprout_bundle: Option<SproutBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
    ) -> Self {
        let value_pool_deltas = ValuePoolDeltas::from_entries(
            Self::shielded_value_pool_deltas(sapling_bundle.as_ref(), orchard_bundle.as_ref())
                .chain([(
                    BundleId::new(BundleType::ZIP233_NSM, BundleVariant::DEFAULT),
                    -zip233_amount,
                )]),
        )
        .expect("derived entries have distinct bundle types");

        Self::from_parts_with_value_pool_deltas(
            version,
            consensus_branch_id,
            lock_time,
            expiry_height,
            value_pool_deltas,
            transparent_bundle,
            sprout_bundle,
            sapling_bundle,
            orchard_bundle,
            None,
            None,
            BTreeMap::new(),
        )
        .expect("derived default-variant deltas and empty retained maps are consistent")
    }

    /// Constructs a V6 [`TransactionData`] from its constituent parts,
    /// including the Ironwood bundle.
    ///
    /// Native Orchard and Ironwood bundles are distinct V6 transaction fields.
    /// The `orchard_bundle` requires `orchard_v3`, while `ironwood_bundle`
    /// requires `ironwood_v3`. Supplying a bundle for
    /// the wrong field is invalid and can be rejected by later serialization or
    /// commitment construction because the bundle flags and domains are protocol
    /// specific.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v6(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_bundle: Option<TransparentBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
        ironwood_bundle: Option<IronwoodBundle<A>>,
    ) -> Self {
        Self::from_parts_v6_or_v7(
            TxVersion::V6,
            consensus_branch_id,
            lock_time,
            expiry_height,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    }

    /// Constructs a V6 [`TransactionData`] containing a ZIP 233 amount.
    ///
    /// V6 does not support ZIP 233. [`Self::freeze`] rejects nonzero amounts when
    /// this data is authorized; zero is equivalent to [`Self::from_parts_v6`].
    #[cfg(all(feature = "zip-233", zcash_unstable = "zip233"))]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v6_with_zip233(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<TransparentBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
        ironwood_bundle: Option<IronwoodBundle<A>>,
    ) -> Self {
        Self::from_parts_v6_or_v7_inner(
            TxVersion::V6,
            consensus_branch_id,
            lock_time,
            expiry_height,
            zip233_amount,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    }

    /// Constructs a V7 [`TransactionData`] from its per-protocol bundles.
    ///
    /// The selected parts determine the bundle types; see [`Self::from_parts`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v7(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_bundle: Option<TransparentBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
        ironwood_bundle: Option<IronwoodBundle<A>>,
    ) -> Self {
        Self::from_parts_v6_or_v7(
            TxVersion::V7,
            consensus_branch_id,
            lock_time,
            expiry_height,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    }

    /// Constructs a V7 [`TransactionData`] containing a ZIP 233 amount.
    ///
    /// ZIP 233 deploys with ZIP 248. Network availability requires parameters
    /// and the containing or target block height.
    #[cfg(all(feature = "zip-233", zcash_unstable = "zip233"))]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v7_with_zip233(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<TransparentBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
        ironwood_bundle: Option<IronwoodBundle<A>>,
    ) -> Self {
        Self::from_parts_v6_or_v7_inner(
            TxVersion::V7,
            consensus_branch_id,
            lock_time,
            expiry_height,
            zip233_amount,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    }

    /// Constructs a v7 [`TransactionData`] whose value pool deltas balance.
    ///
    /// [ZIP 248] requires the sum of all value pool deltas to be zero. The
    /// shielded deltas come from the bundles' value balances, but the
    /// transparent pool's delta cannot be recovered from an authorized
    /// transparent bundle, which records no input values, so the caller
    /// supplies it; the fee delta is then whatever balances the transaction.
    ///
    /// Returns [`BalanceError::Overflow`] if the final fee exceeds the monetary
    /// range, or [`BalanceError::Underflow`] if it is negative.
    ///
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v7_balanced(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_value_balance: ZatBalance,
        transparent_bundle: Option<TransparentBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
        ironwood_bundle: Option<IronwoodBundle<A>>,
    ) -> Result<Self, BalanceError> {
        let mut data = Self::from_parts_v6_or_v7_inner(
            TxVersion::V7,
            consensus_branch_id,
            lock_time,
            expiry_height,
            Zatoshis::ZERO,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        );
        // At most five deltas, each bounded by MAX_MONEY, fit in i64. Only the
        // final fee must fit the monetary range; intermediate sums may exceed it.
        let total = [
            Some(transparent_value_balance),
            data.value_pool_deltas.value_delta(BundleType::SAPLING),
            data.value_pool_deltas.value_delta(BundleType::ORCHARD),
            data.value_pool_deltas.value_delta(BundleType::IRONWOOD),
            data.value_pool_deltas.value_delta(BundleType::COINBASE),
        ]
        .into_iter()
        .flatten()
        .map(i64::from)
        .sum::<i64>();

        let fee = Zatoshis::from_nonnegative_i64(total)?;
        data.value_pool_deltas = ValuePoolDeltas::from_entries(
            data.value_pool_deltas
                .iter()
                .map(|(&ty, &(variant, value))| (BundleId::new(ty, variant), value))
                .chain([
                    (
                        BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
                        transparent_value_balance,
                    ),
                    (BundleId::new(BundleType::FEE, BundleVariant::DEFAULT), -fee),
                ]),
        )
        .expect("derived entries have distinct bundle types");

        Ok(data)
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts_v6_or_v7(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_bundle: Option<TransparentBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
        ironwood_bundle: Option<IronwoodBundle<A>>,
    ) -> Self {
        Self::from_parts_v6_or_v7_inner(
            version,
            consensus_branch_id,
            lock_time,
            expiry_height,
            Zatoshis::ZERO,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts_v6_or_v7_inner(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<TransparentBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
        ironwood_bundle: Option<IronwoodBundle<A>>,
    ) -> Self {
        let entries =
            Self::shielded_value_pool_deltas(sapling_bundle.as_ref(), orchard_bundle.as_ref());
        let entries = entries.chain(
            ironwood_bundle
                .as_ref()
                .and_then(A::Ironwood::value_balance)
                .map(|balance| {
                    (
                        BundleId::new(BundleType::IRONWOOD, BundleVariant::DEFAULT),
                        balance,
                    )
                }),
        );
        let value_pool_deltas = ValuePoolDeltas::from_entries(entries.chain([(
            BundleId::new(BundleType::ZIP233_NSM, BundleVariant::DEFAULT),
            -zip233_amount,
        )]))
        .expect("derived entries have distinct bundle types");

        Self::from_parts_with_value_pool_deltas(
            version,
            consensus_branch_id,
            lock_time,
            expiry_height,
            value_pool_deltas,
            transparent_bundle,
            None,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
            None,
            BTreeMap::new(),
        )
        .expect("derived default-variant deltas and empty retained maps are consistent")
    }

    /// Constructs a `TransactionData` from per-protocol bundles and an
    /// explicit [`ValuePoolDeltas`] map.
    ///
    /// This is the constructor for callers that need to preserve value pool
    /// deltas that cannot be derived from the bundles, such as the transparent
    /// pool's delta, the fee, or a coinbase bundle's contribution. The
    /// [`Self::from_parts`] and [`Self::from_parts_v6`] constructors derive the
    /// shielded deltas from the bundles' value balances.
    ///
    /// # Errors
    ///
    /// Returns an error if retained entries are disallowed by the selected
    /// parts, have mismatched map keys or conflicting variants, or duplicate
    /// a typed bundle slot.
    /// Non-v7 transactions cannot contain retained entries.
    /// Rejecting parts cannot carry value pool deltas. Effects-only states
    /// cannot carry retained authorizing entries.
    /// Typed bundles require default-variant value pool deltas.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_with_value_pool_deltas(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        value_pool_deltas: zip248::ValuePoolDeltas,
        transparent_bundle: Option<TransparentBundle<A>>,
        sprout_bundle: Option<SproutBundle<A>>,
        sapling_bundle: Option<SaplingBundle<A>>,
        orchard_bundle: Option<OrchardBundle<A>>,
        ironwood_bundle: Option<IronwoodBundle<A>>,
        coinbase_bundle: Option<zip248::CoinbaseBundle>,
        uninterpreted_bundles: BTreeMap<BundleType, uninterpreted::Bundle>,
    ) -> io::Result<Self> {
        if let Some((&ty, _)) = value_pool_deltas
            .iter()
            .find(|(ty, _)| !Self::permits_uninterpreted(**ty))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                alloc::format!(
                    "value pool delta for bundleType {} is not permitted by this transaction type",
                    ty.to_u64()
                ),
            ));
        }
        if !Self::permits_retained_authorization(&uninterpreted_bundles) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an effects-only transaction cannot retain authorizing entries",
            ));
        }
        let typed_slots = [
            (BundleType::TRANSPARENT, transparent_bundle.is_some()),
            (BundleType::COINBASE, coinbase_bundle.is_some()),
            (BundleType::SAPLING, sapling_bundle.is_some()),
            (BundleType::ORCHARD, orchard_bundle.is_some()),
            (BundleType::IRONWOOD, ironwood_bundle.is_some()),
        ];
        validate_typed_delta_variants(&typed_slots, &value_pool_deltas)
            .map_err(structure_io_error)?;
        {
            if version != TxVersion::V7 && !uninterpreted_bundles.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "retained bundles require transaction version 7",
                ));
            }
            if let Some(key) = Self::disallowed_retained_bundle(&uninterpreted_bundles) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    alloc::format!("{}", V7DigestError::RetainedBundleNotPermitted { key }),
                ));
            }
            if let Some(key) = v7_retained_bundle_collision(&typed_slots, &uninterpreted_bundles) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    alloc::format!("{}", V7DigestError::DuplicateBundleType { key }),
                ));
            }
            for (bundle_type, bundle) in &uninterpreted_bundles {
                let key = bundle.id();
                if *bundle_type != key.bundle_type() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "retained bundle map key differs from its entry's bundle type",
                    ));
                }
                if value_pool_deltas
                    .bundle_variant(*bundle_type)
                    .is_some_and(|v| v != key.bundle_variant())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "bundle type has conflicting variants",
                    ));
                }
            }
        }
        Ok(TransactionData {
            version,
            consensus_branch_id,
            lock_time,
            expiry_height,
            value_pool_deltas,
            transparent_bundle,
            sprout_bundle: sprout_bundle.map(Box::new),
            sapling_bundle: sapling_bundle.map(Box::new),
            orchard_bundle: orchard_bundle.map(Box::new),
            ironwood_bundle: ironwood_bundle.map(Box::new),
            coinbase_bundle: coinbase_bundle.map(Box::new),
            uninterpreted_bundles,
        })
    }

    /// Returns the transaction version.
    pub fn version(&self) -> TxVersion {
        self.version
    }

    /// Returns the Zcash epoch that this transaction can be mined in.
    pub fn consensus_branch_id(&self) -> BranchId {
        self.consensus_branch_id
    }

    /// Returns the transaction's lock time, or zero for v7 without transparent inputs.
    pub fn lock_time(&self) -> u32 {
        if self.version == TxVersion::V7
            && self
                .transparent_bundle
                .as_ref()
                .is_none_or(|bundle| A::Transparent::input_count(bundle) == 0)
        {
            return self
                .uninterpreted_bundles
                .get(&BundleType::TRANSPARENT)
                .map(uninterpreted::Bundle::effects)
                .and_then(|bundle| match bundle {
                    V7EffectBundleBytes::Transparent(effects) => Some(effects.lock_time()),
                    _ => None,
                })
                .unwrap_or(0);
        }
        self.lock_time
    }

    pub fn expiry_height(&self) -> BlockHeight {
        self.expiry_height
    }

    /// Returns the transparent bundle in the selected representation.
    ///
    /// If absent, a v7 transaction may still contain an uninterpreted entry of
    /// this type.
    pub fn transparent_bundle(&self) -> Option<&TransparentBundle<A>> {
        self.transparent_bundle.as_ref()
    }

    /// Returns the number of transparent inputs in the selected bundle slot.
    ///
    /// Returns zero if the slot is absent. This does not interpret opaque
    /// variants in the uninterpreted map.
    pub fn transparent_input_count(&self) -> usize {
        self.transparent_bundle()
            .map_or(0, A::Transparent::input_count)
    }

    /// Returns the interpreted coinbase bundle.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type. Use [`coinbase::is_coinbase`]
    /// to classify coinbase transactions independently of the variant.
    /// [ZIP 248 §Coinbase Bundle](https://zips.z.cash/zip-0248#coinbase-bundle)
    pub fn coinbase_bundle(&self) -> Option<&zip248::CoinbaseBundle> {
        self.coinbase_bundle.as_deref()
    }

    pub fn sprout_bundle(&self) -> Option<&SproutBundle<A>> {
        self.sprout_bundle.as_deref()
    }

    /// Returns the Sapling bundle in the selected representation.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    pub fn sapling_bundle(&self) -> Option<&SaplingBundle<A>> {
        self.sapling_bundle.as_deref()
    }

    /// Returns the Orchard bundle in the selected representation.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    pub fn orchard_bundle(&self) -> Option<&OrchardBundle<A>> {
        self.orchard_bundle.as_deref()
    }

    /// Returns the Ironwood bundle in the selected representation.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    ///
    /// The Ironwood bundle acts on the *Ironwood pool* using the Orchard
    /// protocol, but its representation is selected independently.
    /// [ZIP 248 §Orchard Protocol Bundles](https://zips.z.cash/zip-0248#orchard-protocol-bundles)
    pub fn ironwood_bundle(&self) -> Option<&IronwoodBundle<A>> {
        self.ironwood_bundle.as_deref()
    }

    /// Returns the ZIP 248 value pool deltas.
    pub fn value_pool_deltas(&self) -> &zip248::ValuePoolDeltas {
        &self.value_pool_deltas
    }

    /// Returns bundle components not interpreted by this transaction.
    ///
    /// These include unknown bundle types, unsupported variants of known types, and
    /// protocol bundles not selected for interpretation. Entries retain their exact
    /// type and variant identifiers, effects, and any authorizing data.
    pub fn uninterpreted_bundles(&self) -> &BTreeMap<BundleType, uninterpreted::Bundle> {
        &self.uninterpreted_bundles
    }

    /// Removes and returns the Sapling bundle, if present.
    ///
    /// Lets the transaction builder move a bundle out to authorize it, rather
    /// than cloning one it is about to replace.
    #[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
    pub(crate) fn take_sapling(&mut self) -> Option<SaplingBundle<A>> {
        self.sapling_bundle.take().map(|bundle| *bundle)
    }

    /// Removes and returns the Orchard bundle, if present.
    #[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
    pub(crate) fn take_orchard(&mut self) -> Option<OrchardBundle<A>> {
        self.orchard_bundle.take().map(|bundle| *bundle)
    }

    /// Removes and returns the Ironwood bundle, if present.
    #[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
    pub(crate) fn take_ironwood(&mut self) -> Option<IronwoodBundle<A>> {
        self.ironwood_bundle.take().map(|bundle| *bundle)
    }

    /// Returns the ZIP 233 NSM amount, defaulting to zero if absent.
    #[cfg(all(feature = "zip-233", zcash_unstable = "zip233"))]
    pub fn zip233_amount(&self) -> Zatoshis {
        self.value_pool_deltas
            .zip233_amount()
            .unwrap_or(Zatoshis::ZERO)
    }

    /// Returns the fee amount, if explicitly set (v7+).
    pub fn fee_amount(&self) -> Option<Zatoshis> {
        self.value_pool_deltas.fee()
    }

    /// Returns the total fees paid by the transaction, given a function that can be used to
    /// retrieve the value of previous transactions' transparent outputs that are being spent in
    /// this transaction.
    ///
    /// Returns `Ok(None)` when the fee cannot be determined: the transparent inputs of a
    /// pre-v7 transaction include one whose value the callback does not know, or the
    /// transaction is a v7 coinbase transaction, which collects fees rather than paying
    /// them.
    ///
    /// From v7 onward the fee is an explicit value pool delta, so the callback is not
    /// consulted and a missing entry reads as zero.
    ///
    /// # Errors
    ///
    /// Returns an error if pre-v7 balance arithmetic overflows or yields a negative fee,
    /// or if a non-coinbase v7 transaction has a positive fee delta. Errors from
    /// `get_prevout` are propagated.
    pub fn fee_paid<E, F>(&self, mut get_prevout: F) -> Result<Option<Zatoshis>, E>
    where
        E: From<BalanceError>,
        F: FnMut(&OutPoint) -> Result<Option<Zatoshis>, E>,
    {
        if self.version == TxVersion::V7 {
            // ZIP 2002: the fee is committed to explicitly, so it needs no
            // previous-output values. A coinbase transaction pays no fee.
            return if coinbase::is_coinbase(self) {
                Ok(None)
            } else {
                let fee_delta = self
                    .value_pool_deltas
                    .value_delta(zip248::BundleType::FEE)
                    .unwrap_or(ZatBalance::zero());
                Zatoshis::try_from(-fee_delta).map(Some).map_err(E::from)
            };
        }

        let transparent_balance = if let Some(bundle) = self.transparent_bundle() {
            let mut inputs = Zatoshis::ZERO;
            for index in 0..A::Transparent::input_count(bundle) {
                let (prevout, _) = A::Transparent::input(bundle, index).expect("index is in range");
                let Some(value) = get_prevout(&prevout)? else {
                    return Ok(None);
                };
                inputs = (inputs + value).ok_or(BalanceError::Overflow)?;
            }
            let outputs = (0..A::Transparent::output_count(bundle))
                .try_fold(ZatBalance::zero(), |sum, i| {
                    sum + A::Transparent::output_value(bundle, i)?
                })
                .ok_or(BalanceError::Overflow)?;
            (ZatBalance::from(inputs) - outputs).ok_or(BalanceError::Underflow)?
        } else {
            ZatBalance::zero()
        };
        (|| {
            let value_balances = [
                transparent_balance,
                self.sprout_bundle.as_ref().map_or_else(
                    || Ok(ZatBalance::zero()),
                    |b| A::Sprout::value_balance(b).ok_or(BalanceError::Overflow),
                )?,
                self.sapling_value_balance().ok_or(BalanceError::Overflow)?,
                self.orchard_bundle()
                    .map_or(Some(ZatBalance::zero()), A::Orchard::value_balance)
                    .ok_or(BalanceError::Overflow)?,
                self.ironwood_bundle()
                    .map_or(Some(ZatBalance::zero()), A::Ironwood::value_balance)
                    .ok_or(BalanceError::Overflow)?,
                // A coinbase bundle carries the part of the block subsidy
                // the transaction pays out, net of the lockbox deposit and
                // the ZIP 235 NSM fee contribution, which funds its
                // outputs. A coinbase collects fees, so its fee delta is
                // positive and `fee_amount` (which negates) cannot be used;
                // read the gross delta directly.
                self.coinbase_bundle
                    .as_ref()
                    .map_or_else(ZatBalance::zero, |b| {
                        let gross_fee = self
                            .value_pool_deltas
                            .value_delta(zip248::BundleType::FEE)
                            .and_then(|delta| Zatoshis::try_from(delta).ok())
                            .unwrap_or(Zatoshis::ZERO);
                        b.value_pool_delta(gross_fee)
                    }),
                #[cfg(all(feature = "zip-233", zcash_unstable = "zip233"))]
                -ZatBalance::from(self.zip233_amount()),
            ];

            let overall_balance = value_balances
                .iter()
                .sum::<Option<_>>()
                .ok_or(BalanceError::Overflow)?;

            Zatoshis::try_from(overall_balance)
                .map(Some)
                .map_err(|_| BalanceError::Underflow)
        })()
        .map_err(E::from)
    }

    /// Computes this transaction's digests using the provided digest strategy.
    ///
    /// [`txid::TxIdDigester`] builds the digest tree for v5 and later
    /// and is the strategy that [`Self::txid_digests`] uses; other digesters,
    /// such as `txid::BlockTxCommitmentDigester`, build digests of a subset of
    /// the transaction's data.
    ///
    /// V6 and later transactions include the Ironwood bundle digest as a separate
    /// Orchard-shaped digest with Ironwood personalization. Earlier transaction
    /// versions do not include Ironwood in their digest.
    ///
    /// Returns an error if the transaction's bundle structure is incompatible
    /// with its format, or a required retained bundle digest cannot be resolved
    /// from `provider`. This does not require authorization or check consensus
    /// validity.
    /// Pre-v7 transactions do not consult `provider`.
    pub fn digest<D: TransactionDigest<A>>(
        &self,
        digester: D,
        provider: &impl BundleDigestProvider,
    ) -> Result<D::Digest, V7DigestError> {
        digester.check_version(self.version)?;
        if self.version == TxVersion::V7 {
            self.validate_v7_structure()?;
        } else {
            if self.representation_version_mismatch(self.version)
                || !self.uninterpreted_bundles.is_empty()
            {
                return Err(V7DigestError::EffectsVersionMismatch);
            }
            self.validate_legacy_transparent_bundle(self.version)?;
        }
        let version = self.version;
        let header_digest = digester.digest_header(
            version,
            self.consensus_branch_id,
            self.lock_time(),
            self.expiry_height,
        );

        Ok(digester.combine(
            header_digest,
            digester.digest_transparent(
                self.version,
                self.transparent_bundle.as_ref(),
                self.lock_time(),
            ),
            digester.digest_sapling(version, self.sapling_bundle.as_deref())?,
            digester.digest_orchard(version, self.orchard_bundle.as_deref())?,
            digester.digest_ironwood(version, self.ironwood_bundle.as_deref())?,
            digester.digest_coinbase(version, self.coinbase_bundle.as_deref()),
            digester.digest_value_pool_deltas(version, &self.value_pool_deltas),
            digester.digest_unrecognized_bundles(&self.uninterpreted_bundles, provider)?,
        ))
    }

    /// Computes this transaction's txid digest tree under the rules of its
    /// version: [ZIP 248] for v7, [ZIP 244] for v5 and [ZIP 229] for v6.
    /// Earlier transaction identifiers commit to the complete serialized
    /// transaction instead.
    ///
    /// These are the digests that signature hashes must commit to. They are
    /// the same tree that [`txid::TxIdDigester`] produces, so for v7 they
    /// include the value pool delta and coinbase digests.
    ///
    /// [ZIP 229]: https://zips.z.cash/zip-0229
    /// [ZIP 244]: https://zips.z.cash/zip-0244
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    ///
    /// Returns the errors of [`Self::digest`]. Also returns an error if the
    /// transaction is earlier than v5.
    pub fn txid_digests(
        &self,
        provider: &impl BundleDigestProvider,
    ) -> Result<Zip244Digests<blake2b_simd::Hash>, V7DigestError> {
        self.digest(txid::TxIdDigester, provider)
    }

    /// Changes the consensus branch ID stored in this transaction for pre-v5 transactions.
    ///
    /// This can be used to fix an incorrect value passed to [`Transaction::read`]. Just
    /// like that method, this method does nothing for v5+ transactions.
    #[cfg(all(feature = "sapling", feature = "orchard"))]
    pub(crate) fn fix_consensus_branch_id(mut self, consensus_branch_id: BranchId) -> Self {
        match self.version() {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                self.consensus_branch_id = consensus_branch_id;
            }
            // All later tx versions directly commit to the consensus branch ID, so what
            // we parse is what we trust.
            _ => (),
        }
        self
    }

    /// Maps the bundles from one type to another.
    ///
    /// This shouldn't be necessary for most use cases; it is provided for handling the
    /// cross-FFI builder logic in `zcashd`.
    ///
    /// `f_orchard` and `f_ironwood` map their respective bundle slots.
    /// The target parts must permit the source's retained bundles. Mapping to
    /// an effects-only state discards retained authorizing data.
    /// Pre-v7 shielded deltas are derived again from the mapped bundles; v7 deltas
    /// are preserved and must remain consistent with the mapped bundles.
    pub fn map_bundles<B: Authorization<Sprout = A::Sprout>>(
        self,
        f_transparent: impl FnOnce(Option<TransparentBundle<A>>) -> Option<TransparentBundle<B>>,
        f_sapling: impl FnOnce(Option<SaplingBundle<A>>) -> Option<SaplingBundle<B>>,
        f_orchard: impl FnOnce(Option<OrchardBundle<A>>) -> Option<OrchardBundle<B>>,
        f_ironwood: impl FnOnce(Option<IronwoodBundle<A>>) -> Option<IronwoodBundle<B>>,
    ) -> TransactionData<B>
    where
        A::Sapling: MapSaplingTo<B::Sapling>,
        A::Transparent: MapTransparentTo<B::Transparent>,
        A::Orchard: MapOrchardTo<B::Orchard>,
        A::Ironwood: MapOrchardTo<B::Ironwood>,
    {
        let mut data = TransactionData {
            version: self.version,
            consensus_branch_id: self.consensus_branch_id,
            lock_time: self.lock_time,
            expiry_height: self.expiry_height,
            value_pool_deltas: self.value_pool_deltas,
            transparent_bundle: f_transparent(self.transparent_bundle),
            sprout_bundle: self.sprout_bundle,
            sapling_bundle: f_sapling(self.sapling_bundle.map(|b| *b)).map(Box::new),
            orchard_bundle: f_orchard(self.orchard_bundle.map(|b| *b)).map(Box::new),
            ironwood_bundle: f_ironwood(self.ironwood_bundle.map(|b| *b)).map(Box::new),
            coinbase_bundle: self.coinbase_bundle,
            uninterpreted_bundles: Self::map_retained_bundles::<B>(self.uninterpreted_bundles),
        };
        data.refresh_legacy_shielded_deltas();
        data
    }

    /// Maps the bundles from one type to another with fallible closures.
    ///
    /// This shouldn't be necessary for most use cases; it is provided for handling the
    /// transaction extraction logic in the `pczt` crate.
    ///
    /// `f_orchard` and `f_ironwood` map their respective bundle slots.
    /// The target parts must permit the source's retained bundles. Mapping to
    /// an effects-only state discards retained authorizing data.
    /// Pre-v7 shielded deltas are derived again from the mapped bundles; v7 deltas
    /// are preserved and must remain consistent with the mapped bundles.
    pub fn try_map_bundles<B: Authorization<Sprout = A::Sprout>, E>(
        self,
        f_transparent: impl FnOnce(
            Option<TransparentBundle<A>>,
        ) -> Result<Option<TransparentBundle<B>>, E>,
        f_sapling: impl FnOnce(Option<SaplingBundle<A>>) -> Result<Option<SaplingBundle<B>>, E>,
        f_orchard: impl FnOnce(Option<OrchardBundle<A>>) -> Result<Option<OrchardBundle<B>>, E>,
        f_ironwood: impl FnOnce(Option<IronwoodBundle<A>>) -> Result<Option<IronwoodBundle<B>>, E>,
    ) -> Result<TransactionData<B>, E>
    where
        A::Sapling: MapSaplingTo<B::Sapling>,
        A::Transparent: MapTransparentTo<B::Transparent>,
        A::Orchard: MapOrchardTo<B::Orchard>,
        A::Ironwood: MapOrchardTo<B::Ironwood>,
    {
        let mut data = TransactionData {
            version: self.version,
            consensus_branch_id: self.consensus_branch_id,
            lock_time: self.lock_time,
            expiry_height: self.expiry_height,
            value_pool_deltas: self.value_pool_deltas,
            transparent_bundle: f_transparent(self.transparent_bundle)?,
            sprout_bundle: self.sprout_bundle,
            sapling_bundle: f_sapling(self.sapling_bundle.map(|b| *b))?.map(Box::new),
            orchard_bundle: f_orchard(self.orchard_bundle.map(|b| *b))?.map(Box::new),
            ironwood_bundle: f_ironwood(self.ironwood_bundle.map(|b| *b))?.map(Box::new),
            coinbase_bundle: self.coinbase_bundle,
            uninterpreted_bundles: Self::map_retained_bundles::<B>(self.uninterpreted_bundles),
        };
        data.refresh_legacy_shielded_deltas();
        Ok(data)
    }

    /// Replaces the bundle-derived entries without changing explicit v7 deltas.
    fn refresh_legacy_shielded_deltas(&mut self) {
        if self.version == TxVersion::V7 {
            return;
        }
        let balances: &[(BundleType, Option<ZatBalance>)] = &[
            (
                BundleType::SAPLING,
                self.sapling_bundle().and_then(A::Sapling::value_balance),
            ),
            (
                BundleType::ORCHARD,
                self.orchard_bundle().and_then(A::Orchard::value_balance),
            ),
            (
                BundleType::IRONWOOD,
                self.ironwood_bundle().and_then(A::Ironwood::value_balance),
            ),
        ];
        self.value_pool_deltas = ValuePoolDeltas::from_entries(
            self.value_pool_deltas
                .iter()
                .filter(|(ty, _)| !balances.iter().any(|(updated, _)| updated == *ty))
                .map(|(&ty, &(variant, value))| (BundleId::new(ty, variant), value))
                .chain(balances.iter().map(|&(ty, balance)| {
                    (
                        BundleId::new(
                            ty,
                            self.value_pool_deltas
                                .bundle_variant(ty)
                                .unwrap_or(BundleVariant::DEFAULT),
                        ),
                        balance.unwrap_or(ZatBalance::zero()),
                    )
                })),
        )
        .expect("retained and derived entries have distinct bundle types");
    }

    /// Returns the Sapling value balance, zero if absent, or `None` if the
    /// encoded balance is outside the monetary range.
    pub fn sapling_value_balance(&self) -> Option<ZatBalance> {
        self.sapling_bundle()
            .map_or(Some(ZatBalance::zero()), A::Sapling::value_balance)
    }
    /// Maps authorization while preserving anchor representations.
    ///
    /// Use [`Self::map_bundles`] to change the anchor representation.
    /// Use `()` for an uninterpreted part. Mapping to an effects-only state
    /// discards retained authorizing data.
    pub fn map_authorization<B: Authorization<Sprout = A::Sprout>>(
        self,
        f_transparent: impl MapTransparentAuth<A::Transparent, B::Transparent>,
        mut f_sapling: impl MapSaplingAuth<A::Sapling, B::Sapling>,
        mut f_orchard: impl MapOrchardAuth<A::Orchard, B::Orchard>,
        mut f_ironwood: impl MapOrchardAuth<A::Ironwood, B::Ironwood>,
    ) -> TransactionData<B>
    where
        A::Sapling: MapSaplingTo<B::Sapling>,
        A::Transparent: MapTransparentTo<B::Transparent>,
        A::Orchard: MapOrchardTo<B::Orchard>,
        A::Ironwood: MapOrchardTo<B::Ironwood>,
    {
        TransactionData {
            version: self.version,
            consensus_branch_id: self.consensus_branch_id,
            lock_time: self.lock_time,
            expiry_height: self.expiry_height,
            value_pool_deltas: self.value_pool_deltas,
            transparent_bundle: self.transparent_bundle.map(|b| f_transparent.map_bundle(b)),
            sprout_bundle: self.sprout_bundle,
            sapling_bundle: self
                .sapling_bundle
                .map(|b| Box::new(f_sapling.map_bundle(*b))),
            orchard_bundle: self
                .orchard_bundle
                .map(|b| Box::new(f_orchard.map_bundle(*b))),
            ironwood_bundle: self
                .ironwood_bundle
                .map(|b| Box::new(f_ironwood.map_bundle(*b))),
            coinbase_bundle: self.coinbase_bundle,
            uninterpreted_bundles: Self::map_retained_bundles::<B>(self.uninterpreted_bundles),
        }
    }
}

impl<S: EffectsSaplingPart, O: EffectsOrchardPart, I: EffectsOrchardPart, T: ProjectTransparent>
    TransactionData<EffectsOnly<S, O, I, T>>
{
    /// Projects version 7 wire data into typed transaction effects.
    ///
    /// All supplied authorization data is discarded, including anchors and opaque
    /// entries. Unsupported variants, unknown types, and unselected effects
    /// retain their exact identifiers and payloads. Keep [`TransactionBytes`] for
    /// lossless retention. No transaction-local consensus validation is performed.
    /// Use [`Transaction::from_effects`] to cache the projected transaction's identifier.
    ///
    /// The encoded branch ID is used; `consensus_branch_id` is reserved for
    /// formats that do not encode one. Transparent previous outputs are not in
    /// the transaction encoding; supply them to
    /// [`sighash::PrecomputedSighashData::new_zip244_with_context`]
    /// before computing signature hashes for a transaction with transparent inputs.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-v7 encoding, an unknown encoded branch ID,
    /// amounts outside the typed monetary range, or invalid supported effecting
    /// fields. Neither anchors, proofs, nor signatures are required or interpreted.
    pub fn from_effects_bytes(
        bytes: TransactionBytes,
        _consensus_branch_id: BranchId,
    ) -> io::Result<Self> {
        let lock_time = bytes.lock_time();
        let expiry_height = bytes.expiry_height();
        let branch_id = bytes.try_consensus_branch_id()?;
        let TransactionBodyBytes::V7(body) = bytes.into_body() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "effects projection requires version 7",
            ));
        };
        let branch_id = branch_id.expect("version 7 encodes a consensus branch ID");
        let value_pool_deltas = body.to_value_pool_deltas()?;
        let mut transparent_bundle = None;
        let mut coinbase_bundle = None;
        let mut sapling_bundle = None;
        let (mut orchard_bundle, mut ironwood_bundle) = (None, None);
        let mut uninterpreted = BTreeMap::new();
        for effects in body.into_effect_bundles() {
            let bundle_type = effects.bundle_type();
            match effects {
                V7EffectBundleBytes::Transparent(effects) if T::INTERPRET => {
                    transparent_bundle = T::from_effects(effects)?;
                }
                V7EffectBundleBytes::Coinbase(effects) => {
                    coinbase_bundle = Some(effects.to_coinbase_bundle()?);
                }
                V7EffectBundleBytes::Sapling(effects) if S::INTERPRET => {
                    sapling_bundle = Some(S::project(
                        &effects,
                        value_pool_deltas
                            .value_delta(BundleType::SAPLING)
                            .unwrap_or(ZatBalance::zero()),
                    )?);
                }
                V7EffectBundleBytes::Orchard(effects) if O::INTERPRET => {
                    orchard_bundle = Some(O::project(
                        &effects,
                        value_pool_deltas
                            .value_delta(BundleType::ORCHARD)
                            .unwrap_or(ZatBalance::zero()),
                        false,
                    )?);
                }
                V7EffectBundleBytes::Ironwood(effects) if I::INTERPRET => {
                    ironwood_bundle = Some(I::project(
                        &effects,
                        value_pool_deltas
                            .value_delta(BundleType::IRONWOOD)
                            .unwrap_or(ZatBalance::zero()),
                        true,
                    )?);
                }
                effects => {
                    uninterpreted.insert(
                        bundle_type,
                        uninterpreted::Bundle::from_parts(effects, None)?,
                    );
                }
            }
        }
        Self::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            branch_id,
            lock_time,
            expiry_height,
            value_pool_deltas,
            transparent_bundle,
            None,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
            coinbase_bundle,
            uninterpreted,
        )
    }
}

impl<
    S: AuthorizedSaplingPart,
    O: AuthorizedOrchardPart,
    I: AuthorizedOrchardPart,
    J: CompleteSprout,
    T: CompleteTransparent,
> TransactionData<Authorized<S, O, I, J, T>>
{
    /// Discards authorization from a version 5 or later transaction.
    ///
    /// Retains all effects, value pool deltas, and uninterpreted effecting entries.
    /// All proofs, signatures, and uninterpreted authorizing entries are discarded.
    /// Version 5 effecting anchors are retained; version 6 and later authorizing
    /// anchors are discarded. No transaction-local consensus validation is performed.
    ///
    /// # Errors
    ///
    /// Returns [`EffectsTransactionError::UnsupportedVersion`] before version 5,
    /// or [`EffectsTransactionError::InconsistentData`] for bundle types or value
    /// balances inconsistent with the transaction format.
    pub fn into_effects(
        self,
    ) -> Result<TransactionData<ProjectedEffects<S, O, I, T>>, EffectsTransactionError> {
        if matches!(
            self.version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            return Err(EffectsTransactionError::UnsupportedVersion(self.version));
        }
        self.validate_effects_version_consistency(self.version)
            .map_err(EffectsTransactionError::InconsistentData)?;
        let retain_anchors = self.version == TxVersion::V5;

        Ok(TransactionData {
            version: self.version,
            consensus_branch_id: self.consensus_branch_id,
            lock_time: self.lock_time,
            expiry_height: self.expiry_height,
            value_pool_deltas: self.value_pool_deltas,
            transparent_bundle: self.transparent_bundle.map(T::into_effects),
            sprout_bundle: None,
            sapling_bundle: self
                .sapling_bundle
                .map(|bundle| S::into_effects(*bundle, retain_anchors).map(Box::new))
                .transpose()
                .map_err(EffectsTransactionError::InconsistentData)?,
            orchard_bundle: self
                .orchard_bundle
                .map(|bundle| Box::new(O::into_effects(*bundle, retain_anchors))),
            ironwood_bundle: self
                .ironwood_bundle
                .map(|bundle| Box::new(I::into_effects(*bundle, retain_anchors))),
            coinbase_bundle: self.coinbase_bundle,
            uninterpreted_bundles: self
                .uninterpreted_bundles
                .into_iter()
                .map(|(key, bundle)| (key, bundle.into_effects()))
                .collect(),
        })
    }

    /// Rejects retained byte entries that typed serialization cannot interpret.
    fn reject_unrecognized_bundles(&self) -> io::Result<()> {
        if !self.uninterpreted_bundles.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "retained bundles cannot be frozen or serialized as typed transactions",
            ));
        }
        Ok(())
    }

    /// Checks the format constraints required for complete serialization.
    ///
    /// Height-dependent availability requires `check_v7_contextual_rules`.
    fn validate_version_consistency(&self, body_version: TxVersion) -> io::Result<()> {
        self.validate_effects_version_consistency(body_version)?;
        if body_version != TxVersion::V7 && self.representation_version_mismatch(body_version) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bundle representation does not match the transaction format",
            ));
        }
        Ok(())
    }
}

impl<A: Authorization> TransactionData<A> {
    /// Checks that the version-dependent fields this data carries can be
    /// represented by `body_version`.
    ///
    /// A coinbase bundle requires version 7. A value pool delta entry is only
    /// accepted for a pre-v7 format when it is the default variant of the
    /// Sapling, Orchard, or Ironwood bundle, that protocol is supported by
    /// `body_version`, the corresponding typed bundle is present, and the delta
    /// equals the bundle's value balance. Entries for transparent, fee,
    /// coinbase, ZIP 233, and unknown bundle types are rejected, as are
    /// non-default variants, absent bundles, and mismatched values. Absence of a
    /// derivable entry remains valid for pre-v7 formats. V5 and V6 require
    /// Orchard-family bundles to match the slot and encoded consensus branch.
    /// For version 7, each typed bundle requires the default delta variant,
    /// and each present shielded bundle's balance must equal its map entry,
    /// with an absent entry interpreted as zero.
    ///
    /// `body_version` is the format being written, which the `write_v*` methods
    /// select independently of the stored version header.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if the effects cannot be
    /// represented by `body_version`. Does not check activation or authorization.
    fn validate_effects_version_consistency(&self, body_version: TxVersion) -> io::Result<()> {
        if body_version == TxVersion::V7 {
            return self.validate_v7_structure().map_err(structure_io_error);
        }
        self.validate_legacy_transparent_bundle(body_version)
            .map_err(structure_io_error)?;
        if !Self::permits_retained_authorization(&self.uninterpreted_bundles) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an effects-only transaction cannot retain authorizing entries",
            ));
        }
        if let Some(key) = Self::disallowed_retained_bundle(&self.uninterpreted_bundles) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                alloc::format!("{}", V7DigestError::RetainedBundleNotPermitted { key }),
            ));
        }
        let unsupported_bundle = self.sprout_bundle.is_some() && !body_version.has_sprout();
        let unsupported_bundle =
            unsupported_bundle || (self.sapling_bundle.is_some() && !body_version.has_sapling());
        let unsupported_bundle = unsupported_bundle
            || (self.orchard_bundle.is_some() && !body_version.has_orchard())
            || (self.ironwood_bundle.is_some() && !body_version.has_ironwood());
        if unsupported_bundle {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a bundle is not supported by the transaction body version",
            ));
        }

        if self.legacy_orchard_slot_mismatch(body_version) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Orchard or Ironwood bundle version does not match its slot and consensus branch",
            ));
        }
        if self.coinbase_bundle.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a coinbase bundle requires the version 7 transaction format",
            ));
        }

        for (&bundle_type, &(bundle_variant, value)) in self.value_pool_deltas.iter() {
            if bundle_variant != BundleVariant::DEFAULT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a legacy transaction format only supports the default bundle variant",
                ));
            }
            let supported = match bundle_type {
                BundleType::SAPLING => body_version.has_sapling(),
                BundleType::ORCHARD => body_version.has_orchard(),
                BundleType::IRONWOOD => body_version.has_ironwood(),
                _ => false,
            };
            if !supported {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    alloc::format!(
                        "a value pool delta for bundleType {} cannot be represented by a legacy transaction format",
                        bundle_type.to_u64()
                    ),
                ));
            }
            let expected: Option<ZatBalance> = match bundle_type {
                BundleType::SAPLING => self.sapling_bundle().and_then(A::Sapling::value_balance),
                BundleType::ORCHARD => self.orchard_bundle().and_then(A::Orchard::value_balance),
                BundleType::IRONWOOD => self.ironwood_bundle().and_then(A::Ironwood::value_balance),
                _ => None,
            };
            match expected {
                Some(expected) if expected == value => {}
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        alloc::format!(
                            "value pool delta for bundleType {} differs from its bundle's value balance",
                            bundle_type.to_u64()
                        ),
                    ));
                }
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        alloc::format!(
                            "value pool delta for bundleType {} has no corresponding interpreted bundle",
                            bundle_type.to_u64()
                        ),
                    ));
                }
            }
        }

        Ok(())
    }
}

impl<
    S: AuthorizedSaplingPart,
    O: AuthorizedOrchardPart,
    I: AuthorizedOrchardPart,
    J: CompleteSprout,
    T: CompleteTransparent,
> TransactionData<Authorized<S, O, I, J, T>>
{
    /// Builds the version 7 (ZIP 248) body of this transaction.
    ///
    /// ZIP 248 omits an empty effecting bundle, but the typed representation
    /// can hold one, so each present bundle must be non-empty. Bundle slots
    /// also fix their bundle version.
    ///
    /// # Errors
    ///
    /// Returns an error if the parts' codecs or the byte layer reject a bundle.
    /// Callers check the transaction structure before assembling its body.
    fn v7_body(&self) -> io::Result<V7TransactionBodyBytes> {
        let value_pool_deltas = self.value_pool_deltas.to_wire_entries();
        let mut effect_bundles = Vec::new();
        let mut auth_bundles = Vec::new();
        if let Some(bundle) = &self.transparent_bundle {
            let bundle = T::v7_bytes(bundle, self.lock_time())?;
            let (effects, auth) = (bundle.effects().clone(), bundle.auth().cloned());
            effect_bundles.push(V7EffectBundleBytes::Transparent(effects));
            if let Some(auth) = auth {
                auth_bundles.push(V7AuthBundleBytes::Transparent(auth));
            }
        }
        if let Some(bundle) = self.coinbase_bundle.as_deref() {
            effect_bundles.push(V7EffectBundleBytes::Coinbase(CoinbaseBundleBytes::from(
                bundle,
            )));
        }
        if let Some(bundle) = self.sapling_bundle() {
            let (effects, auth) = S::write_v7(bundle)?;
            effect_bundles.push(V7EffectBundleBytes::Sapling(effects));
            auth_bundles.extend(auth.map(V7AuthBundleBytes::Sapling));
        }
        if let Some(bundle) = self.orchard_bundle() {
            let (effects, auth) = O::write_v7(bundle)?;
            effect_bundles.push(V7EffectBundleBytes::Orchard(effects));
            auth_bundles.extend(auth.map(V7AuthBundleBytes::Orchard));
        }
        if let Some(bundle) = self.ironwood_bundle() {
            let (effects, auth) = I::write_v7(bundle)?;
            effect_bundles.push(V7EffectBundleBytes::Ironwood(effects));
            auth_bundles.extend(auth.map(V7AuthBundleBytes::Ironwood));
        }
        for bundle in self.uninterpreted_bundles.values() {
            effect_bundles.push(bundle.effects().clone());
            auth_bundles.extend(bundle.auth().cloned());
        }
        effect_bundles.sort_unstable_by_key(V7EffectBundleBytes::bundle_type);
        auth_bundles.sort_unstable_by_key(V7AuthBundleBytes::bundle_type);
        V7TransactionBodyBytes::from_parts(value_pool_deltas, effect_bundles, auth_bundles)
    }

    /// Constructs an authorized transaction and computes its transaction ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be serialized, or if its
    /// fields cannot be represented by its version: a nonzero ZIP 233 amount
    /// under a pre-V7 format, a bundle unsupported by the body version, or a value pool delta
    /// entry that a pre-v7 format cannot derive from its bundles. For v7, each
    /// present shielded bundle's balance must equal its map entry (absent means
    /// zero), the consensus branch ID must be nonzero, and empty effecting
    /// bundles must be omitted.
    /// Uninterpreted effects or authorization outside the selected part slots
    /// are rejected. Use [`Self::to_transaction_bytes`] to serialize them.
    /// This does not check network activation or other contextual consensus
    /// rules; `check_v7_contextual_rules` requires an inclusion height.
    #[allow(clippy::type_complexity)]
    pub fn freeze(self) -> io::Result<Transaction<Authorized<S, O, I, J, T>>> {
        self.reject_unrecognized_bundles()?;
        self.validate_version_consistency(self.version)?;
        if self.version == TxVersion::V7 {
            self.v7_body()?;
        }

        let tx = Transaction::from_data(self)?;
        if matches!(tx.version, TxVersion::V5 | TxVersion::V6) {
            // The complete codecs can reject a bundle with digestible effects.
            // Run the streaming encoders without keeping the bytes.
            tx.write_v5_or_v6(DiscardTransactionBytes, tx.version)?;
        }
        Ok(tx)
    }
}

/// A sink for checking fallible encoders without retaining the transaction.
struct DiscardTransactionBytes;

impl Write for DiscardTransactionBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Checks that each occupied typed slot uses its default variant.
fn validate_typed_delta_variants(
    typed_slots: &[(BundleType, bool)],
    value_pool_deltas: &ValuePoolDeltas,
) -> Result<(), V7DigestError> {
    if let Some(&(slot, _)) = typed_slots.iter().find(|&&(slot, present)| {
        present
            && value_pool_deltas
                .bundle_variant(slot)
                .is_some_and(|variant| variant != BundleVariant::DEFAULT)
    }) {
        return Err(V7DigestError::MismatchedValuePoolDeltaVariant {
            key: BundleId::new(slot, BundleVariant::DEFAULT),
        });
    }
    Ok(())
}

fn structure_io_error(error: V7DigestError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, alloc::format!("{error}"))
}

/// Finds retained entries that collide with occupied typed bundle slots.
fn v7_retained_bundle_collision(
    typed_slots: &[(BundleType, bool)],
    bundles: &BTreeMap<BundleType, uninterpreted::Bundle>,
) -> Option<zip248::BundleId> {
    for &(bundle_type, present) in typed_slots {
        if present && let Some(bundle) = bundles.get(&bundle_type) {
            return Some(bundle.id());
        }
    }
    None
}

/// Borrows an effecting entry or removes it from an owned conversion source.
fn v7_effect_for_conversion<'a>(
    body: &mut Cow<'a, V7TransactionBodyBytes>,
    bundle_type: BundleType,
) -> Option<Cow<'a, V7EffectBundleBytes>> {
    match body {
        Cow::Borrowed(body) => (*body).effect_bundle(bundle_type).map(Cow::Borrowed),
        Cow::Owned(body) => body.take_effect_bundle(bundle_type).map(Cow::Owned),
    }
}

/// Borrows an authorizing entry or removes it from an owned conversion source.
fn v7_auth_for_conversion<'a>(
    body: &mut Cow<'a, V7TransactionBodyBytes>,
    bundle_type: BundleType,
) -> Option<Cow<'a, V7AuthBundleBytes>> {
    match body {
        Cow::Borrowed(body) => (*body).auth_bundle(bundle_type).map(Cow::Borrowed),
        Cow::Owned(body) => body.take_auth_bundle(bundle_type).map(Cow::Owned),
    }
}

/// Retains uninterpreted effect/auth pairs without shifting the remaining entries.
fn v7_retained_for_conversion(
    body: Cow<'_, V7TransactionBodyBytes>,
    interpret_sapling: bool,
    interpret_orchard: bool,
    interpret_ironwood: bool,
    interpret_transparent: bool,
) -> io::Result<BTreeMap<BundleType, uninterpreted::Bundle>> {
    let is_retained = |effects: &V7EffectBundleBytes| match effects {
        V7EffectBundleBytes::Opaque(_) => true,
        V7EffectBundleBytes::Sapling(_) => !interpret_sapling,
        V7EffectBundleBytes::Orchard(_) => !interpret_orchard,
        V7EffectBundleBytes::Ironwood(_) => !interpret_ironwood,
        V7EffectBundleBytes::Transparent(_) => !interpret_transparent,
        _ => false,
    };
    let mut bundles = BTreeMap::new();
    match body {
        Cow::Borrowed(body) => {
            for effects in body.effect_bundles().iter().filter(|b| is_retained(b)) {
                let bundle_type = effects.bundle_type();
                bundles.insert(
                    bundle_type,
                    uninterpreted::Bundle::from_parts(
                        effects.clone(),
                        body.auth_bundle(bundle_type).cloned(),
                    )?,
                );
            }
        }
        Cow::Owned(body) => {
            let (effects, auth) = body.into_bundles();
            let mut auth = auth.into_iter().peekable();
            for effects in effects {
                let bundle_type = effects.bundle_type();
                let auth = auth.next_if(|auth| auth.bundle_type() == bundle_type);
                if is_retained(&effects) {
                    bundles.insert(
                        bundle_type,
                        uninterpreted::Bundle::from_parts(effects, auth)?,
                    );
                }
            }
        }
    }
    Ok(bundles)
}

impl<
    S: AuthorizedSaplingPart,
    O: AuthorizedOrchardPart,
    I: AuthorizedOrchardPart,
    J: CompleteSprout,
    T: CompleteTransparent,
> Transaction<Authorized<S, O, I, J, T>>
{
    /// Discards authorization while preserving the cached identifier.
    ///
    /// Uses [`TransactionData::into_effects`] without recomputing the identifier
    /// or requesting uninterpreted bundle digests.
    ///
    /// # Errors
    ///
    /// Returns the errors documented by [`TransactionData::into_effects`].
    pub fn into_effects(
        self,
    ) -> Result<Transaction<ProjectedEffects<S, O, I, T>>, EffectsTransactionError> {
        Ok(Transaction {
            txid: self.txid,
            data: self.data.into_effects()?,
        })
    }

    fn from_data(data: TransactionData<Authorized<S, O, I, J, T>>) -> io::Result<Self> {
        match data.version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => Self::from_data_v4(data),
            TxVersion::V5 | TxVersion::V6 => Self::from_data_v5_or_v6(data),
            // v7 is the ZIP 248 extensible format, not v6's flat layout.
            TxVersion::V7 => Self::from_data_v7(data, &()),
        }
    }

    fn from_data_v4(data: TransactionData<Authorized<S, O, I, J, T>>) -> io::Result<Self> {
        let mut tx = Transaction {
            txid: TxId::from_bytes([0; 32]),
            data,
        };
        let mut writer = HashWriter::default();
        tx.write(&mut writer)?;
        tx.txid = TxId::from_bytes(writer.into_hash().into());
        Ok(tx)
    }

    fn from_data_v5_or_v6(data: TransactionData<Authorized<S, O, I, J, T>>) -> io::Result<Self> {
        let digests = data.txid_digests(&()).map_err(|error| {
            io::Error::new(io::ErrorKind::InvalidData, alloc::format!("{error}"))
        })?;
        let txid = to_txid(data.version, data.consensus_branch_id, &digests).expect("is v5 or v6");
        Ok(Transaction { txid, data })
    }

    fn from_data_v7(
        data: TransactionData<Authorized<S, O, I, J, T>>,
        provider: &impl BundleDigestProvider,
    ) -> io::Result<Self> {
        assert_eq!(data.version, TxVersion::V7);
        let txid = to_txid(
            data.version,
            data.consensus_branch_id,
            &data.digest(TxIdDigester, provider).map_err(|error| {
                io::Error::new(io::ErrorKind::InvalidData, alloc::format!("{error}"))
            })?,
        )
        .expect("is v7 tx");

        Ok(Transaction { txid, data })
    }

    /// Reads a transaction from its wire encoding.
    ///
    /// Interprets the selected bundles and computes the transaction identifier without
    /// transaction-local consensus validation.
    ///
    /// Returns an error if parsing, typed conversion, or version consistency checks fail, or
    /// if a retained effecting bundle needs an externally supplied digest.
    /// Unsupported V7 effecting identifiers are rejected before their payloads are read.
    /// See [`TransactionData::from_bytes`] for typed conversion requirements.
    pub fn read<R: Read>(reader: R, consensus_branch_id: BranchId) -> io::Result<Self> {
        Self::read_with_effects_check(reader, consensus_branch_id, &(), |key| {
            if bytes::has_recognized_effect_codec(key.bundle_type(), key.bundle_variant()) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    alloc::format!("{}", V7DigestError::MissingEffectsDigest { key }),
                ))
            }
        })
    }

    /// Reads a transaction, resolving retained bundle digests with `provider`.
    ///
    /// The provider is trusted as described by [`BundleDigestProvider`]. This
    /// does not perform transaction-local consensus validation. Retained bundles
    /// prevent typed serialization but remain available for inspection.
    ///
    /// # Errors
    ///
    /// Returns an error if parsing, typed conversion, or version consistency checks fail, or
    /// if a required effecting digest is unavailable.
    /// See [`TransactionData::from_bytes`] for typed conversion requirements.
    pub fn read_with_bundle_digests<R: Read>(
        reader: R,
        consensus_branch_id: BranchId,
        provider: &impl BundleDigestProvider,
    ) -> io::Result<Self> {
        Self::read_with_effects_check(reader, consensus_branch_id, provider, |_| Ok(()))
    }

    fn read_with_effects_check<R: Read>(
        reader: R,
        consensus_branch_id: BranchId,
        provider: &impl BundleDigestProvider,
        check_effect: impl Fn(BundleId) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut reader = HashReader::new(reader);
        let version = TxVersion::read(&mut reader)?;
        let (bytes, legacy_hash) = match version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                let bytes = TransactionBytes::read_after_version(&mut reader, version)?;
                (bytes, reader.into_hash().into())
            }
            _ => (
                TransactionBytes::read_after_version_with_effects_check(
                    reader.into_base_reader(),
                    version,
                    check_effect,
                )?,
                [0; 32],
            ),
        };
        let data = TransactionData::from_bytes(bytes, consensus_branch_id)?;
        match version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                let tx = Self::from_data_v4(data)?;
                if tx.txid != TxId::from_bytes(legacy_hash) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "selected parts did not preserve the legacy transaction encoding",
                    ));
                }
                Ok(tx)
            }
            TxVersion::V7 => Self::from_data_v7(data, provider),
            _ => Self::from_data(data),
        }
    }
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl AllTransaction {
    /// Reads a version 7 transaction and checks its transaction-local rules.
    ///
    /// Parses with [`TransactionBytes::read`] and applies
    /// [`TransactionBytes::validate_v7`]. That method documents the enforced
    /// [ZIP 248] rules and the block- and UTXO-context checks left to the consumer.
    /// Network availability requires [`Self::read_and_validate_v7_at`].
    ///
    /// # Errors
    ///
    /// Returns [`V7ValidationError::InvalidEncoding`] if the bytes are not a
    /// well-formed transaction, [`V7ValidationError::NotV7`] if the encoding is
    /// not version 7, and the other [`V7ValidationError`] variants for the
    /// rules listed above.
    ///
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    #[cfg(all(feature = "sapling", feature = "orchard"))]
    pub fn read_and_validate_v7<R: Read>(reader: R) -> Result<Self, V7ValidationError> {
        let bytes =
            TransactionBytes::read(reader).map_err(|error| V7ValidationError::InvalidEncoding {
                message: alloc::format!("{error}"),
            })?;
        bytes.validate_v7()
    }

    /// Parses and validates a V7 transaction for a containing or target block.
    ///
    /// Applies [`TransactionBytes::validate_v7_at`], including network activation
    /// and consensus-branch checks at `height`. The expiry height is not used as
    /// the inclusion height.
    ///
    /// Returns [`V7ValidationError::InvalidEncoding`] for malformed wire data and
    /// the errors of [`TransactionBytes::validate_v7_at`].
    #[cfg(all(feature = "sapling", feature = "orchard"))]
    pub fn read_and_validate_v7_at<R: Read, P: zcash_protocol::consensus::Parameters>(
        reader: R,
        params: &P,
        height: BlockHeight,
    ) -> Result<Self, V7ValidationError> {
        let bytes =
            TransactionBytes::read(reader).map_err(|error| V7ValidationError::InvalidEncoding {
                message: alloc::format!("{error}"),
            })?;
        bytes.validate_v7_at(params, height)
    }

    /// Interprets an already-validated version 7 body and computes its identifier.
    #[cfg(all(feature = "sapling", feature = "orchard"))]
    fn from_v7_body_ref(
        body: &V7TransactionBodyBytes,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
    ) -> io::Result<Self> {
        Self::from_data_v7(
            TransactionData::from_v7_body(
                Cow::Borrowed(body),
                consensus_branch_id,
                lock_time,
                expiry_height,
            )?,
            &(),
        )
    }
}

impl<
    S: AuthorizedSaplingPart,
    O: AuthorizedOrchardPart,
    I: AuthorizedOrchardPart,
    J: CompleteSprout,
    T: CompleteTransparent,
> TransactionData<Authorized<S, O, I, J, T>>
{
    /// Interprets byte-layer data without computing an identifier or freezing it.
    ///
    /// Unsupported v7 payloads, including unselected protocol entries,
    /// are retained as bytes. No transaction-local consensus validation is performed.
    /// The supplied branch ID is used only for pre-v5 transactions.
    ///
    /// # Errors
    ///
    /// Returns an error for an unrecognized encoded branch ID, values outside
    /// the typed monetary range, or malformed supported bundle payloads.
    /// Variant-0 coinbase effects with authorizing data cannot be represented
    /// as an authorized typed bundle; use [`TransactionBytes`] to inspect them.
    pub fn from_bytes(bytes: TransactionBytes, consensus_branch_id: BranchId) -> io::Result<Self> {
        let version = bytes.version();
        let lock_time = bytes.lock_time();
        let expiry_height = bytes.expiry_height();
        // Versions 5 and later encode `nConsensusBranchId` as a raw `uint32`;
        // interpreting it as a typed branch ID is a conversion-time check, not
        // a parsing requirement.
        let wire_branch_id = bytes.try_consensus_branch_id()?;

        match bytes.into_body() {
            TransactionBodyBytes::Legacy(body) => {
                let (transparent, sapling, sprout, binding_sig) = body.into_parts();
                let transparent_bundle = T::read_legacy(transparent)?;
                let sprout_bundle = J::read_legacy(sprout)?;
                let sapling_bundle = S::read_v4(sapling, binding_sig)?;

                Ok(Self::from_parts(
                    version,
                    consensus_branch_id,
                    lock_time,
                    expiry_height,
                    transparent_bundle,
                    sprout_bundle,
                    sapling_bundle,
                    None,
                ))
            }
            TransactionBodyBytes::V5(body) => {
                let consensus_branch_id = wire_branch_id.expect("v5 encodes a consensus branch ID");
                let (transparent, sapling, orchard) = body.into_parts();
                let transparent_bundle = T::read_legacy(transparent)?;
                let sapling_bundle = S::read_v5(sapling)?;
                let orchard_bundle = O::read_v5(orchard, consensus_branch_id, false)?;

                Ok(Self::from_parts(
                    version,
                    consensus_branch_id,
                    lock_time,
                    expiry_height,
                    transparent_bundle,
                    None,
                    sapling_bundle,
                    orchard_bundle,
                ))
            }
            TransactionBodyBytes::V6(body) => {
                let consensus_branch_id = wire_branch_id.expect("v6 encodes a consensus branch ID");
                let (transparent, sapling, orchard, ironwood) = body.into_parts();
                let transparent_bundle = T::read_legacy(transparent)?;
                let sapling_bundle = S::read_v5(sapling)?;
                let orchard_bundle = O::read_v5(orchard, consensus_branch_id, false)?;
                let ironwood_bundle = I::read_v5(ironwood, consensus_branch_id, true)?;

                Ok(Self::from_parts_v6(
                    consensus_branch_id,
                    lock_time,
                    expiry_height,
                    transparent_bundle,
                    sapling_bundle,
                    orchard_bundle,
                    ironwood_bundle,
                ))
            }
            TransactionBodyBytes::V7(body) => {
                let consensus_branch_id = wire_branch_id.expect("v7 encodes a consensus branch ID");
                Self::from_v7_body(
                    Cow::Owned(body),
                    consensus_branch_id,
                    lock_time,
                    expiry_height,
                )
            }
        }
    }

    /// Interprets a v7 body, moving owned scripts and proof buffers into typed bundles.
    fn from_v7_body(
        mut body: Cow<'_, V7TransactionBodyBytes>,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
    ) -> io::Result<Self> {
        if body.coinbase().is_some() && body.auth_bundle(BundleType::COINBASE).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "variant-0 coinbase bundle cannot have typed authorizing data",
            ));
        }

        let value_pool_deltas = body.to_value_pool_deltas()?;
        let transparent_bundle = (T::INTERPRET && body.transparent().is_some())
            .then(|| v7_effect_for_conversion(&mut body, BundleType::TRANSPARENT))
            .flatten()
            .map(|effects| {
                let effects = match effects {
                    Cow::Borrowed(V7EffectBundleBytes::Transparent(effects)) => effects.clone(),
                    Cow::Owned(V7EffectBundleBytes::Transparent(effects)) => effects,
                    _ => unreachable!("only interpreted transparent effects are converted"),
                };
                let auth =
                    v7_auth_for_conversion(&mut body, BundleType::TRANSPARENT).map(
                        |auth| match auth {
                            Cow::Borrowed(V7AuthBundleBytes::Transparent(auth)) => auth.clone(),
                            Cow::Owned(V7AuthBundleBytes::Transparent(auth)) => auth,
                            _ => unreachable!(
                                "only interpreted transparent authorizing data is converted"
                            ),
                        },
                    );
                T::read_v7(TransparentBundleBytes::from_parts(effects, auth)?)
            })
            .transpose()?
            .flatten();
        let coinbase_bundle = body
            .coinbase()
            .map(CoinbaseBundleBytes::to_coinbase_bundle)
            .transpose()?;
        let sapling_bundle = (S::INTERPRET && body.sapling().is_some())
            .then(|| v7_effect_for_conversion(&mut body, BundleType::SAPLING))
            .flatten()
            .map(|effects| {
                let V7EffectBundleBytes::Sapling(effects) = effects.as_ref() else {
                    unreachable!("only interpreted Sapling effects are converted");
                };
                let auth = v7_auth_for_conversion(&mut body, BundleType::SAPLING);
                let auth = auth.as_deref().map(|auth| match auth {
                    V7AuthBundleBytes::Sapling(auth) => auth,
                    _ => unreachable!("only recognized Sapling authorizing data is converted"),
                });
                S::read_v7(
                    effects,
                    auth,
                    value_pool_deltas
                        .value_delta(BundleType::SAPLING)
                        .unwrap_or(ZatBalance::zero()),
                )
            })
            .transpose()?;
        let orchard_bundle = (O::INTERPRET && body.orchard().is_some())
            .then(|| v7_effect_for_conversion(&mut body, BundleType::ORCHARD))
            .flatten()
            .map(|effects| {
                let V7EffectBundleBytes::Orchard(effects) = effects.as_ref() else {
                    unreachable!("only interpreted Orchard effects are converted");
                };
                let auth = v7_auth_for_conversion(&mut body, BundleType::ORCHARD);
                let value_balance = value_pool_deltas
                    .value_delta(BundleType::ORCHARD)
                    .unwrap_or(ZatBalance::zero());
                let auth = auth.map(|auth| match auth {
                    Cow::Borrowed(V7AuthBundleBytes::Orchard(auth)) => Cow::Borrowed(auth),
                    Cow::Owned(V7AuthBundleBytes::Orchard(auth)) => Cow::Owned(auth),
                    _ => unreachable!("only interpreted Orchard authorizing data is converted"),
                });
                O::read_v7(effects, auth, value_balance, consensus_branch_id, false)
            })
            .transpose()?;
        let ironwood_bundle = (I::INTERPRET && body.ironwood().is_some())
            .then(|| v7_effect_for_conversion(&mut body, BundleType::IRONWOOD))
            .flatten()
            .map(|effects| {
                let V7EffectBundleBytes::Ironwood(effects) = effects.as_ref() else {
                    unreachable!("only interpreted Ironwood effects are converted");
                };
                let auth = v7_auth_for_conversion(&mut body, BundleType::IRONWOOD);
                let value_balance = value_pool_deltas
                    .value_delta(BundleType::IRONWOOD)
                    .unwrap_or(ZatBalance::zero());
                let auth = auth.map(|auth| match auth {
                    Cow::Borrowed(V7AuthBundleBytes::Ironwood(auth)) => Cow::Borrowed(auth),
                    Cow::Owned(V7AuthBundleBytes::Ironwood(auth)) => Cow::Owned(auth),
                    _ => unreachable!("only interpreted Ironwood authorizing data is converted"),
                });
                I::read_v7(effects, auth, value_balance, consensus_branch_id, true)
            })
            .transpose()?;

        Self::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            consensus_branch_id,
            lock_time,
            expiry_height,
            value_pool_deltas,
            transparent_bundle,
            None,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
            coinbase_bundle,
            v7_retained_for_conversion(
                body,
                S::INTERPRET,
                O::INTERPRET,
                I::INTERPRET,
                T::INTERPRET,
            )?,
        )
    }
}

impl<
    S: AuthorizedSaplingPart,
    O: AuthorizedOrchardPart,
    I: AuthorizedOrchardPart,
    J: CompleteSprout,
    T: CompleteTransparent,
> TransactionData<Authorized<S, O, I, J, T>>
{
    /// Assembles the canonical byte-layer transaction, including retained entries.
    ///
    /// This does not require a digest provider or establish consensus validity.
    ///
    /// # Errors
    ///
    /// Returns an error if the selected parts, retained entries, or header
    /// cannot be encoded together in the selected transaction format.
    pub fn to_transaction_bytes(&self) -> io::Result<TransactionBytes> {
        let wire = self.to_bytes(self.version)?;
        if self.version == TxVersion::V7 {
            Ok(wire)
        } else {
            TransactionBytes::from_parts(
                wire.version(),
                wire.raw_consensus_branch_id(),
                wire.lock_time(),
                wire.expiry_height(),
                wire.into_body(),
            )
        }
    }

    /// Reinterprets all selected parts through their canonical wire fields.
    ///
    /// In particular, conversion to a rejecting part fails if the transaction
    /// contains a bundle or retained entry that the target does not permit.
    /// Conversion does not compute an identifier or establish consensus validity.
    ///
    /// # Errors
    ///
    /// Returns any error produced while assembling or interpreting the byte-layer transaction.
    #[allow(clippy::type_complexity)]
    pub fn try_reinterpret<S2, O2, I2, J2, T2>(
        &self,
    ) -> io::Result<TransactionData<Authorized<S2, O2, I2, J2, T2>>>
    where
        S2: AuthorizedSaplingPart,
        O2: AuthorizedOrchardPart,
        I2: AuthorizedOrchardPart,
        J2: CompleteSprout,
        T2: CompleteTransparent,
    {
        TransactionData::from_bytes(self.to_transaction_bytes()?, self.consensus_branch_id)
    }

    /// Converts this authorized data to its canonical wire representation.
    ///
    /// `body_version` selects the format of the body independently of the
    /// version header, as required by the version-specific `write_v*` methods.
    fn to_bytes(&self, body_version: TxVersion) -> io::Result<TransactionBytes> {
        if body_version != TxVersion::V7 {
            self.reject_unrecognized_bundles()?;
        }
        self.validate_version_consistency(body_version)?;
        let transparent = || -> io::Result<LegacyTransparentBundleBytes> {
            self.transparent_bundle.as_ref().map_or_else(
                || Ok(LegacyTransparentBundleBytes::default()),
                |bundle| T::legacy_bytes(bundle).map(Cow::into_owned),
            )
        };
        let consensus_branch_id = match body_version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => None,
            TxVersion::V5 | TxVersion::V6 => Some(u32::from(self.consensus_branch_id)),
            TxVersion::V7 => Some(u32::from(self.consensus_branch_id)),
        };
        let body = match body_version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                let (sapling, sapling_binding_sig) = match self.sapling_bundle() {
                    Some(bundle) if self.version.has_sapling() => {
                        let (bundle, sig) = S::write_v4(bundle)?;
                        (Some(bundle), sig)
                    }
                    Some(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Sapling components may not be present if Sapling is not active.",
                        ));
                    }
                    None if self.version.has_sapling() => (
                        Some(V4SaplingBundleBytes::from_parts(0, vec![], vec![])),
                        None,
                    ),
                    None => (None, None),
                };
                let sprout = self
                    .sprout_bundle
                    .as_deref()
                    .map(J::write_legacy)
                    .transpose()?
                    .map(Cow::into_owned);
                TransactionBodyBytes::Legacy(bytes::LegacyTransactionBodyBytes::from_parts(
                    transparent()?,
                    sapling,
                    sprout,
                    sapling_binding_sig,
                )?)
            }
            TxVersion::V5 | TxVersion::V6 => {
                let sapling = assemble_component(
                    self.sapling_bundle().is_some(),
                    |writer| S::write_v5(writer, self.sapling_bundle()),
                    |reader| bytes::SaplingBundleBytes::read(reader),
                )?;
                let orchard = assemble_component(
                    self.orchard_bundle().is_some(),
                    |writer| O::write_v5(writer, self.orchard_bundle(), false),
                    |reader| bytes::OrchardBundleBytes::read(reader),
                )?;
                if body_version == TxVersion::V5 {
                    TransactionBodyBytes::V5(bytes::V5TransactionBodyBytes::from_parts(
                        transparent()?,
                        sapling,
                        orchard,
                    ))
                } else {
                    let ironwood = assemble_component(
                        self.ironwood_bundle().is_some(),
                        |writer| I::write_v5(writer, self.ironwood_bundle(), true),
                        |reader| bytes::IronwoodBundleBytes::read(reader),
                    )?;
                    TransactionBodyBytes::V6(bytes::V6TransactionBodyBytes::from_parts(
                        transparent()?,
                        sapling,
                        orchard,
                        ironwood,
                    ))
                }
            }
            TxVersion::V7 => TransactionBodyBytes::V7(self.v7_body()?),
        };

        Ok(TransactionBytes::from_parts_unchecked(
            self.version,
            consensus_branch_id,
            self.lock_time(),
            self.expiry_height,
            body,
        ))
    }
}

fn assemble_component<B>(
    present: bool,
    write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>,
    read: impl FnOnce(&mut &[u8]) -> io::Result<Option<B>>,
) -> io::Result<Option<B>> {
    let mut buffer = Vec::new();
    write(&mut buffer)?;
    let mut fields = buffer.as_slice();
    let bundle = read(&mut fields)?;
    if !fields.is_empty() || bundle.is_some() != present {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "component encoding does not match its bundle slot",
        ));
    }
    Ok(bundle)
}

impl<
    S: AuthorizedSaplingPart,
    O: AuthorizedOrchardPart,
    I: AuthorizedOrchardPart,
    J: CompleteSprout,
    T: CompleteTransparent,
> Transaction<Authorized<S, O, I, J, T>>
{
    #[cfg(all(feature = "sapling", feature = "temporary-zcashd"))]
    pub fn temporary_zcashd_read_v5_sapling<R: Read>(
        reader: R,
    ) -> io::Result<Option<sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>> {
        sapling_serialization::read_v5_bundle(reader)
    }

    pub fn write<W: Write>(&self, writer: W) -> io::Result<()> {
        match self.version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => self.write_v4(writer),
            TxVersion::V5 => self.write_v5(writer),
            TxVersion::V6 => self.write_v6(writer),
            TxVersion::V7 => self.write_v7(writer),
        }
    }

    pub fn write_v4<W: Write>(&self, writer: W) -> io::Result<()> {
        if self.orchard_bundle.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Orchard components cannot be present when serializing to the V4 transaction format.",
            ));
        }

        if matches!(
            self.version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            self.to_transaction_bytes()?.write(writer)
        } else {
            self.to_bytes(TxVersion::V4)?.write(writer)
        }
    }

    /// Writes the transparent component in the legacy encoding.
    ///
    /// Returns an error before writing if the component is retained rather
    /// than interpreted.
    pub fn write_transparent<W: Write>(&self, writer: W) -> io::Result<()> {
        if self
            .uninterpreted_bundles
            .contains_key(&BundleType::TRANSPARENT)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot serialize a retained transparent bundle as a typed component",
            ));
        }
        T::write_legacy(writer, self.transparent_bundle())
    }

    pub fn write_v5<W: Write>(&self, writer: W) -> io::Result<()> {
        self.reject_unrecognized_bundles()?;
        if self.sprout_bundle.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sprout components cannot be present when serializing to the V5 transaction format.",
            ));
        }
        self.write_v5_or_v6(writer, TxVersion::V5)
    }

    pub fn write_v6<W: Write>(&self, writer: W) -> io::Result<()> {
        self.reject_unrecognized_bundles()?;
        if self.sprout_bundle.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sprout components cannot be present when serializing to V6 or later transaction formats.",
            ));
        }
        self.write_v5_or_v6(writer, TxVersion::V6)
    }

    /// Streams legacy contiguous bundles through the byte layer's field encoders.
    fn write_v5_or_v6<W: Write>(&self, mut writer: W, body_version: TxVersion) -> io::Result<()> {
        self.validate_version_consistency(body_version)?;
        self.write_v5_header(&mut writer)?;
        let sapling = |w: &mut W| S::write_v5(w, self.sapling_bundle());
        let orchard = |w: &mut W| O::write_v5(w, self.orchard_bundle(), false);
        if body_version == TxVersion::V5 {
            bytes::V5TransactionBodyBytes::write_components(
                &mut writer,
                |w| self.write_transparent(w),
                sapling,
                orchard,
            )
        } else {
            bytes::V6TransactionBodyBytes::write_components(
                &mut writer,
                |w| self.write_transparent(w),
                sapling,
                orchard,
                |w| I::write_v5(w, self.ironwood_bundle(), true),
            )
        }
    }

    /// Serializes this transaction in v7 (ZIP 248) wire format.
    ///
    /// [ZIP 248 §Transaction Format](https://zips.z.cash/zip-0248#transaction-format)
    pub fn write_v7<W: Write>(&self, writer: W) -> io::Result<()> {
        self.reject_unrecognized_bundles()?;
        if self.sprout_bundle.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sprout components cannot be present when serializing to the v7 transaction format.",
            ));
        }

        self.to_bytes(TxVersion::V7)?.write(writer)
    }

    pub fn write_v5_header<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.version.write(&mut writer)?;
        bytes::write_header_fragment(
            writer,
            Some(u32::from(self.consensus_branch_id)),
            self.lock_time,
            self.expiry_height,
        )
    }

    pub fn write_v6_header<W: Write>(&self, writer: W) -> io::Result<()> {
        self.write_v5_header(writer)
    }

    /// Writes the v7 (ZIP 248) common transaction header: header, nVersionGroupId,
    /// nConsensusBranchId, nExpiryHeight (4 × u32). The ZIP 233 NSM
    /// amount is not included here; it lives in `mValuePoolDeltas` under
    /// `bundleType = 6`.
    pub fn write_v7_header<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.version.write(&mut writer)?;
        writer.write_u32_le(self.consensus_branch_id.into())?;
        writer.write_u32_le(self.expiry_height.into())
    }

    #[cfg(all(feature = "sapling", feature = "temporary-zcashd"))]
    pub fn temporary_zcashd_write_v5_sapling<W: Write>(
        sapling_bundle: Option<&sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>,
        writer: W,
    ) -> io::Result<()> {
        sapling_serialization::write_v5_bundle(writer, sapling_bundle)
    }

    /// Writes the Sapling component in the version 5 encoding.
    ///
    /// Returns an error before writing if the component is retained rather
    /// than interpreted.
    pub fn write_v5_sapling<W: Write>(&self, writer: W) -> io::Result<()> {
        if self
            .uninterpreted_bundles
            .contains_key(&BundleType::SAPLING)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot serialize a retained Sapling bundle as a typed component",
            ));
        }
        S::write_v5(writer, self.sapling_bundle())
    }

    /// Computes the authorizing-data commitment of this transaction.
    ///
    /// For version 7 this is the [ZIP 248] authorizing-data commitment; for
    /// versions 5 and 6 it is the [ZIP 244] or [ZIP 229] witness commitment.
    ///
    /// [ZIP 229]: https://zips.z.cash/zip-0229
    /// [ZIP 244]: https://zips.z.cash/zip-0244
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    ///
    /// Returns an error if a retained authorizing bundle needs a digest not
    /// supplied by `provider`, if retained entries duplicate typed bundle slots,
    /// or if the transaction is earlier than v5.
    // TODO: should this be moved to `from_data` and stored?
    pub fn auth_commitment(
        &self,
        provider: &impl BundleDigestProvider,
    ) -> Result<Blake2bHash, V7DigestError> {
        self.data.digest(BlockTxCommitmentDigester, provider)
    }
}

/// Digests of the prevouts, sequence numbers, and outputs of a transparent bundle.
///
/// The personalization of each digest is that of the digest scheme that contains it:
/// [ZIP 143] in `Zip143Digests`, and [ZIP 244] in [`Zip244Digests`].
///
/// [ZIP 143]: https://zips.z.cash/zip-0143
/// [ZIP 244]: https://zips.z.cash/zip-0244
#[derive(Clone, Debug)]
pub struct TransparentDigests<A> {
    pub prevouts_digest: A,
    pub sequence_digest: A,
    pub outputs_digest: A,
    /// The v7 transparent lock time, present exactly when there are inputs.
    pub(crate) lock_time: Option<u32>,
}

impl<A> TransparentDigests<A> {
    /// Constructs transparent sub-digests without a v7 lock time.
    pub fn from_parts(prevouts_digest: A, sequence_digest: A, outputs_digest: A) -> Self {
        Self {
            prevouts_digest,
            sequence_digest,
            outputs_digest,
            lock_time: None,
        }
    }

    /// Sets the v7 lock-time commitment.
    ///
    /// Supply `Some(lock_time)` exactly when the bundle has transparent inputs.
    /// Pre-v7 digests do not use this field.
    pub fn with_lock_time(mut self, lock_time: Option<u32>) -> Self {
        self.lock_time = lock_time;
        self
    }
}

/// Digests of the effecting data of a transaction, computed with the digest scheme that the
/// transaction's version uses for its signature hashes.
#[derive(Clone, Debug)]
pub enum TxDigests<A> {
    /// The digests that [ZIP 143] and [ZIP 243] signature hashes commit to, for
    /// transactions of version 4 and earlier.
    ///
    /// [ZIP 143]: https://zips.z.cash/zip-0143
    /// [ZIP 243]: https://zips.z.cash/zip-0243
    Zip143(Zip143Digests<A>),
    /// The digests that make up a [ZIP 244] transaction ID for v5 transactions, or
    /// (despite the `Zip244` name) a [ZIP 229] transaction ID for v6 transactions or a
    /// [ZIP 248] transaction ID for v7 transactions.
    ///
    /// [ZIP 244]: https://zips.z.cash/zip-0244
    /// [ZIP 229]: https://zips.z.cash/zip-0229#transactionidentifiersauthdigestsandsignaturedigests
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    Zip244(Zip244Digests<A>),
}

/// The digests of a transaction that [ZIP 143] and [ZIP 243] signature hashes commit to.
///
/// [ZIP 143]: https://zips.z.cash/zip-0143
/// [ZIP 243]: https://zips.z.cash/zip-0243
#[derive(Clone, Debug)]
pub struct Zip143Digests<A> {
    /// The digests of the transparent inputs and outputs. A transaction without a
    /// transparent bundle has the digests of empty input and output lists.
    pub(crate) transparent: TransparentDigests<A>,
    /// The digest of the JoinSplits, or `None` if the transaction has none.
    pub(crate) joinsplits: Option<A>,
    /// The digest of the Sapling spends, or `None` if the transaction has none.
    pub(crate) sapling_spends: Option<A>,
    /// The digest of the Sapling outputs, or `None` if the transaction has none.
    pub(crate) sapling_outputs: Option<A>,
    /// The little-endian signed balance carried in the v4 format.
    pub(crate) sapling_balance: [u8; 8],
}

/// The digests that make up a [ZIP 244] or [ZIP 229] transaction ID, or (with the v7
/// fields populated) a [ZIP 248] transaction ID.
///
/// [ZIP 244]: https://zips.z.cash/zip-0244
/// [ZIP 229]: https://zips.z.cash/zip-0229#transactionidentifiersauthdigestsandsignaturedigests
/// [ZIP 248]: https://zips.z.cash/zip-0248
#[derive(Clone, Debug)]
pub struct Zip244Digests<A> {
    pub(crate) header_digest: A,
    pub(crate) transparent_digests: Option<TransparentDigests<A>>,
    pub(crate) sapling_digest: Option<A>,
    pub(crate) orchard_digest: Option<A>,
    /// Digest of the Ironwood bundle's effecting data. Present from v6
    /// (ZIP 229) onward; under v7 it is carried as a ZIP 248 bundle digest.
    pub(crate) ironwood_digest: Option<A>,
    /// v7 (ZIP 248): digest of the coinbase bundle's effecting data. Present
    /// only for coinbase transactions.
    pub(crate) coinbase_digest: Option<A>,
    /// v7 (ZIP 248): digest of the value pool deltas map.
    pub(crate) value_pool_deltas_digest: Option<A>,
    /// v7 (ZIP 248): per-bundle effect-data digests for unknown bundle types,
    /// in `(bundleType, bundleVariant)` order. These are folded into
    /// `effects_bundles_digest` alongside the transparent/sapling/orchard digests.
    pub(crate) unknown_effect_digests: alloc::vec::Vec<(zip248::BundleId, A)>,
}

impl<A> Zip244Digests<A> {
    /// Returns the digest of the transaction header.
    pub fn header_digest(&self) -> &A {
        &self.header_digest
    }

    /// Returns the digests of the transparent bundle, or `None` if the transaction has no
    /// transparent bundle.
    pub fn transparent_digests(&self) -> Option<&TransparentDigests<A>> {
        self.transparent_digests.as_ref()
    }

    /// Returns the digest of the Sapling bundle, or `None` if the transaction has no
    /// Sapling bundle.
    pub fn sapling_digest(&self) -> Option<&A> {
        self.sapling_digest.as_ref()
    }

    /// Returns the digest of the Orchard bundle, or `None` if the transaction has no
    /// Orchard bundle.
    pub fn orchard_digest(&self) -> Option<&A> {
        self.orchard_digest.as_ref()
    }

    /// Returns the digest of the Ironwood bundle of a version 6 or later
    /// transaction, or `None` if the transaction has no Ironwood bundle.
    ///
    /// When a version 6 transaction ID is derived from these digests, `None` is combined as
    /// the empty Ironwood bundle digest using the Ironwood bundle personalization. Version 7
    /// transaction IDs and authorizing-data commitments omit an absent Ironwood bundle.
    pub fn ironwood_digest(&self) -> Option<&A> {
        self.ironwood_digest.as_ref()
    }
}

/// A strategy for computing transaction digests.
///
pub trait TransactionDigest<A: Authorization> {
    /// The digest produced for the common header.
    type HeaderDigest;
    /// The digest produced for the transparent bundle.
    type TransparentDigest;
    /// The digest produced for the Sapling bundle.
    type SaplingDigest;
    /// The digest produced for the Orchard bundle.
    type OrchardDigest;
    /// The digest type produced for the Ironwood bundle in version 6 and later
    /// transactions.
    type IronwoodDigest;
    /// The digest type produced for a version 7 coinbase bundle.
    type CoinbaseDigest;
    /// The digest type produced for a version 7 value pool delta map.
    type ValuePoolDeltasDigest;
    /// The digest type produced for uninterpreted bundles.
    type UnrecognizedBundleDigest;

    /// The result of combining all component digests.
    type Digest;

    /// Checks whether the strategy supports this transaction format.
    fn check_version(&self, _version: TxVersion) -> Result<(), V7DigestError> {
        Ok(())
    }

    /// Digests the canonical version, version-group ID, branch ID, lock time, and expiry
    /// height. Version 7 omits lock time from the header digest.
    /// ZIP 233 is not a header field in any implemented transaction format.
    fn digest_header(
        &self,
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
    ) -> Self::HeaderDigest;

    /// Digests the transparent bundle, including `lock_time` for v7 with inputs.
    fn digest_transparent(
        &self,
        version: TxVersion,
        transparent_bundle: Option<&TransparentBundle<A>>,
        lock_time: u32,
    ) -> Self::TransparentDigest;

    /// Digests a Sapling bundle's effects in `version`.
    ///
    /// Returns an error if the bundle storage cannot represent that format's effects.
    fn digest_sapling(
        &self,
        version: TxVersion,
        sapling_bundle: Option<&SaplingBundle<A>>,
    ) -> Result<Self::SaplingDigest, V7DigestError>;

    /// Digests an Orchard bundle's effects in `version`.
    ///
    /// Returns an error if the bundle storage cannot represent that format's effects.
    fn digest_orchard(
        &self,
        version: TxVersion,
        orchard_bundle: Option<&OrchardBundle<A>>,
    ) -> Result<Self::OrchardDigest, V7DigestError>;

    /// Computes the digest for the Ironwood bundle.
    ///
    /// Ironwood bundles are Orchard-shaped, but they use a distinct bundle personalization.
    /// Transaction ID digesters should return `None` when no Ironwood bundle is present;
    /// version 6 transaction ID combination substitutes the empty Ironwood bundle digest for
    /// `None`, while version 7 omits the entry. Transaction commitment digesters may instead
    /// return an empty authorizing data digest when no Ironwood bundle is present, and may use
    /// a different anchor commitment policy than transaction ID digesters.
    ///
    /// Returns an error if the bundle storage cannot represent that format's effects.
    fn digest_ironwood(
        &self,
        version: TxVersion,
        ironwood_bundle: Option<&IronwoodBundle<A>>,
    ) -> Result<Self::IronwoodDigest, V7DigestError>;

    /// Computes the digest for a version 7 coinbase bundle.
    ///
    /// Transaction ID digesters return the bundle's effecting data digest, or
    /// `None` when the transaction has no coinbase bundle. Digesters that do
    /// not build a version 7 tree may use a unit type.
    fn digest_coinbase(
        &self,
        version: TxVersion,
        coinbase_bundle: Option<&zip248::CoinbaseBundle>,
    ) -> Self::CoinbaseDigest;

    /// Computes the digest for a version 7 value pool delta map.
    ///
    /// Transaction ID digesters return the map's digest for version 7
    /// transactions and `None` otherwise. Digesters that do not build a
    /// version 7 tree may use a unit type.
    fn digest_value_pool_deltas(
        &self,
        version: TxVersion,
        value_pool_deltas: &zip248::ValuePoolDeltas,
    ) -> Self::ValuePoolDeltasDigest;

    /// Digests the retained bundle components relevant to this strategy.
    ///
    /// Transaction ID digesters use only effects. Block transaction commitment
    /// digesters use only authorizing data and omit bundles without it.
    ///
    /// # Errors
    ///
    /// Returns an error if a required digest is unavailable from `provider`.
    fn digest_unrecognized_bundles(
        &self,
        bundles: &BTreeMap<BundleType, uninterpreted::Bundle>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self::UnrecognizedBundleDigest, V7DigestError>;

    /// Combines all component digests.
    #[allow(clippy::too_many_arguments)]
    fn combine(
        &self,
        header_digest: Self::HeaderDigest,
        transparent_digest: Self::TransparentDigest,
        sapling_digest: Self::SaplingDigest,
        orchard_digest: Self::OrchardDigest,
        ironwood_digest: Self::IronwoodDigest,
        coinbase_digest: Self::CoinbaseDigest,
        value_pool_deltas_digest: Self::ValuePoolDeltasDigest,
        unrecognized_bundle_digest: Self::UnrecognizedBundleDigest,
    ) -> Self::Digest;
}

pub enum DigestError {
    NotSigned,
}

/// A V7 transaction map whose registry column is being checked.
#[cfg(all(feature = "sapling", feature = "orchard"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum V7BundleMap {
    /// `mValuePoolDeltas`.
    ValuePoolDeltas,
    /// `mEffectBundles`.
    EffectBundles,
    /// `mAuthBundles`.
    AuthBundles,
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl core::fmt::Display for V7BundleMap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ValuePoolDeltas => f.write_str("mValuePoolDeltas"),
            Self::EffectBundles => f.write_str("mEffectBundles"),
            Self::AuthBundles => f.write_str("mAuthBundles"),
        }
    }
}

/// Errors that can be returned by [`TransactionBytes::validate_v7`] and
/// [`Transaction::read_and_validate_v7`].
///
/// The variants cover the byte-level registry and map rules, the conversion of
/// each known bundle to its typed representation, and the transaction-local
/// consensus rules in [`V7ConsensusError`].
///
/// [`TransactionBytes::validate_v7`]: crate::transaction::bytes::TransactionBytes::validate_v7
#[cfg(all(feature = "sapling", feature = "orchard"))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum V7ValidationError {
    /// The wire encoding could not be parsed.
    InvalidEncoding {
        /// The parser's error message.
        message: String,
    },
    /// The transaction is not a version 7 transaction.
    NotV7,
    /// The encoded consensus branch ID is not a recognized [`BranchId`].
    UnrecognizedBranchId {
        /// The raw `nConsensusBranchId` value.
        branch_id: u32,
    },
    /// Version 7 is incompatible with the encoded consensus branch.
    NotActivated {
        /// The branch ID encoded in the transaction.
        branch_id: BranchId,
    },
    /// `nExpiryHeight` is outside the range permitted by ZIP 248.
    InvalidExpiryHeight {
        /// The encoded expiry height.
        expiry_height: u32,
    },
    /// A bundle type is not registered for version 7.
    UnknownBundleType {
        /// The raw `bundleType`.
        bundle_type: u64,
    },
    /// A bundle variant is not registered for its bundle type.
    UnknownBundleVariant {
        /// The raw `bundleType`.
        bundle_type: u64,
        /// The raw `bundleVariant`.
        bundle_variant: u64,
    },
    /// A reserved bundle type appears in a map.
    ReservedBundleType {
        /// The raw `bundleType`.
        bundle_type: u64,
    },
    /// A bundle type appears in a map whose registry column is prohibited.
    ProhibitedBundleEntry {
        /// The raw `bundleType`.
        bundle_type: u64,
        /// The map containing the prohibited entry.
        map: V7BundleMap,
    },
    /// A value pool delta entry has no corresponding effecting bundle.
    MissingEffectBundle {
        /// The raw `bundleType`.
        bundle_type: u64,
    },
    /// A transparent effecting bundle with inputs has no authorizing data.
    MissingTransparentAuth {
        /// The number of transparent inputs.
        tx_in_count: usize,
    },
    /// A shielded effecting bundle has no authorizing data.
    MissingShieldedAuth {
        /// The raw `bundleType`.
        bundle_type: u64,
    },
    /// A bundle's payload could not be interpreted as its registered type.
    InvalidBundle {
        /// The conversion error message.
        message: String,
    },
    /// A transaction-local consensus rule was violated.
    Consensus(V7ConsensusError),
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl core::fmt::Display for V7ValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidEncoding { message } => {
                write!(f, "invalid v7 transaction encoding: {message}")
            }
            Self::NotV7 => f.write_str("transaction is not a version 7 transaction"),
            Self::UnrecognizedBranchId { branch_id } => {
                write!(f, "unrecognized consensus branch ID {branch_id:#010x}")
            }
            Self::NotActivated { branch_id } => {
                write!(
                    f,
                    "version 7 is incompatible with encoded branch {branch_id:?}"
                )
            }
            Self::InvalidExpiryHeight { expiry_height } => write!(
                f,
                "nExpiryHeight {expiry_height} is outside the ZIP 248 range"
            ),
            Self::UnknownBundleType { bundle_type } => {
                write!(
                    f,
                    "bundleType {bundle_type} is not registered for version 7"
                )
            }
            Self::UnknownBundleVariant {
                bundle_type,
                bundle_variant,
            } => write!(
                f,
                "bundleVariant {bundle_variant} is not registered for bundleType {bundle_type}"
            ),
            Self::ReservedBundleType { bundle_type } => {
                write!(f, "bundleType {bundle_type} is reserved")
            }
            Self::ProhibitedBundleEntry { bundle_type, map } => {
                write!(f, "bundleType {bundle_type} must not appear in {map}")
            }
            Self::MissingEffectBundle { bundle_type } => write!(
                f,
                "value pool delta for bundleType {bundle_type} has no effecting bundle"
            ),
            Self::MissingTransparentAuth { tx_in_count } => write!(
                f,
                "transparent bundle with {tx_in_count} input(s) has no authorizing data"
            ),
            Self::MissingShieldedAuth { bundle_type } => write!(
                f,
                "shielded bundleType {bundle_type} has no authorizing data"
            ),
            Self::InvalidBundle { message } => {
                write!(f, "invalid v7 bundle: {message}")
            }
            Self::Consensus(error) => write!(f, "{error}"),
        }
    }
}

#[cfg(all(feature = "sapling", feature = "orchard", feature = "std"))]
impl std::error::Error for V7ValidationError {}

/// Errors that can be returned by [`TransactionData::check_v7_consensus_rules`].
///
/// Each variant corresponds to a transaction-local consensus rule from
/// [ZIP 248] or the transaction rules it retains. Rules that require block or UTXO
/// context are not checked by this method and must be enforced by the consumer
/// when validating a block or resolving transparent inputs.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
#[cfg(all(feature = "sapling", feature = "orchard"))]
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum V7ConsensusError {
    /// The transaction is not a version 7 transaction.
    NotV7,
    /// Retained bundles cannot be checked by this implementation.
    UnsupportedBundles,
    /// Version 7 is incompatible with the encoded consensus branch.
    NotActivated {
        /// The branch ID encoded in the transaction.
        branch_id: BranchId,
    },
    /// Version 7 is not active on the network at the supplied inclusion height.
    NotActivatedAtHeight {
        /// The containing or target block height.
        height: BlockHeight,
    },
    /// The encoded branch differs from the branch at the supplied inclusion height.
    BranchIdMismatch {
        /// The containing or target block height.
        height: BlockHeight,
        /// The branch in effect at that height.
        expected: BranchId,
        /// The transaction's encoded branch.
        actual: BranchId,
    },
    /// The transaction carries a Sprout bundle. ZIP 248 has no Sprout bundle
    /// type, so a v7 transaction cannot contain one.
    SproutBundlePresent,
    /// An Orchard-protocol bundle has the wrong version for its slot.
    ///
    /// The Orchard slot requires `orchard_v3`; Ironwood requires `ironwood_v3`.
    InvalidBundleVersion {
        /// The slot containing the incompatible bundle.
        bundle_type: BundleType,
    },
    /// A present effecting bundle contains no inputs, outputs, or actions.
    EmptyEffectBundle {
        /// The bundle that must be omitted.
        bundle_type: BundleType,
    },
    /// A shielded bundle's balance differs from its value pool delta.
    ShieldedValueBalanceMismatch {
        /// The shielded bundle.
        bundle_type: BundleType,
        /// The bundle's typed balance.
        balance: ZatBalance,
        /// The map entry, or zero when absent.
        delta: ZatBalance,
    },
    /// `nExpiryHeight` is outside the range permitted by ZIP 248.
    InvalidExpiryHeight {
        /// The encoded expiry height.
        expiry_height: u32,
    },
    /// The coinbase expiry height differs from its encoded block height.
    CoinbaseExpiryHeightMismatch {
        /// The transaction header's expiry height.
        expiry_height: BlockHeight,
        /// The coinbase bundle's block height.
        block_height: BlockHeight,
    },
    /// A coinbase deposit names an unassigned lockbox identifier.
    UnregisteredLockboxId {
        /// The retained lockbox identifier.
        lockbox_id: zip248::LockboxId,
    },
    /// A value pool delta entry names a bundle type that is not registered for
    /// version 7.
    UnregisteredBundleType {
        /// The raw `bundleType`.
        bundle_type: u64,
    },
    /// A value pool delta entry names a bundle variant that is not registered
    /// for its bundle type.
    UnregisteredBundleVariant {
        /// The raw `bundleType`.
        bundle_type: u64,
        /// The raw `bundleVariant`.
        bundle_variant: u64,
    },
    /// A registered bundle type is unavailable at the supplied inclusion height.
    BundleNotActivated {
        /// The raw `bundleType`.
        bundle_type: u64,
    },
    /// A value pool delta entry has no corresponding effecting bundle.
    MissingEffectBundle {
        /// The raw `bundleType`.
        bundle_type: u64,
    },
    /// A coinbase transaction has the `enableSpends` bit of `flagsOrchard`
    /// set in an Orchard protocol bundle. (Bundle-local rule.)
    CoinbaseEnableSpendsOrchardSet,
    /// An Orchard bundle has the `enableCrossAddress` bit of `flagsOrchard`
    /// set. (Bundle-local rule; the bit is unrestricted in an Ironwood
    /// bundle.)
    OrchardEnableCrossAddressSet,
    /// The Orchard pool balance is negative. (Shielded balance range rule:
    /// from NU6.3 onward, `vOrchardPoolBalance` must be nonnegative. V7 is
    /// only active from NU8, so the rule always applies. The Sapling and
    /// Ironwood pool balances are unrestricted.)
    OrchardPoolBalanceNegative { value: ZatBalance },
    /// A coinbase transaction spends a transparent output. (Bundle-local
    /// rule: the transparent bundle of a coinbase transaction must have
    /// `tx_in_count = 0`.)
    CoinbaseTransparentInputs { tx_in_count: usize },
    /// A coinbase transaction has Sapling spends. (Bundle-local rule:
    /// `nSpendsSapling` must be 0 for coinbase transactions.)
    CoinbaseSaplingSpends { spend_count: usize },
    /// A coinbase transaction contains Orchard-pool actions, forbidden from NU6.3 by
    /// [ZIP 258](https://zips.z.cash/zip-0258#consensusrulesfromnu6.3activation).
    CoinbaseOrchardActions,
    /// An Orchard-family bundle has actions but enables neither spends nor outputs.
    NoSpendsOrOutputs {
        /// The bundle whose flags are invalid.
        bundle_type: BundleType,
    },
    /// A transparent input refers to the null outpoint.
    NullPrevout,
    /// The transparent delta cannot match any nonnegative input values, or differs
    /// from the negated output total when there are no inputs.
    TransparentDeltaMismatch,
    /// The coinbase bundle's value pool delta does not equal
    /// `blockSubsidy - sum(mLockboxDeposits) - NSMFeeContribution`, where the
    /// contribution is `floor(6 * TransactionFees / 10)` from the fee delta.
    /// (Cross-bundle rule.)
    CoinbaseValueDeltaMismatch {
        /// The expected delta, which may lie outside the `ZatBalance` range.
        expected: i64,
        /// The delta encoded in `mValuePoolDeltas`.
        actual: ZatBalance,
    },
    /// A coinbase transaction has a negative fee delta in
    /// `mValuePoolDeltas[FeeBundleId]`. The coinbase fee delta
    /// represents fees collected from other transactions in the block and
    /// must be nonnegative.
    CoinbaseFeeDeltaNegative { value: ZatBalance },
    /// A non-coinbase transaction has a positive fee delta in
    /// `mValuePoolDeltas[FeeBundleId]`. Fees paid are encoded as
    /// negative deltas (value removed from the transparent transaction
    /// value pool), so the fee delta must be nonpositive.
    NonCoinbaseFeeDeltaPositive { value: ZatBalance },
    /// The ZIP 233 NSM value pool delta is positive. The amount removed from
    /// circulation is encoded as a nonpositive delta.
    Zip233DeltaPositive { value: ZatBalance },
    /// The sum of all entries in `mValuePoolDeltas` must be zero for every
    /// transaction, coinbase included. The sum is accumulated in a wider signed
    /// type, so intermediate values outside the `ZatBalance` range do not cause
    /// a spurious failure; only the final sum is required to be zero. This
    /// variant is returned when that final sum is nonzero, indicating that
    /// value would be created or destroyed by the transaction.
    ValueImbalance {
        /// The final sum, which may lie outside the `ZatBalance` range.
        sum: i128,
    },
    /// The transaction satisfies none of the ZIP 248 input-side conditions.
    MissingInputSideCondition,
    /// The transaction satisfies none of the ZIP 248 output-side conditions.
    MissingOutputSideCondition,
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl core::fmt::Display for V7ConsensusError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            V7ConsensusError::NotV7 => f.write_str("transaction is not a version 7 transaction"),
            V7ConsensusError::UnsupportedBundles => {
                f.write_str("transaction contains bundles this implementation cannot validate")
            }
            V7ConsensusError::NotActivated { branch_id } => {
                write!(
                    f,
                    "version 7 is incompatible with encoded branch {branch_id:?}"
                )
            }
            V7ConsensusError::NotActivatedAtHeight { height } => {
                write!(f, "version 7 is not active at height {height}")
            }
            V7ConsensusError::BranchIdMismatch {
                height,
                expected,
                actual,
            } => write!(
                f,
                "consensus branch {actual:?} differs from {expected:?} at height {height}"
            ),
            V7ConsensusError::SproutBundlePresent => {
                write!(f, "version 7 transactions cannot contain a Sprout bundle")
            }
            V7ConsensusError::InvalidBundleVersion { bundle_type } => write!(
                f,
                "bundleType {} has the wrong bundle version for its version 7 slot",
                bundle_type.to_u64()
            ),
            V7ConsensusError::EmptyEffectBundle { bundle_type } => write!(
                f,
                "empty effecting bundleType {} must be omitted",
                bundle_type.to_u64()
            ),
            V7ConsensusError::ShieldedValueBalanceMismatch {
                bundle_type,
                balance,
                delta,
            } => write!(
                f,
                "bundleType {} balance {} differs from its value pool delta {}",
                bundle_type.to_u64(),
                i64::from(*balance),
                i64::from(*delta)
            ),
            V7ConsensusError::InvalidExpiryHeight { expiry_height } => write!(
                f,
                "nExpiryHeight {expiry_height} is outside the ZIP 248 range"
            ),
            V7ConsensusError::CoinbaseExpiryHeightMismatch {
                expiry_height,
                block_height,
            } => write!(
                f,
                "coinbase expiry height {expiry_height} differs from block height {block_height}"
            ),
            V7ConsensusError::UnregisteredBundleType { bundle_type } => write!(
                f,
                "bundleType {bundle_type} is not registered for version 7"
            ),
            V7ConsensusError::UnregisteredLockboxId { lockbox_id } => write!(
                f,
                "lockboxId {} is not assigned for version 7",
                lockbox_id.to_u64()
            ),
            V7ConsensusError::UnregisteredBundleVariant {
                bundle_type,
                bundle_variant,
            } => write!(
                f,
                "bundleVariant {bundle_variant} is not registered for bundleType {bundle_type}"
            ),
            V7ConsensusError::MissingEffectBundle { bundle_type } => write!(
                f,
                "value pool delta for bundleType {bundle_type} has no effecting bundle"
            ),
            V7ConsensusError::BundleNotActivated { bundle_type } => write!(
                f,
                "bundleType {bundle_type} is unavailable at the supplied inclusion height"
            ),
            V7ConsensusError::CoinbaseEnableSpendsOrchardSet => write!(
                f,
                "coinbase transaction has enableSpends set in an Orchard protocol bundle"
            ),
            V7ConsensusError::OrchardEnableCrossAddressSet => {
                write!(f, "Orchard bundle has enableCrossAddress set")
            }
            V7ConsensusError::OrchardPoolBalanceNegative { value } => write!(
                f,
                "Orchard pool balance is negative ({})",
                i64::from(*value)
            ),
            V7ConsensusError::CoinbaseTransparentInputs { tx_in_count } => write!(
                f,
                "coinbase transaction spends {} transparent output(s)",
                tx_in_count
            ),
            V7ConsensusError::CoinbaseSaplingSpends { spend_count } => write!(
                f,
                "coinbase transaction has {} Sapling spend(s)",
                spend_count
            ),
            V7ConsensusError::CoinbaseOrchardActions => {
                f.write_str("coinbase transaction contains Orchard actions")
            }
            V7ConsensusError::NoSpendsOrOutputs { bundle_type } => write!(
                f,
                "bundleType {} enables neither spends nor outputs",
                bundle_type.to_u64()
            ),
            V7ConsensusError::NullPrevout => {
                f.write_str("transparent input refers to the null outpoint")
            }
            V7ConsensusError::TransparentDeltaMismatch => {
                f.write_str("transparent delta is inconsistent with the output total")
            }
            V7ConsensusError::CoinbaseValueDeltaMismatch { expected, actual } => write!(
                f,
                "coinbase bundle value pool delta is {}, but blockSubsidy - sum(mLockboxDeposits) - NSMFeeContribution is {}",
                i64::from(*actual),
                expected
            ),
            V7ConsensusError::CoinbaseFeeDeltaNegative { value } => write!(
                f,
                "coinbase fee bundle value pool delta is negative ({})",
                i64::from(*value)
            ),
            V7ConsensusError::NonCoinbaseFeeDeltaPositive { value } => write!(
                f,
                "non-coinbase fee bundle value pool delta is positive ({}); fees are encoded as negative deltas",
                i64::from(*value)
            ),
            V7ConsensusError::Zip233DeltaPositive { value } => write!(
                f,
                "ZIP 233 NSM value pool delta is positive ({})",
                i64::from(*value)
            ),
            V7ConsensusError::ValueImbalance { sum } => {
                write!(f, "value pool deltas do not sum to zero: sum={sum}")
            }
            V7ConsensusError::MissingInputSideCondition => write!(
                f,
                "transaction satisfies none of the ZIP 248 input-side conditions"
            ),
            V7ConsensusError::MissingOutputSideCondition => write!(
                f,
                "transaction satisfies none of the ZIP 248 output-side conditions"
            ),
        }
    }
}

#[cfg(all(feature = "sapling", feature = "orchard", feature = "std"))]
impl std::error::Error for V7ConsensusError {}

#[cfg(all(feature = "sapling", feature = "orchard"))]
fn check_v7_network_context<P: zcash_protocol::consensus::Parameters>(
    params: &P,
    height: BlockHeight,
    actual: BranchId,
) -> Result<(), V7ConsensusError> {
    if !params.is_nu_active(zcash_protocol::consensus::NetworkUpgrade::Nu8, height) {
        return Err(V7ConsensusError::NotActivatedAtHeight { height });
    }
    let expected = BranchId::for_height(params, height);
    if actual != expected {
        return Err(V7ConsensusError::BranchIdMismatch {
            height,
            expected,
            actual,
        });
    }
    Ok(())
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl<TA, SA, OA, A> TransactionData<A>
where
    TA: transparent::Authorization,
    SA: sapling::bundle::Authorization,
    OA: orchard::bundle::Authorization,
    A: Authorization<
            Transparent = Transparent<TA>,
            Sapling = Sapling<SA>,
            Orchard = Orchard<OA>,
            Ironwood = Orchard<OA>,
        >,
{
    /// Checks transaction-local V7 rules and network availability at `height`.
    ///
    /// `height` is the actual containing or target block height, not the
    /// transaction's expiry height. This also checks that the encoded branch
    /// matches [`BranchId::for_height`]. Other block- and UTXO-context rules
    /// remain the caller's responsibility.
    /// This method requires the `sapling` and `orchard` features and native shielded parts.
    ///
    /// Returns the errors of [`Self::check_v7_consensus_rules`],
    /// [`V7ConsensusError::NotActivatedAtHeight`],
    /// [`V7ConsensusError::BranchIdMismatch`], or
    /// [`V7ConsensusError::BundleNotActivated`].
    pub fn check_v7_contextual_rules<P: zcash_protocol::consensus::Parameters>(
        &self,
        params: &P,
        height: BlockHeight,
    ) -> Result<(), V7ConsensusError> {
        if self.version != TxVersion::V7 {
            return Err(V7ConsensusError::NotV7);
        }
        check_v7_network_context(params, height, self.consensus_branch_id)?;
        self.check_v7_consensus_rules()?;
        let types = self
            .value_pool_deltas
            .iter()
            .map(|(&bundle_type, _)| bundle_type)
            .chain(
                [
                    (BundleType::TRANSPARENT, self.transparent_bundle.is_some()),
                    (BundleType::COINBASE, self.coinbase_bundle.is_some()),
                    (BundleType::SAPLING, self.sapling_bundle.is_some()),
                    (BundleType::ORCHARD, self.orchard_bundle.is_some()),
                    (BundleType::IRONWOOD, self.ironwood_bundle.is_some()),
                ]
                .into_iter()
                .filter_map(|(bundle_type, present)| present.then_some(bundle_type)),
            );
        for bundle_type in types {
            if !bundle_type.is_available(params, height) {
                return Err(V7ConsensusError::BundleNotActivated {
                    bundle_type: bundle_type.to_u64(),
                });
            }
        }
        Ok(())
    }

    /// Checks the transaction-local consensus rules from
    /// [ZIP 248 §Consensus Rules](https://zips.z.cash/zip-0248#consensus-rules).
    ///
    /// This method requires the `sapling` and `orchard` features and native shielded parts.
    ///
    /// Checks registration and branch compatibility, balances, coinbase restrictions, expiry heights,
    /// Orchard-family flags, null transparent prevouts, and input/output presence.
    /// Returns the first violation found.
    ///
    /// Whether the transaction is a coinbase transaction is determined by the
    /// presence of its coinbase bundle, as ZIP 248 defines it.
    ///
    /// Each present shielded bundle's balance must equal its value pool delta,
    /// with an absent entry interpreted as zero. Orchard and Ironwood slots require
    /// `orchard_v3` and `ironwood_v3` bundles, respectively. Block- and UTXO-context checks
    /// remain the consumer's responsibility; see [`TransactionBytes::validate_v7`].
    /// Retained bundles return [`V7ConsensusError::UnsupportedBundles`].
    /// Network activation is not inferred from the branch ID or expiry height;
    /// use [`Self::check_v7_contextual_rules`] with the inclusion height.
    ///
    /// This does not verify proofs or signatures, detect repeated prevouts or nullifiers,
    /// or enforce shielded spend, output, or action count limits. With transparent
    /// inputs, the consumer must check their actual values and the total output range.
    pub fn check_v7_consensus_rules(&self) -> Result<(), V7ConsensusError> {
        if self.version != TxVersion::V7 {
            return Err(V7ConsensusError::NotV7);
        }
        if !self.uninterpreted_bundles.is_empty() {
            return Err(V7ConsensusError::UnsupportedBundles);
        }
        if !TxVersion::V7.valid_in_branch(self.consensus_branch_id) {
            return Err(V7ConsensusError::NotActivated {
                branch_id: self.consensus_branch_id,
            });
        }
        // ZIP 248 defines no Sprout bundle type, so serialization would drop it.
        if self.sprout_bundle.is_some() {
            return Err(V7ConsensusError::SproutBundlePresent);
        }
        if let Some(bundle_type) = self.v7_bundle_version_mismatch() {
            return Err(V7ConsensusError::InvalidBundleVersion { bundle_type });
        }
        if let Some(bundle_type) = self.empty_v7_effect_bundle() {
            return Err(V7ConsensusError::EmptyEffectBundle { bundle_type });
        }
        if let Some((bundle_type, balance, delta)) = self.v7_shielded_balance_mismatch() {
            return Err(V7ConsensusError::ShieldedValueBalanceMismatch {
                bundle_type,
                balance,
                delta,
            });
        }
        let expiry_height = u32::from(self.expiry_height);
        if self.coinbase_bundle.is_none() && expiry_height > zip248::MAX_EXPIRY_HEIGHT {
            return Err(V7ConsensusError::InvalidExpiryHeight { expiry_height });
        }

        let coinbase_bundle = self.coinbase_bundle.as_deref();
        let is_coinbase = coinbase_bundle.is_some();
        if let Some(coinbase) = coinbase_bundle {
            for &(lockbox_id, _) in coinbase.lockbox_deposits() {
                if !lockbox_id.is_known() {
                    return Err(V7ConsensusError::UnregisteredLockboxId { lockbox_id });
                }
            }
        }
        if let Some(coinbase) = coinbase_bundle
            && self.expiry_height != coinbase.block_height()
        {
            return Err(V7ConsensusError::CoinbaseExpiryHeightMismatch {
                expiry_height: self.expiry_height,
                block_height: coinbase.block_height(),
            });
        }

        // [ZIP 248 §Bundle availability]: every value pool delta entry must
        // name a registered bundle type and variant. Retained effecting and
        // authorizing entries are rejected before these checks.
        for (&bundle_type, (bundle_variant, _)) in self.value_pool_deltas.iter() {
            if !bundle_type.is_known() {
                return Err(V7ConsensusError::UnregisteredBundleType {
                    bundle_type: bundle_type.to_u64(),
                });
            }
            if !bundle_variant.is_known() {
                return Err(V7ConsensusError::UnregisteredBundleVariant {
                    bundle_type: bundle_type.to_u64(),
                    bundle_variant: bundle_variant.to_u64(),
                });
            }
            if zip248::bundle_registry_row(bundle_type).is_none_or(|row| !row.value_pool_deltas) {
                return Err(V7ConsensusError::UnregisteredBundleType {
                    bundle_type: bundle_type.to_u64(),
                });
            }
        }

        // [ZIP 248 §Bundle-local rules]: each value pool delta entry for a
        // bundle type with effecting data must have a corresponding effecting
        // bundle.
        for (&bundle_type, _) in self.value_pool_deltas.iter() {
            let present = match bundle_type {
                zip248::BundleType::TRANSPARENT => self.transparent_bundle.is_some(),
                zip248::BundleType::COINBASE => self.coinbase_bundle.is_some(),
                zip248::BundleType::SAPLING => self.sapling_bundle.is_some(),
                zip248::BundleType::ORCHARD => self.orchard_bundle.is_some(),
                zip248::BundleType::IRONWOOD => self.ironwood_bundle.is_some(),
                _ => true,
            };
            if !present {
                return Err(V7ConsensusError::MissingEffectBundle {
                    bundle_type: bundle_type.to_u64(),
                });
            }
        }

        // [ZIP 248 §Shielded balance ranges]: from NU6.3 onward, the Orchard
        // pool balance must be nonnegative. V7 is only active from NU8, so the
        // rule always applies. The Sapling and Ironwood pool balances are
        // unrestricted.
        if let Some(orchard_value) = self.value_pool_deltas.value_delta(BundleType::ORCHARD)
            && i64::from(orchard_value) < 0
        {
            return Err(V7ConsensusError::OrchardPoolBalanceNegative {
                value: orchard_value,
            });
        }

        if is_coinbase {
            // [ZIP 248 §Bundle-local rules]: a coinbase transaction must not
            // spend any transparent output. The coinbase bundle replaces the
            // unspendable input that carried the block height in earlier
            // transaction versions.
            if let Some(transparent_bundle) = self.transparent_bundle.as_ref()
                && !transparent_bundle.vin.is_empty()
            {
                return Err(V7ConsensusError::CoinbaseTransparentInputs {
                    tx_in_count: transparent_bundle.vin.len(),
                });
            }

            // [ZIP 248 §Bundle-local rules]: a coinbase transaction must not
            // spend shielded notes either.
            if let Some(sapling_bundle) = self.sapling_bundle.as_ref()
                && !sapling_bundle.shielded_spends().is_empty()
            {
                return Err(V7ConsensusError::CoinbaseSaplingSpends {
                    spend_count: sapling_bundle.shielded_spends().len(),
                });
            }

            // [ZIP 248 §Bundle-local rules]: `enableSpends` must be 0 in every
            // Orchard protocol bundle of a coinbase transaction. (Coinbase
            // outputs are unspendable until maturity, and enabling spends
            // would allow circumventing the maturity rule.)
            for orchard_protocol_bundle in
                [self.orchard_bundle.as_ref(), self.ironwood_bundle.as_ref()]
                    .into_iter()
                    .flatten()
            {
                if orchard_protocol_bundle.flags().spends_enabled() {
                    return Err(V7ConsensusError::CoinbaseEnableSpendsOrchardSet);
                }
            }
        }

        // [ZIP 248 §Bundle-local rules]: `enableCrossAddress` must be 0 in an
        // Orchard bundle. It is unrestricted in an Ironwood bundle. Typed
        // conversion already rejects an Orchard bundle carrying the bit, so
        // this check is a backstop for directly constructed transaction data.
        if let Some(orchard_bundle) = self.orchard_bundle.as_ref()
            && orchard_bundle.flags().cross_address_enabled()
        {
            return Err(V7ConsensusError::OrchardEnableCrossAddressSet);
        }

        // [ZIP 248 §Cross-bundle and chain-context rules]: fee delta sign.
        // Coinbase collects fees (delta >= 0), non-coinbase pays fees
        // (delta <= 0). A positive non-coinbase fee would create value from
        // nothing.
        let fee_delta = self
            .value_pool_deltas
            .value_delta(zip248::BundleType::FEE)
            .unwrap_or(ZatBalance::zero());
        if is_coinbase {
            if i64::from(fee_delta) < 0 {
                return Err(V7ConsensusError::CoinbaseFeeDeltaNegative { value: fee_delta });
            }
        } else if i64::from(fee_delta) > 0 {
            return Err(V7ConsensusError::NonCoinbaseFeeDeltaPositive { value: fee_delta });
        }

        // [ZIP 233]: the NSM amount is encoded as a nonpositive delta.
        if let Some(nsm_delta) = self
            .value_pool_deltas
            .value_delta(zip248::BundleType::ZIP233_NSM)
            && i64::from(nsm_delta) > 0
        {
            return Err(V7ConsensusError::Zip233DeltaPositive { value: nsm_delta });
        }

        // [ZIP 248 §Cross-bundle and chain-context rules]: the coinbase
        // bundle's value pool delta is the block subsidy less the lockbox
        // deposit and the ZIP 235 NSM fee contribution
        // `floor(6 * TransactionFees / 10)`. The subsidy and lockbox are in
        // the bundle's effecting data; the contribution is derived from the
        // fee delta, which was required to be nonnegative above. Whether the
        // fee delta equals the block's total fees needs block context and is
        // the consumer's responsibility.
        if let Some(coinbase_bundle) = coinbase_bundle {
            // The fee delta sign was checked above, so it is convertible.
            let transaction_fees = Zatoshis::try_from(fee_delta).unwrap_or(Zatoshis::ZERO);
            let expected = i64::from(coinbase_bundle.value_pool_delta(transaction_fees));
            let actual = self
                .value_pool_deltas
                .value_delta(BundleType::COINBASE)
                .unwrap_or(ZatBalance::zero());
            if i64::from(actual) != expected {
                return Err(V7ConsensusError::CoinbaseValueDeltaMismatch { expected, actual });
            }
        }

        // [ZIP 248 §Cross-bundle and chain-context rules]: value conservation.
        // The sum of all VP deltas must be zero, i.e. no value is created or
        // destroyed. This holds for coinbase transactions too: the part of the
        // block subsidy that the transaction pays out enters the transparent
        // transaction value pool as the coinbase bundle's delta, and the fees
        // collected enter it as the fee bundle's delta.
        //
        // Sum ALL entries, including unknown bundle types. Individual entries
        // are bounded by `ZatBalance`; the accumulation is widened so that an
        // intermediate sum outside that range does not fail a transaction
        // whose mathematical total is zero.
        let mut sum: i128 = 0;
        for (_, &(_, value)) in self.value_pool_deltas.iter() {
            sum += i128::from(i64::from(value));
        }
        if sum != 0 {
            return Err(V7ConsensusError::ValueImbalance { sum });
        }

        // [ZIP 248 §Cross-bundle and chain-context rules]: input-side and
        // output-side conditions. Counts and flags are zero for an absent
        // bundle.
        let tx_in_count = self
            .transparent_bundle
            .as_ref()
            .map_or(0, |bundle| bundle.vin.len());
        let tx_out_count = self
            .transparent_bundle
            .as_ref()
            .map_or(0, |bundle| bundle.vout.len());
        let n_spends_sapling = self
            .sapling_bundle
            .as_ref()
            .map_or(0, |bundle| bundle.shielded_spends().len());
        let n_outputs_sapling = self
            .sapling_bundle
            .as_ref()
            .map_or(0, |bundle| bundle.shielded_outputs().len());
        let (n_actions_orchard, enable_spends_orchard, enable_outputs_orchard) = self
            .orchard_bundle
            .as_ref()
            .map_or((0, false, false), |bundle| {
                (
                    bundle.actions().len(),
                    bundle.flags().spends_enabled(),
                    bundle.flags().outputs_enabled(),
                )
            });
        let (n_actions_ironwood, enable_spends_ironwood, enable_outputs_ironwood) = self
            .ironwood_bundle
            .as_ref()
            .map_or((0, false, false), |bundle| {
                (
                    bundle.actions().len(),
                    bundle.flags().spends_enabled(),
                    bundle.flags().outputs_enabled(),
                )
            });
        let zip233_amount = self
            .value_pool_deltas
            .zip233_amount()
            .unwrap_or(Zatoshis::ZERO);

        let has_input_side = is_coinbase
            || tx_in_count > 0
            || n_spends_sapling > 0
            || (n_actions_orchard > 0 && enable_spends_orchard)
            || (n_actions_ironwood > 0 && enable_spends_ironwood);
        if !has_input_side {
            return Err(V7ConsensusError::MissingInputSideCondition);
        }

        let has_output_side = tx_out_count > 0
            || n_outputs_sapling > 0
            || (n_actions_orchard > 0 && enable_outputs_orchard)
            || (n_actions_ironwood > 0 && enable_outputs_ironwood)
            || zip233_amount > Zatoshis::ZERO;
        if !has_output_side {
            return Err(V7ConsensusError::MissingOutputSideCondition);
        }

        if is_coinbase && self.orchard_bundle.is_some() {
            return Err(V7ConsensusError::CoinbaseOrchardActions);
        }
        for (bundle_type, bundle) in [
            (BundleType::ORCHARD, self.orchard_bundle.as_ref()),
            (BundleType::IRONWOOD, self.ironwood_bundle.as_ref()),
        ] {
            if bundle.is_some_and(|b| !b.flags().spends_enabled() && !b.flags().outputs_enabled()) {
                return Err(V7ConsensusError::NoSpendsOrOutputs { bundle_type });
            }
        }
        if self.transparent_bundle.as_ref().is_some_and(|bundle| {
            bundle
                .vin
                .iter()
                .any(|input| input.prevout() == &transparent::OutPoint::NULL)
        }) {
            return Err(V7ConsensusError::NullPrevout);
        }
        let output_total: i128 = self.transparent_bundle.as_ref().map_or(0, |bundle| {
            bundle
                .vout
                .iter()
                .map(|output| i128::from(output.value().into_u64()))
                .sum()
        });
        let transparent_delta = i128::from(i64::from(
            self.value_pool_deltas
                .value_delta(BundleType::TRANSPARENT)
                .unwrap_or(ZatBalance::zero()),
        ));
        if transparent_delta < -output_total
            || (tx_in_count == 0 && transparent_delta != -output_total)
        {
            return Err(V7ConsensusError::TransparentDeltaMismatch);
        }

        Ok(())
    }
}

#[cfg(test)]
mod unselected_sapling_tests {
    use super::{
        Authorized, BlockHeight, BranchId, Transaction, TransactionBodyBytes, TransactionBytes,
        TxVersion, V4SaplingBundleBytes, bytes::LegacyTransactionBodyBytes,
        bytes::LegacyTransparentBundleBytes,
    };
    use alloc::{vec, vec::Vec};
    use corez::io;
    use zcash_protocol::value::MAX_BALANCE;

    #[test]
    fn v4_empty_sapling_balance_without_native_interpretation() {
        /// Smallest nonzero balance and distance past the monetary range.
        const NONZERO_BALANCE: i64 = 1;
        let out_of_range = MAX_BALANCE + NONZERO_BALANCE;
        for balance in [
            0,
            NONZERO_BALANCE,
            -NONZERO_BALANCE,
            out_of_range,
            -out_of_range,
        ] {
            let raw = TransactionBytes::from_parts(
                TxVersion::V4,
                None,
                0,
                BlockHeight::from_u32(0),
                TransactionBodyBytes::Legacy(
                    LegacyTransactionBodyBytes::from_parts(
                        LegacyTransparentBundleBytes::default(),
                        Some(V4SaplingBundleBytes::from_parts(balance, vec![], vec![])),
                        None,
                        None,
                    )
                    .unwrap(),
                ),
            )
            .unwrap();
            let mut wire = Vec::new();
            raw.write(&mut wire).unwrap();
            let typed = Transaction::<Authorized>::read(&wire[..], BranchId::Sapling);
            if balance == 0 {
                let typed = typed.unwrap();
                // V4 identifies the exact bytes that were read, rather than
                // hashing the later transaction digest tree.
                let mut writer = super::HashWriter::default();
                corez::io::Write::write_all(&mut writer, &wire).unwrap();
                assert_eq!(
                    typed.txid(),
                    super::TxId::from_bytes(writer.into_hash().into())
                );
                let mut written = Vec::new();
                typed.write(&mut written).unwrap();
                assert_eq!(written, wire);
            } else {
                assert_eq!(typed.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
    }
}

/// Property-test strategies for transaction types.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::*;
    use zcash_protocol::consensus::BranchId;

    use super::TxVersion;

    #[cfg(all(feature = "sapling", feature = "orchard"))]
    use {
        super::{
            AllAuthorized as Authorized, AllTransaction as Transaction, OrchardBundle,
            TransactionData,
            components::{
                orchard::{bundle_version_for_branch, testing as orchard},
                sapling::testing::{self as sapling},
            },
        },
        ::transparent::bundle::testing as transparent,
        zcash_protocol::value::testing::arb_zatoshis,
    };

    #[cfg(all(
        feature = "sapling",
        feature = "orchard",
        feature = "zip-233",
        zcash_unstable = "zip233"
    ))]
    use zcash_protocol::value::{MAX_MONEY, Zatoshis};

    pub use zcash_protocol::testing::arb_txid;

    /// Generates transaction versions for the given consensus branch.
    pub fn arb_tx_version(branch_id: BranchId) -> impl Strategy<Value = TxVersion> {
        match branch_id {
            BranchId::Sprout => (1..=2u32).prop_map(TxVersion::Sprout).boxed(),
            BranchId::Overwinter => Just(TxVersion::V3).boxed(),
            BranchId::Sapling | BranchId::Blossom | BranchId::Heartwood | BranchId::Canopy => {
                Just(TxVersion::V4).boxed()
            }
            BranchId::Nu5 => Just(TxVersion::V5).boxed(),
            BranchId::Nu6 => Just(TxVersion::V5).boxed(),
            BranchId::Nu6_1 => Just(TxVersion::V5).boxed(),
            BranchId::Nu6_2 => Just(TxVersion::V5).boxed(),
            BranchId::Nu6_3 => Just(TxVersion::V6).boxed(),
            BranchId::Nu7 => Just(TxVersion::V6).boxed(),
            BranchId::Nu8 => Just(TxVersion::V7).boxed(),
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => Just(TxVersion::V7).boxed(),
        }
    }

    #[cfg(all(feature = "sapling", feature = "orchard"))]
    fn arb_orchard_bundle_for_branch(
        version: TxVersion,
        branch_id: BranchId,
    ) -> impl Strategy<Value = Option<OrchardBundle<Authorized>>> {
        orchard::arb_bundle_for_version(version).prop_map(move |bundle| {
            bundle
                .zip(bundle_version_for_branch(
                    branch_id,
                    ::orchard::ValuePool::Orchard,
                ))
                .map(|(bundle, version)| {
                    if bundle.bundle_version() == version {
                        bundle
                    } else {
                        orchard::rebuild_with_version(bundle, version)
                    }
                })
        })
    }

    #[cfg(all(
        feature = "sapling",
        feature = "orchard",
        not(all(feature = "zip-233", zcash_unstable = "zip233"))
    ))]
    prop_compose! {
        /// Generates transaction data with native shielded bundles for the given consensus branch.
        pub fn arb_txdata(consensus_branch_id: BranchId)(
            version in arb_tx_version(consensus_branch_id)
        )(
            lock_time in any::<u32>(),
            expiry_height in any::<u32>(),
            transparent_bundle in transparent::arb_bundle(arb_zatoshis()),
            sapling_bundle in sapling::arb_bundle_for_version(version),
            orchard_bundle in arb_orchard_bundle_for_branch(version, consensus_branch_id),
            ironwood_bundle in orchard::arb_ironwood_bundle_for_version(version),
            version in Just(version),
        ) -> TransactionData<Authorized> {
            TransactionData::from_parts_v6_or_v7(
                version,
                consensus_branch_id,
                lock_time,
                expiry_height.into(),
                transparent_bundle,
                sapling_bundle,
                orchard_bundle,
                ironwood_bundle,
            )
        }
    }

    #[cfg(all(
        feature = "sapling",
        feature = "orchard",
        feature = "zip-233",
        zcash_unstable = "zip233"
    ))]
    prop_compose! {
        /// Generates transaction data with native shielded bundles for the given consensus branch.
        pub fn arb_txdata(consensus_branch_id: BranchId)(
            version in arb_tx_version(consensus_branch_id)
        )(
            lock_time in any::<u32>(),
            expiry_height in any::<u32>(),
            zip233_amount in 0..=MAX_MONEY,
            transparent_bundle in transparent::arb_bundle(arb_zatoshis()),
            sapling_bundle in sapling::arb_bundle_for_version(version),
            orchard_bundle in arb_orchard_bundle_for_branch(version, consensus_branch_id),
            ironwood_bundle in orchard::arb_ironwood_bundle_for_version(version),
            version in Just(version),
        ) -> TransactionData<Authorized> {
            TransactionData::from_parts_v6_or_v7_inner(
                version,
                consensus_branch_id,
                lock_time,
                expiry_height.into(),
                if version.has_zip233(consensus_branch_id) {
                    Zatoshis::from_u64(zip233_amount).unwrap()
                } else {
                    Zatoshis::ZERO
                },
                transparent_bundle,
                sapling_bundle,
                orchard_bundle,
                ironwood_bundle,
            )
        }
    }

    #[cfg(all(feature = "sapling", feature = "orchard"))]
    prop_compose! {
        /// Generates transactions with native shielded bundles for the given consensus branch.
        pub fn arb_tx(branch_id: BranchId)(tx_data in arb_txdata(branch_id)) -> Transaction {
            Transaction::from_data(tx_data).unwrap()
        }
    }
}
