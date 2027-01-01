//! Structs and methods for handling Zcash transactions.
//!
//! The byte layer ([`bytes`]) handles the wire format without interpreting
//! fields as protocol domain types. The typed layer supports Sapling, Orchard,
//! and Ironwood bundles and ZIP 248 validation without default features.

pub mod builder;
pub mod bytes;
pub mod coinbase;
pub mod components;
pub mod fees;
pub mod sighash;
mod sighash_v4;
mod sighash_v5;
mod sighash_v6;
mod sighash_v7;

pub mod txid;
pub mod uninterpreted;
pub mod util;
pub mod zip248;

#[cfg(any(test, feature = "test-dependencies"))]
pub mod tests;

#[cfg(test)]
mod pq_tests;

#[cfg(test)]
mod zip248_pq_vectors;

#[cfg(test)]
mod zip248_vectors;

use alloc::{
    borrow::Cow,
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{convert::TryFrom, fmt, ops::Deref};

use ::transparent::bundle::{self as transparent, OutPoint};
use blake2b_simd::Hash as Blake2bHash;
use corez::io::{self, Read, Write};
// `valid_in_branch` matches on every branch by bare name.
use zcash_protocol::consensus::BranchId::*;
use zcash_protocol::{
    consensus::{self, BlockHeight, BranchId},
    constants::{
        V3_TX_VERSION, V3_VERSION_GROUP_ID, V4_TX_VERSION, V4_VERSION_GROUP_ID, V5_TX_VERSION,
        V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID, V7_TX_VERSION,
        V7_VERSION_GROUP_ID,
    },
    value::{BalanceError, ZatBalance, Zatoshis},
};

use crate::encoding::{ReadBytesExt, WriteBytesExt};

use self::{
    bytes::{
        CoinbaseBundleBytes, LegacyTransparentBundleBytes, SaplingBundleBytes, SproutBundleBytes,
        TransactionBodyBytes, TransactionBytes, V4SaplingBundleBytes, V7AuthBundleBytes,
        V7EffectBundleBytes, V7SaplingAuthBytes, V7SaplingBundleBytes, V7TransactionBodyBytes,
        ValuePoolDeltaConversionError, transparent::TransparentBundleBytes,
    },
    components::{orchard as orchard_serialization, sapling as sapling_serialization, sprout},
    txid::{BlockTxCommitmentDigester, TxIdDigester, to_txid},
    util::sha256d::{HashReader, HashWriter},
    zip248::{
        BundleDigestProvider, BundleId, BundleType, BundleVariant, V7DigestError, ValuePoolDeltas,
    },
};

#[cfg(feature = "circuits")]
use ::sapling::builder as sapling_builder;

pub use zcash_protocol::TxId;

/// An accounting error constructing transaction data from bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransactionBalanceError {
    /// V7 requires the transparent value balance, ZIP 233 amount, and fee.
    V7AccountingRequired,
    /// The supplied transparent balance is incompatible with the bundle's inputs and outputs.
    TransparentBalanceMismatch,
    /// The previous output for the transparent input at `index` is unavailable.
    UnknownTransparentInput {
        /// The input index, with legacy inputs preceding PQ inputs.
        index: usize,
    },
    /// The fee inferred from the value pool deltas is out of range.
    FeeOutOfRange(BalanceError),
    /// The supplied fee does not balance the value pool deltas.
    ValueImbalance,
}

impl fmt::Display for TransactionBalanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V7AccountingRequired => f.write_str("v7 requires explicit value pool accounting"),
            Self::TransparentBalanceMismatch => {
                f.write_str("transparent value balance is incompatible with the bundle")
            }
            Self::UnknownTransparentInput { index } => {
                write!(
                    f,
                    "previous output for transparent input {index} is unavailable"
                )
            }
            Self::FeeOutOfRange(e) => write!(f, "derived fee is out of range: {e}"),
            Self::ValueImbalance => f.write_str("v7 value pool deltas do not sum to zero"),
        }
    }
}

impl core::error::Error for TransactionBalanceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::FeeOutOfRange(error) => Some(error),
            _ => None,
        }
    }
}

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
    ///
    /// Suggests V6 for NU8 and V7 for the experimental NuTachyon branch.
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
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => TxVersion::V7,
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(id) => Self::suggested_for_branch(id.assumed_rules()),
        }
    }

    /// Suggests the transaction version for a transaction expected to be mined at a height.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `params`: the consensus parameters of the network.
    /// - `height`: the height at which the transaction is expected to be mined.
    ///
    /// Outputs: the version that [`TxVersion::suggested_for_branch`] gives for the consensus
    /// branch active at `height`.
    ///
    /// Side effects: None.
    pub fn suggested_for_height<P: consensus::Parameters>(params: &P, height: BlockHeight) -> Self {
        Self::suggested_for_branch(BranchId::for_height(params, height))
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
                #[cfg(zcash_unrecognized_consensus_branch = "allow")]
                Unrecognized(id) => self.valid_in_branch(id.assumed_rules()),
            },
            TxVersion::V5 => match consensus_branch_id {
                Sprout | Overwinter | Sapling | Blossom | Heartwood | Canopy => false,
                Nu5 | Nu6 | Nu6_1 | Nu6_2 => true,
                Nu6_3 => true,
                Nu7 => true,
                Nu8 => true,
                #[cfg(zcash_unstable = "nutachyon")]
                NuTachyon => true,
                #[cfg(zcash_unrecognized_consensus_branch = "allow")]
                Unrecognized(id) => self.valid_in_branch(id.assumed_rules()),
            },
            TxVersion::V6 => match consensus_branch_id {
                Sprout | Overwinter | Sapling | Blossom | Heartwood | Canopy | Nu5 | Nu6
                | Nu6_1 | Nu6_2 => false,
                Nu6_3 => true, // Ironwood / NU6.3
                Nu7 => true,   // NU7 retains the existing v6 transaction format.
                Nu8 => true,
                #[cfg(zcash_unstable = "nutachyon")]
                NuTachyon => true,
                #[cfg(zcash_unrecognized_consensus_branch = "allow")]
                Unrecognized(id) => self.valid_in_branch(id.assumed_rules()),
            },
            TxVersion::V7 => consensus_branch_id.supports_v7_transactions(),
        }
    }
}

/// Authorization state for a bundle of transaction data.
pub trait Authorization {
    /// Transparent protocol authorization.
    type TransparentAuth: transparent::Authorization;
    /// Native Sapling protocol authorization.
    type SaplingAuth: sapling::bundle::Authorization;
    /// Native Orchard protocol authorization.
    type OrchardAuth: orchard::bundle::Authorization;
}

/// [`Authorization`] marker type for fully-authorized transactions.
#[derive(Clone, Debug)]
pub struct Authorized;

impl Authorization for Authorized {
    type TransparentAuth = transparent::Authorized;
    type SaplingAuth = sapling::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

/// [`Authorization`] marker for transaction effects without proofs or signatures.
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
///     EffectsOnly, TransactionData, TxVersion,
///     sighash::{PrecomputedSighashData, V7SighashData},
/// };
///
/// fn digests(tx: TransactionData<EffectsOnly>, context: &TransparentSigningContext<zcash_protocol::value::Zatoshis>) {
///     let _ = tx.txid_digests(&());
///     if tx.version() == TxVersion::V7 {
///         let _ = V7SighashData::from_transaction(&tx, &(), context);
///     } else {
///         let _ = PrecomputedSighashData::new_zip244_with_context(tx, &(), context);
///     }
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
///     tx.transparent_bundle().unwrap().authorization().spent_outputs();
/// }
/// ```
#[derive(Clone, Debug)]
pub struct EffectsOnly;

impl Authorization for EffectsOnly {
    type TransparentAuth = transparent::EffectsOnly;
    type SaplingAuth = sapling::bundle::EffectsOnly;
    type OrchardAuth = orchard::bundle::EffectsOnly;
}

/// [`Authorization`] marker type for non-coinbase transactions without authorization data.
///
/// Currently this includes Sapling proofs because the types in this crate support v4
/// transactions, which commit to the Sapling proofs in the transaction digest.
pub struct Unauthorized;

#[cfg(feature = "circuits")]
impl Authorization for Unauthorized {
    type TransparentAuth = ::transparent::builder::Unauthorized<Zatoshis>;
    type SaplingAuth =
        sapling_builder::InProgress<sapling_builder::Proven, sapling_builder::Unsigned>;
    type OrchardAuth =
        orchard::builder::InProgress<orchard::builder::Unproven, orchard::builder::Unauthorized>;
}

/// [`Authorization`] marker type for coinbase transactions without authorization data.
#[cfg(feature = "circuits")]
struct Coinbase;

#[cfg(feature = "circuits")]
impl Authorization for Coinbase {
    type TransparentAuth = coinbase::Coinbase;
    type SaplingAuth =
        sapling_builder::InProgress<sapling_builder::Proven, sapling_builder::Unsigned>;
    type OrchardAuth =
        orchard::builder::InProgress<orchard::builder::Unproven, orchard::builder::Unauthorized>;
}

/// A transaction with a cached identifier and immutable transaction data.
///
/// The default state is [`Authorized`]. [`Transaction<EffectsOnly>`] supports
/// transactions with pruned authorization through [`Transaction::from_effects`].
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
    /// Discarding authorization would lose an unsupported signature-hash declaration.
    UnsupportedSighashInfo(BundleId),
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
            Self::UnsupportedSighashInfo(bundle) => {
                write!(f, "unsupported sighashInfo in {bundle:?}")
            }
            Self::Digest(error) => write!(f, "{error}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for EffectsTransactionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnsupportedVersion(_) | Self::UnsupportedSighashInfo(_) => None,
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

impl Transaction<EffectsOnly> {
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
    /// incompatible bundle version, or missing or invalid retained effecting
    /// digest. Retained effects are only representable in version 7.
    pub fn from_effects(
        data: TransactionData<EffectsOnly>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, EffectsTransactionError> {
        if matches!(
            data.version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            return Err(EffectsTransactionError::UnsupportedVersion(data.version));
        }
        if data.version != TxVersion::V7 {
            if data
                .transparent_bundle
                .as_ref()
                .is_some_and(|bundle| bundle.is_empty())
            {
                return Err(EffectsTransactionError::InconsistentData(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty transparent effecting bundles must be omitted",
                )));
            }
            if !data.uninterpreted_bundles.is_empty() {
                return Err(EffectsTransactionError::InconsistentData(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "retained effects require the version 7 transaction format",
                )));
            }
            data.validate_effects_version_consistency(data.version)
                .map_err(EffectsTransactionError::InconsistentData)?;
        }
        let digests = data.txid_digests(provider).map_err(|error| match error {
            V7DigestError::ZeroConsensusBranchId
            | V7DigestError::EmptyEffectBundle { .. }
            | V7DigestError::ShieldedValueBalanceMismatch { .. }
            | V7DigestError::ConflictingValuePoolDeltaVariant { .. }
            | V7DigestError::InconsistentSaplingAnchors
            | V7DigestError::InvalidRetainedEffects { .. }
            | V7DigestError::EffectPayloadTooLarge { .. } => {
                EffectsTransactionError::InconsistentData(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    error,
                ))
            }
            _ => EffectsTransactionError::Digest(error),
        })?;
        let txid = to_txid(data.version, data.consensus_branch_id, &digests)
            .ok_or(V7DigestError::EffectsVersionMismatch)?;
        Ok(Self { txid, data })
    }
}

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
pub struct TransactionData<A: Authorization> {
    version: TxVersion,
    consensus_branch_id: BranchId,
    lock_time: u32,
    expiry_height: BlockHeight,
    value_pool_deltas: zip248::ValuePoolDeltas,
    transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
    sprout_bundle: Option<Box<sprout::Bundle>>,
    sapling_bundle: Option<Box<sapling::Bundle<A::SaplingAuth, ZatBalance>>>,
    orchard_bundle: Option<Box<orchard::Bundle<A::OrchardAuth, ZatBalance>>>,
    ironwood_bundle: Option<Box<orchard::Bundle<A::OrchardAuth, ZatBalance>>>,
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

impl Clone for TransactionData<Authorized> {
    fn clone(&self) -> Self {
        TransactionData {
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

impl Clone for TransactionData<EffectsOnly> {
    fn clone(&self) -> Self {
        TransactionData {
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
    /// Returns an Orchard-protocol slot whose bundle has the wrong version for v7.
    fn v7_bundle_version_mismatch(&self) -> Option<BundleType> {
        for (bundle_type, bundle, expected) in [
            (
                BundleType::ORCHARD,
                self.orchard_bundle.as_ref(),
                orchard::bundle::BundleVersion::orchard_v3(),
            ),
            (
                BundleType::IRONWOOD,
                self.ironwood_bundle.as_ref(),
                orchard::bundle::BundleVersion::ironwood_v3(),
            ),
        ] {
            if bundle.is_some_and(|b| b.bundle_version() != expected) {
                return Some(bundle_type);
            }
        }
        None
    }

    fn v7_shielded_balance_mismatch(&self) -> Option<(BundleType, ZatBalance, ZatBalance)> {
        let balances: &[(BundleType, Option<ZatBalance>)] = &[
            (
                BundleType::SAPLING,
                self.sapling_bundle.as_ref().map(|b| *b.value_balance()),
            ),
            (
                BundleType::ORCHARD,
                self.orchard_bundle.as_ref().map(|b| *b.value_balance()),
            ),
            (
                BundleType::IRONWOOD,
                self.ironwood_bundle.as_ref().map(|b| *b.value_balance()),
            ),
        ];
        balances.iter().find_map(|&(bundle_type, balance)| {
            let balance = balance?;
            let delta = self
                .value_pool_deltas
                .value_delta(bundle_type)
                .unwrap_or(ZatBalance::zero());
            (balance != delta).then_some((bundle_type, balance, delta))
        })
    }

    fn empty_v7_effect_bundle(&self) -> Option<BundleType> {
        if self
            .transparent_bundle
            .as_ref()
            .is_some_and(|b| b.is_empty())
        {
            return Some(BundleType::TRANSPARENT);
        }
        if self
            .sapling_bundle
            .as_ref()
            .is_some_and(|b| b.shielded_spends().is_empty() && b.shielded_outputs().is_empty())
        {
            return Some(BundleType::SAPLING);
        }
        for (bundle_type, bundle) in [
            (BundleType::ORCHARD, self.orchard_bundle.as_ref()),
            (BundleType::IRONWOOD, self.ironwood_bundle.as_ref()),
        ] {
            if bundle.is_some_and(|b| b.actions().is_empty()) {
                return Some(bundle_type);
            }
        }
        None
    }

    /// Derives the shielded value pool deltas from the bundles' value
    /// balances.
    fn shielded_value_pool_deltas(
        sapling_bundle: Option<&sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<&orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> impl Iterator<Item = (BundleId, ZatBalance)> {
        [
            None::<(BundleId, ZatBalance)>,
            sapling_bundle.map(|b| {
                (
                    BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
                    *b.value_balance(),
                )
            }),
            orchard_bundle.map(|b| {
                (
                    BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT),
                    *b.value_balance(),
                )
            }),
        ]
        .into_iter()
        .flatten()
    }

    /// Constructs a non-V7 `TransactionData` from its constituent parts.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionBalanceError::V7AccountingRequired`] for V7; use
    /// [`Self::from_parts_v7`] instead.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sprout_bundle: Option<sprout::Bundle>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> Result<Self, TransactionBalanceError> {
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
    /// before V7 supports a nonzero amount; [`Self::freeze`] rejects it when
    /// this data is authorized. Zero preserves the ordinary transaction format.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionBalanceError::V7AccountingRequired`] for V7; use
    /// [`Self::from_parts_v7`] instead.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_with_zip233(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sprout_bundle: Option<sprout::Bundle>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> Result<Self, TransactionBalanceError> {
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
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sprout_bundle: Option<sprout::Bundle>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> Result<Self, TransactionBalanceError> {
        if version == TxVersion::V7 {
            return Err(TransactionBalanceError::V7AccountingRequired);
        }
        Ok(Self::from_parts_deriving_shielded_deltas(
            version,
            consensus_branch_id,
            lock_time,
            expiry_height,
            zip233_amount,
            transparent_bundle,
            sprout_bundle,
            sapling_bundle,
            orchard_bundle,
            None,
        ))
    }

    /// Constructs a V6 [`TransactionData`] from its constituent parts,
    /// including the Ironwood bundle.
    ///
    /// Both the Orchard and Ironwood bundle fields use [`orchard::Bundle`], but
    /// they are distinct V6 transaction fields with distinct bundle versions.
    /// The `orchard_bundle` argument must contain a bundle constructed for
    /// [`orchard::bundle::BundleVersion::orchard_v3`], while `ironwood_bundle`
    /// must contain a bundle constructed for
    /// [`orchard::bundle::BundleVersion::ironwood_v3`]. Supplying a bundle for
    /// the wrong field is invalid and can be rejected by later serialization or
    /// commitment construction because the bundle flags and domains are protocol
    /// specific.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v6(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        ironwood_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> Self {
        Self::from_parts_deriving_shielded_deltas(
            TxVersion::V6,
            consensus_branch_id,
            lock_time,
            expiry_height,
            Zatoshis::ZERO,
            transparent_bundle,
            None,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    }

    /// Constructs a V6 [`TransactionData`] containing a ZIP 233 amount.
    ///
    /// V6 does not support ZIP 233. [`Self::freeze`] rejects nonzero amounts when
    /// this data is authorized; zero is equivalent to [`Self::from_parts_v6`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v6_with_zip233(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        ironwood_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> Self {
        Self::from_parts_deriving_shielded_deltas(
            TxVersion::V6,
            consensus_branch_id,
            lock_time,
            expiry_height,
            zip233_amount,
            transparent_bundle,
            None,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    }

    /// Constructs a non-coinbase V7 [`TransactionData`] using the supplied fee.
    ///
    /// The transparent value balance is input value minus output value. The
    /// shielded balances come from the bundles. Together, the balances must
    /// equal the fee plus the ZIP 233 amount. `prevout_value` must return the
    /// value of each referenced output from a trusted source, or `None` if
    /// unavailable. The constructor checks the supplied transparent balance
    /// against these values and the bundle's outputs; it does not authenticate
    /// the source or check that the outputs remain unspent.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionBalanceError::TransparentBalanceMismatch`] if the
    /// transparent balance differs from input value minus output value,
    /// [`TransactionBalanceError::UnknownTransparentInput`] if a referenced
    /// output is unavailable, or
    /// [`TransactionBalanceError::ValueImbalance`] if the deltas do not sum to zero.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v7(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_value_balance: ZatBalance,
        prevout_value: impl FnMut(&OutPoint) -> Option<Zatoshis>,
        zip233_amount: Zatoshis,
        fee: Zatoshis,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        ironwood_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> Result<Self, TransactionBalanceError> {
        Self::from_parts_v7_inner(
            consensus_branch_id,
            lock_time,
            expiry_height,
            transparent_value_balance,
            prevout_value,
            zip233_amount,
            Some(fee),
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    }

    /// Constructs a non-coinbase V7 [`TransactionData`] as in [`Self::from_parts_v7`],
    /// deriving the fee from the balances and ZIP 233 amount.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionBalanceError::TransparentBalanceMismatch`] if the
    /// transparent balance differs from input value minus output value,
    /// [`TransactionBalanceError::UnknownTransparentInput`] if a referenced
    /// output is unavailable, or
    /// [`TransactionBalanceError::FeeOutOfRange`] if the derived fee is negative
    /// or exceeds the monetary range.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v7_balanced(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_value_balance: ZatBalance,
        prevout_value: impl FnMut(&OutPoint) -> Option<Zatoshis>,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        ironwood_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> Result<Self, TransactionBalanceError> {
        Self::from_parts_v7_inner(
            consensus_branch_id,
            lock_time,
            expiry_height,
            transparent_value_balance,
            prevout_value,
            zip233_amount,
            None,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts_v7_inner(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_value_balance: ZatBalance,
        mut prevout_value: impl FnMut(&OutPoint) -> Option<Zatoshis>,
        zip233_amount: Zatoshis,
        fee: Option<Zatoshis>,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        ironwood_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> Result<Self, TransactionBalanceError> {
        // Widen the accumulation so offsetting input and output totals need
        // not individually fit in ZatBalance.
        let mut actual_balance: i128 = 0;
        if let Some(bundle) = &transparent_bundle {
            for (index, prevout) in bundle.prevouts().enumerate() {
                let value = prevout_value(prevout)
                    .ok_or(TransactionBalanceError::UnknownTransparentInput { index })?;
                actual_balance += i128::from(value.into_u64());
            }
            for value in bundle.output_values() {
                actual_balance -= i128::from(value.into_u64());
            }
        }
        if actual_balance != i128::from(i64::from(transparent_value_balance)) {
            return Err(TransactionBalanceError::TransparentBalanceMismatch);
        }

        let entries = [
            Some((BundleType::TRANSPARENT, transparent_value_balance)),
            sapling_bundle
                .as_ref()
                .map(|b| (BundleType::SAPLING, *b.value_balance())),
            orchard_bundle
                .as_ref()
                .map(|b| (BundleType::ORCHARD, *b.value_balance())),
            ironwood_bundle
                .as_ref()
                .map(|b| (BundleType::IRONWOOD, *b.value_balance())),
            Some((BundleType::ZIP233_NSM, -zip233_amount)),
        ];
        // Five individually bounded deltas fit in i64. The intermediate sum
        // need not fit in ZatBalance even when the fee is in range.
        let total: i64 = entries
            .iter()
            .flatten()
            .map(|&(_, value)| i64::from(value))
            .sum();
        let fee = match fee {
            Some(fee) if i64::from(ZatBalance::from(fee)) == total => fee,
            Some(_) => return Err(TransactionBalanceError::ValueImbalance),
            None => Zatoshis::from_nonnegative_i64(total)
                .map_err(TransactionBalanceError::FeeOutOfRange)?,
        };
        let value_pool_deltas = ValuePoolDeltas::from_entries(
            entries
                .into_iter()
                .flatten()
                .chain([(BundleType::FEE, -fee)])
                .map(|(ty, value)| (BundleId::new(ty, BundleVariant::DEFAULT), value)),
        )
        .expect("derived entries have distinct bundle types");
        Ok(Self::from_parts_with_value_pool_deltas(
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
            None,
            BTreeMap::new(),
        )
        .expect("derived default-variant deltas and empty retained maps are consistent"))
    }

    // Legacy accounting leaves the fee implicit. Test strategies may also use
    // this path to generate structurally representable V7 data without a UTXO set.
    #[allow(clippy::too_many_arguments)]
    fn from_parts_deriving_shielded_deltas(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sprout_bundle: Option<sprout::Bundle>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        ironwood_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
    ) -> Self {
        let entries =
            Self::shielded_value_pool_deltas(sapling_bundle.as_ref(), orchard_bundle.as_ref());
        let entries = entries.chain(ironwood_bundle.as_ref().map(|b| {
            (
                BundleId::new(BundleType::IRONWOOD, BundleVariant::DEFAULT),
                *b.value_balance(),
            )
        }));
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
            sprout_bundle,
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
    /// Use this to preserve an existing delta map or construct a coinbase
    /// transaction. Use [`Self::from_parts_v7`] to derive and balance the map
    /// for a non-coinbase V7 transaction.
    /// This constructor preserves unbalanced maps for inspection;
    /// [`Self::freeze`] requires V7 deltas to sum to zero.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionPartsError`] for retained bundles with mismatched map
    /// keys, collision with a typed bundle slot, retained bundles before V7, or
    /// a typed or retained bundle whose value pool delta uses a different variant.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_with_value_pool_deltas(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        value_pool_deltas: zip248::ValuePoolDeltas,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sprout_bundle: Option<sprout::Bundle>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        ironwood_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        coinbase_bundle: Option<zip248::CoinbaseBundle>,
        uninterpreted_bundles: BTreeMap<BundleType, uninterpreted::Bundle>,
    ) -> Result<Self, TransactionPartsError> {
        let typed_slots = [
            (BundleType::TRANSPARENT, transparent_bundle.is_some()),
            (BundleType::COINBASE, coinbase_bundle.is_some()),
            (BundleType::SAPLING, sapling_bundle.is_some()),
            (BundleType::ORCHARD, orchard_bundle.is_some()),
            (BundleType::IRONWOOD, ironwood_bundle.is_some()),
        ];
        for &(slot, present) in &typed_slots {
            if present
                && let Some(delta_variant) = value_pool_deltas.bundle_variant(slot)
                && delta_variant != BundleVariant::DEFAULT
            {
                return Err(TransactionPartsError::ConflictingVariant {
                    bundle: BundleId::new(slot, BundleVariant::DEFAULT),
                    delta_variant,
                });
            }
        }
        if version != TxVersion::V7 && !uninterpreted_bundles.is_empty() {
            return Err(TransactionPartsError::RetainedBundlesRequireV7 { version });
        }
        for (&map_key, bundle) in &uninterpreted_bundles {
            let bundle = bundle.id();
            if map_key != bundle.bundle_type() {
                return Err(TransactionPartsError::RetainedBundleKeyMismatch { map_key, bundle });
            }
            if let Some(delta_variant) = value_pool_deltas.bundle_variant(map_key)
                && delta_variant != bundle.bundle_variant()
            {
                return Err(TransactionPartsError::ConflictingVariant {
                    bundle,
                    delta_variant,
                });
            }
        }
        if let Some(bundle) = v7_retained_bundle_collision(&typed_slots, &uninterpreted_bundles) {
            return Err(TransactionPartsError::TypedBundleCollision { bundle });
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
                .is_none_or(|bundle| !bundle.has_inputs())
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

    /// Returns the interpreted transparent bundle.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    pub fn transparent_bundle(&self) -> Option<&transparent::Bundle<A::TransparentAuth, Zatoshis>> {
        self.transparent_bundle.as_ref()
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

    pub fn sprout_bundle(&self) -> Option<&sprout::Bundle> {
        self.sprout_bundle.as_deref()
    }

    /// Returns the interpreted Sapling bundle.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    pub fn sapling_bundle(&self) -> Option<&sapling::Bundle<A::SaplingAuth, ZatBalance>> {
        self.sapling_bundle.as_deref()
    }

    /// Returns the interpreted Orchard bundle.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    pub fn orchard_bundle(&self) -> Option<&orchard::Bundle<A::OrchardAuth, ZatBalance>> {
        self.orchard_bundle.as_deref()
    }

    /// Returns the interpreted Ironwood bundle.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    ///
    /// The Ironwood bundle acts on the *Ironwood pool* using the Orchard
    /// protocol, so it has the same type as the Orchard bundle.
    /// [ZIP 248 §Orchard Protocol Bundles](https://zips.z.cash/zip-0248#orchard-protocol-bundles)
    pub fn ironwood_bundle(&self) -> Option<&orchard::Bundle<A::OrchardAuth, ZatBalance>> {
        self.ironwood_bundle.as_deref()
    }

    /// Returns the ZIP 248 value pool deltas.
    pub fn value_pool_deltas(&self) -> &zip248::ValuePoolDeltas {
        &self.value_pool_deltas
    }

    /// Returns bundle components not interpreted as typed data.
    ///
    /// Entries retain their exact type and variant identifiers, effects, and any
    /// authorizing data.
    pub fn uninterpreted_bundles(&self) -> &BTreeMap<BundleType, uninterpreted::Bundle> {
        &self.uninterpreted_bundles
    }

    /// Removes and returns the Sapling bundle, if present.
    ///
    /// Lets the transaction builder move a bundle out to authorize it, rather
    /// than cloning one it is about to replace.
    #[cfg(feature = "circuits")]
    pub(crate) fn take_sapling(&mut self) -> Option<sapling::Bundle<A::SaplingAuth, ZatBalance>> {
        self.sapling_bundle.take().map(|bundle| *bundle)
    }

    /// Removes and returns the Orchard bundle, if present.
    #[cfg(feature = "circuits")]
    pub(crate) fn take_orchard(&mut self) -> Option<orchard::Bundle<A::OrchardAuth, ZatBalance>> {
        self.orchard_bundle.take().map(|bundle| *bundle)
    }

    /// Removes and returns the Ironwood bundle, if present.
    #[cfg(feature = "circuits")]
    pub(crate) fn take_ironwood(&mut self) -> Option<orchard::Bundle<A::OrchardAuth, ZatBalance>> {
        self.ironwood_bundle.take().map(|bundle| *bundle)
    }

    /// Returns the ZIP 233 NSM amount, defaulting to zero if absent.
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
    pub fn fee_paid<E, F>(&self, get_prevout: F) -> Result<Option<Zatoshis>, E>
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

        let transparent_balance = self.transparent_bundle.as_ref().map_or_else(
            || Ok(Some(ZatBalance::zero())),
            |b| components::transparent::value_balance(b, get_prevout),
        )?;

        transparent_balance
            .map(|transparent_balance| {
                let value_balances = [
                    transparent_balance,
                    self.sprout_bundle.as_ref().map_or_else(
                        || Ok(ZatBalance::zero()),
                        |b| b.value_balance().ok_or(BalanceError::Overflow),
                    )?,
                    self.sapling_bundle
                        .as_ref()
                        .map_or_else(ZatBalance::zero, |b| *b.value_balance()),
                    self.orchard_bundle
                        .as_ref()
                        .map_or_else(ZatBalance::zero, |b| *b.value_balance()),
                    self.ironwood_bundle
                        .as_ref()
                        .map_or_else(ZatBalance::zero, |b| *b.value_balance()),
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
                    -ZatBalance::from(self.zip233_amount()),
                ];

                let overall_balance = value_balances
                    .iter()
                    .sum::<Option<_>>()
                    .ok_or(BalanceError::Overflow)?;

                Zatoshis::try_from(overall_balance).map_err(|_| BalanceError::Underflow)
            })
            .transpose()
            .map_err(E::from)
    }

    /// Computes this transaction's digests using the provided digest strategy.
    ///
    /// [`txid::TxIdDigester`] builds a complete digest tree for every version
    /// and is the strategy that [`Self::txid_digests`] uses; other digesters,
    /// such as `txid::BlockTxCommitmentDigester`, build digests of a subset of
    /// the transaction's data.
    ///
    /// V6 and later transactions include the Ironwood bundle digest as a separate
    /// Orchard-shaped digest with Ironwood personalization. Earlier transaction
    /// versions do not include Ironwood in their digest.
    ///
    /// Returns an error if version 7 fields are structurally inconsistent with
    /// their wire encoding, an effecting payload exceeds the per-entry size
    /// limit, or a required retained bundle digest is missing or is not 32 bytes.
    /// Also returns an error if the Sapling spends of a version 5 or 6
    /// transaction have different known anchors.
    /// This does not check consensus or require pruned authorization data.
    /// Pre-v7 transactions do not consult `provider`.
    pub fn digest<D: TransactionDigest<A>>(
        &self,
        digester: D,
        provider: &impl BundleDigestProvider,
    ) -> Result<D::Digest, V7DigestError> {
        if self.version != TxVersion::V7
            && self.transparent_bundle.as_ref().is_some_and(|b| b.has_pq())
        {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        let version = self.version;
        if version == TxVersion::V7 {
            self.check_v7_representability()?;
        } else if self.has_inconsistent_sapling_anchors(version) {
            return Err(V7DigestError::InconsistentSaplingAnchors);
        }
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
    /// version: [ZIP 248] for v7, [ZIP 244] (with the [ZIP 229] Ironwood
    /// extension for v6) otherwise.
    ///
    /// These are the digests that signature hashes must commit to. They are
    /// the same tree that [`txid::TxIdDigester`] produces, so for v7 they
    /// include the value pool delta and coinbase digests.
    ///
    /// [ZIP 229]: https://zips.z.cash/zip-0229
    /// [ZIP 244]: https://zips.z.cash/zip-0244
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    ///
    /// # Errors
    /// Propagates errors from [`Self::digest`], including inconsistent
    /// Sapling anchors in versions 5 through 7.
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
    /// `f_orchard` is also applied to the Ironwood bundle because Ironwood is
    /// represented with the Orchard bundle type.
    /// Pre-v7 shielded deltas are derived again from the mapped bundles; v7 deltas
    /// are preserved and must remain consistent with the mapped bundles.
    pub fn map_bundles<B: Authorization>(
        self,
        f_transparent: impl FnOnce(
            Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        ) -> Option<transparent::Bundle<B::TransparentAuth, Zatoshis>>,
        f_sapling: impl FnOnce(
            Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        ) -> Option<sapling::Bundle<B::SaplingAuth, ZatBalance>>,
        mut f_orchard: impl FnMut(
            Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        ) -> Option<orchard::Bundle<B::OrchardAuth, ZatBalance>>,
    ) -> TransactionData<B> {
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
            ironwood_bundle: f_orchard(self.ironwood_bundle.map(|b| *b)).map(Box::new),
            coinbase_bundle: self.coinbase_bundle,
            uninterpreted_bundles: self.uninterpreted_bundles,
        };
        data.refresh_legacy_shielded_deltas();
        data
    }

    /// Maps the bundles from one type to another with fallible closures.
    ///
    /// This shouldn't be necessary for most use cases; it is provided for handling the
    /// transaction extraction logic in the `pczt` crate.
    ///
    /// `f_orchard` is also applied to the Ironwood bundle because Ironwood is
    /// represented with the Orchard bundle type.
    /// Pre-v7 shielded deltas are derived again from the mapped bundles; v7 deltas
    /// are preserved and must remain consistent with the mapped bundles.
    pub fn try_map_bundles<B: Authorization, E>(
        self,
        f_transparent: impl FnOnce(
            Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        ) -> Result<
            Option<transparent::Bundle<B::TransparentAuth, Zatoshis>>,
            E,
        >,
        f_sapling: impl FnOnce(
            Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        )
            -> Result<Option<sapling::Bundle<B::SaplingAuth, ZatBalance>>, E>,
        mut f_orchard: impl FnMut(
            Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        )
            -> Result<Option<orchard::Bundle<B::OrchardAuth, ZatBalance>>, E>,
    ) -> Result<TransactionData<B>, E> {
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
            ironwood_bundle: f_orchard(self.ironwood_bundle.map(|b| *b))?.map(Box::new),
            coinbase_bundle: self.coinbase_bundle,
            uninterpreted_bundles: self.uninterpreted_bundles,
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
                self.sapling_bundle.as_ref().map(|b| *b.value_balance()),
            ),
            (
                BundleType::ORCHARD,
                self.orchard_bundle.as_ref().map(|b| *b.value_balance()),
            ),
            (
                BundleType::IRONWOOD,
                self.ironwood_bundle.as_ref().map(|b| *b.value_balance()),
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

    /// Maps authorization while preserving anchor representations.
    ///
    /// Use [`Self::map_bundles`] to change the anchor representation.
    pub fn map_authorization<B: Authorization>(
        self,
        f_transparent: impl transparent::MapAuth<A::TransparentAuth, B::TransparentAuth>,
        mut f_sapling: impl sapling_serialization::MapAuth<A::SaplingAuth, B::SaplingAuth>,
        mut f_orchard: impl orchard_serialization::MapAuth<A::OrchardAuth, B::OrchardAuth>,
    ) -> TransactionData<B>
    where
        B::SaplingAuth: sapling::bundle::Authorization<
                Anchor = <A::SaplingAuth as sapling::bundle::Authorization>::Anchor,
            >,
        B::OrchardAuth: orchard::bundle::Authorization<
                Anchor = <A::OrchardAuth as orchard::bundle::Authorization>::Anchor,
            >,
    {
        let mut map_sapling = |sb: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>| {
            sb.map(|b| {
                Box::new(b.map_authorization(
                    &mut f_sapling,
                    |f, p| f.map_spend_proof(p),
                    |f, p| f.map_output_proof(p),
                    |f, s| f.map_auth_sig(s),
                    |f, a| f.map_authorization(a),
                ))
            })
        };
        // Applied to the Orchard bundle and then to the Ironwood bundle: both
        // are Orchard protocol bundles.
        let mut map_orchard = |ob: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>| {
            ob.map(|b| {
                Box::new(b.map_authorization(
                    &mut f_orchard,
                    |f, _, s| f.map_spend_auth(s),
                    |f, a| f.map_authorization(a),
                ))
            })
        };

        TransactionData {
            version: self.version,
            consensus_branch_id: self.consensus_branch_id,
            lock_time: self.lock_time,
            expiry_height: self.expiry_height,
            value_pool_deltas: self.value_pool_deltas,
            transparent_bundle: self
                .transparent_bundle
                .map(|b| b.map_authorization(f_transparent)),
            sprout_bundle: self.sprout_bundle,
            sapling_bundle: map_sapling(self.sapling_bundle.map(|bundle| *bundle)),
            orchard_bundle: map_orchard(self.orchard_bundle.map(|bundle| *bundle)),
            ironwood_bundle: map_orchard(self.ironwood_bundle.map(|bundle| *bundle)),
            coinbase_bundle: self.coinbase_bundle,
            uninterpreted_bundles: self.uninterpreted_bundles,
        }
    }
}

impl<A: Authorization> TransactionData<A> {
    pub fn sapling_value_balance(&self) -> ZatBalance {
        self.sapling_bundle
            .as_ref()
            .map_or(ZatBalance::zero(), |b| *b.value_balance())
    }
}

impl TransactionData<EffectsOnly> {
    /// Projects version 7 wire data into typed transaction effects.
    ///
    /// Supplied authorization data is discarded, including anchors and opaque
    /// entries. Unsupported bundle variants and unknown types retain their exact
    /// identifiers and payloads. Keep [`TransactionBytes`] for
    /// lossless retention. No transaction-local consensus validation is performed.
    /// Use [`Transaction::from_effects`] to cache the projected transaction's identifier.
    ///
    /// The encoded branch ID is used. Transparent previous outputs are not in
    /// the transaction encoding; supply them to [`sighash::V7SighashData::from_transaction`]
    /// before computing signature hashes for a transaction with transparent inputs.
    ///
    /// # Errors
    ///
    /// Returns [`EffectsBytesError::UnsupportedVersion`] for a non-v7 encoding,
    /// [`EffectsBytesError::UnrecognizedBranchId`] for an unknown encoded branch ID,
    /// or [`EffectsBytesError::Conversion`] for invalid supported effecting fields
    /// or amounts outside the typed monetary range. Authorizing data is not required,
    /// but explicit unsupported `sighashInfo` in a recognized bundle is a conversion
    /// error. Anchors, proofs, and signatures are not interpreted.
    pub fn from_effects_bytes(bytes: TransactionBytes) -> Result<Self, EffectsBytesError> {
        let version = bytes.version();
        let lock_time = bytes.lock_time();
        let expiry_height = bytes.expiry_height();
        let raw_branch_id = bytes.raw_consensus_branch_id();
        let TransactionBodyBytes::V7(body) = bytes.into_body() else {
            return Err(EffectsBytesError::UnsupportedVersion(version));
        };
        let raw_branch_id = raw_branch_id.expect("version 7 encodes a consensus branch ID");
        let branch_id = BranchId::try_from(raw_branch_id).map_err(|_| {
            EffectsBytesError::UnrecognizedBranchId {
                branch_id: raw_branch_id,
            }
        })?;
        if let Some(auth) = body
            .auth_bundles()
            .iter()
            .find(|auth| auth.has_unsupported_sighash_info())
        {
            return Err(V7ConversionError::UnsupportedSighashInfo {
                bundle: auth.digest_key(),
            }
            .into());
        }
        let value_pool_deltas = body
            .to_value_pool_deltas()
            .map_err(V7ConversionError::from)?;
        let mut transparent_bundle = None;
        let mut coinbase_bundle = None;
        let mut sapling_bundle = None;
        let (mut orchard_bundle, mut ironwood_bundle) = (None, None);
        let mut uninterpreted = BTreeMap::new();
        for effects in body.into_effect_bundles() {
            let bundle = effects.digest_key();
            let invalid_payload = |source| V7ConversionError::InvalidPayload { bundle, source };
            match effects {
                V7EffectBundleBytes::Transparent(effects) => {
                    transparent_bundle = effects.into_effects().map_err(invalid_payload)?;
                }
                V7EffectBundleBytes::Coinbase(effects) => {
                    coinbase_bundle = Some(effects.to_coinbase_bundle().map_err(invalid_payload)?);
                }
                V7EffectBundleBytes::Sapling(effects) => {
                    sapling_bundle = Some(
                        sapling_serialization::effects_from_v7_bytes(
                            &effects,
                            value_pool_deltas
                                .value_delta(BundleType::SAPLING)
                                .unwrap_or(ZatBalance::zero()),
                        )
                        .map_err(invalid_payload)?,
                    );
                }
                V7EffectBundleBytes::Orchard(effects) => {
                    orchard_bundle = Some(
                        orchard_serialization::effects_from_v7_bytes(
                            &effects,
                            value_pool_deltas
                                .value_delta(BundleType::ORCHARD)
                                .unwrap_or(ZatBalance::zero()),
                            orchard::bundle::BundleVersion::orchard_v3(),
                        )
                        .map_err(invalid_payload)?,
                    );
                }
                V7EffectBundleBytes::Ironwood(effects) => {
                    ironwood_bundle = Some(
                        orchard_serialization::effects_from_v7_bytes(
                            &effects,
                            value_pool_deltas
                                .value_delta(BundleType::IRONWOOD)
                                .unwrap_or(ZatBalance::zero()),
                            orchard::bundle::BundleVersion::ironwood_v3(),
                        )
                        .map_err(invalid_payload)?,
                    );
                }
                effects => {
                    uninterpreted.insert(
                        bundle.bundle_type(),
                        uninterpreted::Bundle::from_parts(effects, None)
                            .map_err(V7ConversionError::from)?,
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
        .map_err(|error| V7ConversionError::from(error).into())
    }
}

impl TransactionData<Authorized> {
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
    /// [`EffectsTransactionError::InconsistentData`] for bundle types or value
    /// balances inconsistent with the transaction format, or
    /// [`EffectsTransactionError::UnsupportedSighashInfo`] if authorization includes
    /// unsupported V7 signature-hash declarations.
    pub fn into_effects(self) -> Result<TransactionData<EffectsOnly>, EffectsTransactionError> {
        if matches!(
            self.version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            return Err(EffectsTransactionError::UnsupportedVersion(self.version));
        }
        self.validate_effects_version_consistency(self.version)
            .map_err(EffectsTransactionError::InconsistentData)?;
        if let Some(auth) = self
            .uninterpreted_bundles
            .values()
            .filter_map(uninterpreted::Bundle::auth)
            .find(|auth| auth.has_unsupported_sighash_info())
        {
            return Err(EffectsTransactionError::UnsupportedSighashInfo(
                auth.digest_key(),
            ));
        }
        let retain_anchors = self.version == TxVersion::V5;

        Ok(TransactionData {
            version: self.version,
            consensus_branch_id: self.consensus_branch_id,
            lock_time: self.lock_time,
            expiry_height: self.expiry_height,
            value_pool_deltas: self.value_pool_deltas,
            transparent_bundle: self
                .transparent_bundle
                .map(|bundle| bundle.map_authorization_with(|_| (), |_| transparent::EffectsOnly)),
            sprout_bundle: None,
            sapling_bundle: self.sapling_bundle.map(|bundle| {
                Box::new((*bundle).map_authorization_with_anchor(
                    (),
                    |_, anchor| retain_anchors.then_some(anchor),
                    |_, _| (),
                    |_, _| (),
                    |_, _| (),
                    |_, _| sapling::bundle::EffectsOnly,
                ))
            }),
            orchard_bundle: self.orchard_bundle.map(|bundle| {
                Box::new((*bundle).map_authorization_with_anchor(
                    &mut (),
                    |_, anchor| retain_anchors.then_some(anchor),
                    |_, _, _| (),
                    |_, _| orchard::bundle::EffectsOnly,
                ))
            }),
            ironwood_bundle: self.ironwood_bundle.map(|bundle| {
                Box::new((*bundle).map_authorization_with_anchor(
                    &mut (),
                    |_, anchor| retain_anchors.then_some(anchor),
                    |_, _, _| (),
                    |_, _| orchard::bundle::EffectsOnly,
                ))
            }),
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
}

impl<A: Authorization> TransactionData<A> {
    /// Returns whether the known Sapling anchors conflict with the requested body
    /// encoding. Signing and effects-only states may omit anchors.
    fn has_inconsistent_sapling_anchors(&self, body_version: TxVersion) -> bool {
        match body_version {
            // Earlier versions have no Sapling spends. Version 4 stores an anchor per spend.
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => return false,
            TxVersion::V5 | TxVersion::V6 | TxVersion::V7 => {}
        }

        self.sapling_bundle.as_ref().is_some_and(|bundle| {
            let mut anchors = bundle
                .shielded_spends()
                .iter()
                .filter_map(|spend| -> Option<jubjub::Base> { (*spend.anchor()).into() });
            anchors
                .next()
                .is_some_and(|first| anchors.any(|anchor| anchor != first))
        })
    }

    /// Checks consistency of the typed and retained fields with the version 7
    /// encoding, without requiring authorization or applying consensus rules.
    fn check_v7_representability(&self) -> Result<(), V7DigestError> {
        bytes::validate_v7_branch_id(Some(self.consensus_branch_id.into()))
            .map_err(|_| V7DigestError::ZeroConsensusBranchId)?;
        if self.sprout_bundle.is_some() || self.v7_bundle_version_mismatch().is_some() {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        if let Some(bundle_type) = self.empty_v7_effect_bundle() {
            return Err(V7DigestError::EmptyEffectBundle { bundle_type });
        }
        if let Some((bundle_type, balance, delta)) = self.v7_shielded_balance_mismatch() {
            return Err(V7DigestError::ShieldedValueBalanceMismatch {
                bundle_type,
                balance,
                delta,
            });
        }

        let typed_slots = [
            (BundleType::TRANSPARENT, self.transparent_bundle.is_some()),
            (BundleType::COINBASE, self.coinbase_bundle.is_some()),
            (BundleType::SAPLING, self.sapling_bundle.is_some()),
            (BundleType::ORCHARD, self.orchard_bundle.is_some()),
            (BundleType::IRONWOOD, self.ironwood_bundle.is_some()),
        ];
        if let Some(key) = v7_retained_bundle_collision(&typed_slots, &self.uninterpreted_bundles) {
            return Err(V7DigestError::DuplicateBundleType { key });
        }
        for (bundle_type, present) in typed_slots {
            if present
                && let Some(variant) = self.value_pool_deltas.bundle_variant(bundle_type)
                && variant != BundleVariant::DEFAULT
            {
                return Err(V7DigestError::ConflictingValuePoolDeltaVariant {
                    key: BundleId::new(bundle_type, variant),
                });
            }
        }
        for bundle in self.uninterpreted_bundles.values() {
            // An entry can have a recognized byte codec even when it has no
            // typed bundle. The pair's identifiers and correspondence were
            // checked when the retained bundle was constructed.
            bundle
                .effects()
                .validate()
                .map_err(|_| V7DigestError::InvalidRetainedEffects { key: bundle.id() })?;
            bundle.effects().check_payload_size()?;
        }

        if self.has_inconsistent_sapling_anchors(TxVersion::V7) {
            return Err(V7DigestError::InconsistentSaplingAnchors);
        }
        bytes::check_v7_typed_effect_payload_sizes(self)
    }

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
    /// derivable entry remains valid for pre-v7 formats. For version 7, each
    /// present shielded bundle's balance must equal its map entry, with an
    /// absent entry interpreted as zero.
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
            return self
                .check_v7_representability()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error));
        }
        if self.transparent_bundle.as_ref().is_some_and(|b| b.has_pq()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PQ coins require the version 7 transaction format",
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

        if self.coinbase_bundle.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a coinbase bundle requires the version 7 transaction format",
            ));
        }

        if self.has_inconsistent_sapling_anchors(body_version) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the transaction body version requires every Sapling spend to share one anchor",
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
                BundleType::SAPLING => self.sapling_bundle.as_ref().map(|b| *b.value_balance()),
                BundleType::ORCHARD => self.orchard_bundle.as_ref().map(|b| *b.value_balance()),
                BundleType::IRONWOOD => self.ironwood_bundle.as_ref().map(|b| *b.value_balance()),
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
                            "value pool delta for bundleType {} has no corresponding bundle",
                            bundle_type.to_u64()
                        ),
                    ));
                }
            }
        }

        Ok(())
    }
}

impl TransactionData<Authorized> {
    /// Builds the version 7 (ZIP 248) body of this transaction.
    ///
    /// The typed fields must first pass [`Self::check_v7_representability`].
    fn v7_body(&self) -> io::Result<V7TransactionBodyBytes> {
        self.reject_unrecognized_bundles()?;
        let value_pool_deltas = self.value_pool_deltas.to_wire_entries();
        let mut effect_bundles = Vec::new();
        let mut auth_bundles = Vec::new();
        if let Some(bundle) = &self.transparent_bundle {
            let bundle = TransparentBundleBytes::from_bundle(bundle, self.lock_time());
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
        if let Some(bundle) = &self.sapling_bundle {
            effect_bundles.push(V7EffectBundleBytes::Sapling(
                V7SaplingBundleBytes::from_bundle(bundle),
            ));
            auth_bundles.push(V7AuthBundleBytes::Sapling(V7SaplingAuthBytes::from_bundle(
                bundle,
            )?));
        }
        if let Some(bundle) = &self.orchard_bundle {
            let (effects, auth) = orchard_serialization::v7_bundle_to_bytes(bundle)?;
            effect_bundles.push(V7EffectBundleBytes::Orchard(effects));
            auth_bundles.push(V7AuthBundleBytes::Orchard(auth));
        }
        if let Some(bundle) = &self.ironwood_bundle {
            let (effects, auth) = orchard_serialization::v7_bundle_to_bytes(bundle)?;
            effect_bundles.push(V7EffectBundleBytes::Ironwood(effects));
            auth_bundles.push(V7AuthBundleBytes::Ironwood(auth));
        }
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
    /// zero), all value pool deltas must sum to zero, the consensus branch ID
    /// must be nonzero, and empty effecting bundles must be omitted.
    /// Retained effecting or authorizing byte entries are rejected.
    /// This does not check network activation or other contextual consensus
    /// rules; `check_v7_contextual_rules` requires an inclusion height.
    pub fn freeze(self) -> io::Result<Transaction> {
        self.reject_unrecognized_bundles()?;
        self.validate_effects_version_consistency(self.version)?;

        // A v7 body has additional structural invariants, such as one variant
        // per bundle type and the omission of empty effecting bundles. Build it
        // before the identifier is computed from the typed data, so that a
        // frozen transaction is always serializable as it stands.
        if self.version == TxVersion::V7 {
            self.v7_body()?;
            let sum = self.value_pool_deltas.sum();
            if sum != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    V7ConsensusError::ValueImbalance { sum },
                ));
            }
        }

        Transaction::from_data(self)
    }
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

/// Borrows an effecting entry or removes it from an owned conversion source,
/// leaving pairs with unsupported signature-hash information intact.
fn v7_effect_for_conversion<'a>(
    body: &mut Cow<'a, V7TransactionBodyBytes>,
    bundle_type: BundleType,
) -> Option<Cow<'a, V7EffectBundleBytes>> {
    if body
        .auth_bundle(bundle_type)
        .is_some_and(V7AuthBundleBytes::has_unsupported_sighash_info)
    {
        return None;
    }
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
) -> Result<BTreeMap<BundleType, uninterpreted::Bundle>, V7ConversionError> {
    let is_retained = |effects: &V7EffectBundleBytes, auth: Option<&V7AuthBundleBytes>| {
        matches!(effects, V7EffectBundleBytes::Opaque(_))
            || auth.is_some_and(V7AuthBundleBytes::has_unsupported_sighash_info)
    };
    let mut bundles = BTreeMap::new();
    match body {
        Cow::Borrowed(body) => {
            let mut auth = body.auth_bundles().iter().peekable();
            for effects in body.effect_bundles() {
                let bundle_type = effects.bundle_type();
                let auth = auth.next_if(|auth| auth.bundle_type() == bundle_type);
                if is_retained(effects, auth) {
                    bundles.insert(
                        bundle_type,
                        uninterpreted::Bundle::from_parts(effects.clone(), auth.cloned())?,
                    );
                }
            }
        }
        Cow::Owned(body) => {
            let (effects, auth) = body.into_bundles();
            let mut auth = auth.into_iter().peekable();
            for effects in effects {
                let bundle_type = effects.bundle_type();
                let auth = auth.next_if(|auth| auth.bundle_type() == bundle_type);
                if is_retained(&effects, auth.as_ref()) {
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

impl Transaction {
    /// Discards authorization while preserving the cached identifier.
    ///
    /// Uses [`TransactionData::into_effects`] without recomputing the identifier
    /// or requesting uninterpreted bundle digests.
    ///
    /// # Errors
    ///
    /// Returns the errors documented by [`TransactionData::into_effects`].
    pub fn into_effects(self) -> Result<Transaction<EffectsOnly>, EffectsTransactionError> {
        Ok(Transaction {
            txid: self.txid,
            data: self.data.into_effects()?,
        })
    }

    fn from_data(data: TransactionData<Authorized>) -> io::Result<Self> {
        match data.version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => Self::from_data_v4(data),
            TxVersion::V5 => Ok(Self::from_data_v5(data)),
            TxVersion::V6 => Ok(Self::from_data_v6(data)),
            // v7 is the ZIP 248 extensible format, not v6's flat layout.
            TxVersion::V7 => Self::from_data_v7(data, &())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        }
    }

    fn from_data_v4(data: TransactionData<Authorized>) -> io::Result<Self> {
        let mut tx = Transaction {
            txid: TxId::from_bytes([0; 32]),
            data,
        };
        let mut writer = HashWriter::default();
        tx.write(&mut writer)?;
        tx.txid = TxId::from_bytes(writer.into_hash().into());
        Ok(tx)
    }

    fn from_data_v5(data: TransactionData<Authorized>) -> Self {
        assert_eq!(data.version, TxVersion::V5);

        let txid = to_txid(
            data.version,
            data.consensus_branch_id,
            &data
                .digest(TxIdDigester, &())
                .expect("v5 has no retained bundles"),
        )
        .expect("is v5 tx");

        Transaction { txid, data }
    }

    fn from_data_v6(data: TransactionData<Authorized>) -> Self {
        assert_eq!(data.version, TxVersion::V6);

        let txid = to_txid(
            data.version,
            data.consensus_branch_id,
            &data
                .digest(TxIdDigester, &())
                .expect("v6 has no retained bundles"),
        )
        .expect("is v6 tx");

        Transaction { txid, data }
    }

    fn from_data_v7(
        data: TransactionData<Authorized>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, V7DigestError> {
        assert_eq!(data.version, TxVersion::V7);
        let txid = to_txid(
            data.version,
            data.consensus_branch_id,
            &data.digest(TxIdDigester, provider)?,
        )
        .expect("is v7 tx");

        Ok(Transaction { txid, data })
    }

    /// Reads a transaction from its wire encoding.
    ///
    /// Interprets supported bundles and computes the transaction identifier without
    /// transaction-local consensus validation. Known V7 bundles with unsupported
    /// signature-hash information are available through
    /// [`TransactionData::uninterpreted_bundles`] and prevent typed serialization.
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
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => Ok(Transaction {
                txid: TxId::from_bytes(legacy_hash),
                data,
            }),
            TxVersion::V7 => Self::from_data_v7(data, provider)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
            _ => Self::from_data(data),
        }
    }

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
    pub fn read_and_validate_v7<R: Read>(reader: R) -> Result<Self, V7ValidationError> {
        let bytes = TransactionBytes::read(reader)
            .map_err(|source| V7ValidationError::InvalidEncoding { source })?;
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
    pub fn read_and_validate_v7_at<R: Read, P: zcash_protocol::consensus::Parameters>(
        reader: R,
        params: &P,
        height: BlockHeight,
    ) -> Result<Self, V7ValidationError> {
        let bytes = TransactionBytes::read(reader)
            .map_err(|source| V7ValidationError::InvalidEncoding { source })?;
        bytes.validate_v7_at(params, height)
    }

    /// Interprets an already-validated version 7 body and computes its identifier.
    fn from_v7_body_ref(
        body: &V7TransactionBodyBytes,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
    ) -> Result<Self, V7ValidationError> {
        Self::from_data_v7(
            TransactionData::from_v7_body(
                Cow::Borrowed(body),
                consensus_branch_id,
                lock_time,
                expiry_height,
            )
            .map_err(|source| V7ValidationError::InvalidBundle { source })?,
            &(),
        )
        .map_err(V7ValidationError::Digest)
    }
}

impl TransactionData<Authorized> {
    /// Interprets byte-layer data without computing an identifier or freezing it.
    ///
    /// Unsupported v7 payloads are retained as bytes, including both components
    /// of a bundle with unsupported signature-hash information. No
    /// transaction-local consensus validation is performed.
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
                let transparent_bundle = transparent.into_authorized()?;
                let sprout_bundle = sprout.map(SproutBundleBytes::into_bundle).transpose()?;
                let sapling_bundle = match sapling {
                    Some(sapling) => sapling.to_authorized(binding_sig)?,
                    None => None,
                };

                Ok(Self::from_parts_deriving_shielded_deltas(
                    version,
                    consensus_branch_id,
                    lock_time,
                    expiry_height,
                    Zatoshis::ZERO,
                    transparent_bundle,
                    sprout_bundle,
                    sapling_bundle,
                    None,
                    None,
                ))
            }
            TransactionBodyBytes::V5(body) => {
                let consensus_branch_id = wire_branch_id.expect("v5 encodes a consensus branch ID");
                let (transparent, sapling, orchard) = body.into_parts();
                let transparent_bundle = transparent.into_authorized()?;
                let sapling_bundle = sapling
                    .as_ref()
                    .map(SaplingBundleBytes::to_authorized)
                    .transpose()?;
                let orchard_bundle = orchard
                    .map(|bundle| {
                        bundle.into_authorized(orchard_serialization::bundle_version_for_branch(
                            consensus_branch_id,
                            orchard::ValuePool::Orchard,
                        ))
                    })
                    .transpose()?;

                Ok(Self::from_parts_deriving_shielded_deltas(
                    version,
                    consensus_branch_id,
                    lock_time,
                    expiry_height,
                    Zatoshis::ZERO,
                    transparent_bundle,
                    None,
                    sapling_bundle,
                    orchard_bundle,
                    None,
                ))
            }
            TransactionBodyBytes::V6(body) => {
                let consensus_branch_id = wire_branch_id.expect("v6 encodes a consensus branch ID");
                let (transparent, sapling, orchard, ironwood) = body.into_parts();
                let transparent_bundle = transparent.into_authorized()?;
                let sapling_bundle = sapling
                    .as_ref()
                    .map(SaplingBundleBytes::to_authorized)
                    .transpose()?;
                let orchard_bundle = orchard
                    .map(|bundle| {
                        bundle.into_authorized(orchard_serialization::bundle_version_for_branch(
                            consensus_branch_id,
                            orchard::ValuePool::Orchard,
                        ))
                    })
                    .transpose()?;
                let ironwood_bundle = ironwood
                    .map(|bundle| {
                        bundle.into_authorized(orchard_serialization::bundle_version_for_branch(
                            consensus_branch_id,
                            orchard::ValuePool::Ironwood,
                        ))
                    })
                    .transpose()?;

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
                .map_err(Into::into)
            }
        }
    }

    /// Interprets supported v7 bundles, moving owned buffers into typed or
    /// retained bundles as appropriate.
    fn from_v7_body(
        mut body: Cow<'_, V7TransactionBodyBytes>,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
    ) -> Result<Self, V7ConversionError> {
        if body.coinbase().is_some() && body.auth_bundle(BundleType::COINBASE).is_some() {
            return Err(V7ConversionError::CoinbaseAuthorization);
        }

        let value_pool_deltas = body.to_value_pool_deltas()?;
        let transparent_bundle = body
            .transparent()
            .is_some()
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
                TransparentBundleBytes::from_parts(effects, auth)
                    .and_then(TransparentBundleBytes::into_authorized)
                    .map_err(|source| {
                        V7ConversionError::invalid_payload(BundleType::TRANSPARENT, source)
                    })
            })
            .transpose()?
            .flatten();
        let coinbase_bundle = body
            .coinbase()
            .map(CoinbaseBundleBytes::to_coinbase_bundle)
            .transpose()
            .map_err(|source| V7ConversionError::invalid_payload(BundleType::COINBASE, source))?;
        let sapling_bundle = body
            .sapling()
            .is_some()
            .then(|| v7_effect_for_conversion(&mut body, BundleType::SAPLING))
            .flatten()
            .map(|effects| {
                let V7EffectBundleBytes::Sapling(effects) = effects.as_ref() else {
                    unreachable!("only interpreted Sapling effects are converted");
                };
                let auth = v7_auth_for_conversion(&mut body, BundleType::SAPLING).ok_or(
                    V7ConversionError::MissingAuthorization {
                        bundle_type: BundleType::SAPLING,
                    },
                )?;
                let V7AuthBundleBytes::Sapling(auth) = auth.as_ref() else {
                    unreachable!("only interpreted Sapling authorizing data is converted");
                };
                auth.to_authorized(
                    effects,
                    value_pool_deltas
                        .value_delta(BundleType::SAPLING)
                        .unwrap_or(ZatBalance::zero()),
                )
                .map_err(|source| V7ConversionError::invalid_payload(BundleType::SAPLING, source))
            })
            .transpose()?;
        let orchard_bundle = body
            .orchard()
            .is_some()
            .then(|| v7_effect_for_conversion(&mut body, BundleType::ORCHARD))
            .flatten()
            .map(|effects| {
                let V7EffectBundleBytes::Orchard(effects) = effects.as_ref() else {
                    unreachable!("only interpreted Orchard effects are converted");
                };
                let auth = v7_auth_for_conversion(&mut body, BundleType::ORCHARD).ok_or(
                    V7ConversionError::MissingAuthorization {
                        bundle_type: BundleType::ORCHARD,
                    },
                )?;
                let value_balance = value_pool_deltas
                    .value_delta(BundleType::ORCHARD)
                    .unwrap_or(ZatBalance::zero());
                let version = orchard_serialization::bundle_version_for_branch(
                    consensus_branch_id,
                    orchard::ValuePool::Orchard,
                );
                match auth {
                    Cow::Borrowed(V7AuthBundleBytes::Orchard(auth)) => {
                        auth.to_authorized(effects, value_balance, version)
                    }
                    Cow::Owned(V7AuthBundleBytes::Orchard(auth)) => {
                        auth.into_authorized(effects, value_balance, version)
                    }
                    _ => unreachable!("only interpreted Orchard authorizing data is converted"),
                }
                .map_err(|source| V7ConversionError::invalid_payload(BundleType::ORCHARD, source))
            })
            .transpose()?;
        let ironwood_bundle = body
            .ironwood()
            .is_some()
            .then(|| v7_effect_for_conversion(&mut body, BundleType::IRONWOOD))
            .flatten()
            .map(|effects| {
                let V7EffectBundleBytes::Ironwood(effects) = effects.as_ref() else {
                    unreachable!("only interpreted Ironwood effects are converted");
                };
                let auth = v7_auth_for_conversion(&mut body, BundleType::IRONWOOD).ok_or(
                    V7ConversionError::MissingAuthorization {
                        bundle_type: BundleType::IRONWOOD,
                    },
                )?;
                let value_balance = value_pool_deltas
                    .value_delta(BundleType::IRONWOOD)
                    .unwrap_or(ZatBalance::zero());
                let version = orchard_serialization::bundle_version_for_branch(
                    consensus_branch_id,
                    orchard::ValuePool::Ironwood,
                );
                match auth {
                    Cow::Borrowed(V7AuthBundleBytes::Ironwood(auth)) => {
                        auth.to_authorized(effects, value_balance, version)
                    }
                    Cow::Owned(V7AuthBundleBytes::Ironwood(auth)) => {
                        auth.into_authorized(effects, value_balance, version)
                    }
                    _ => unreachable!("only interpreted Ironwood authorizing data is converted"),
                }
                .map_err(|source| V7ConversionError::invalid_payload(BundleType::IRONWOOD, source))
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
            v7_retained_for_conversion(body)?,
        )
        .map_err(Into::into)
    }
}

impl Transaction {
    /// Converts this authorized transaction to its canonical wire representation.
    ///
    /// `body_version` selects the format of the body independently of the
    /// version header, as required by the version-specific `write_v*` methods.
    fn to_bytes(&self, body_version: TxVersion) -> io::Result<TransactionBytes> {
        self.reject_unrecognized_bundles()?;
        self.validate_effects_version_consistency(body_version)?;
        let transparent = || {
            self.transparent_bundle.as_ref().map_or_else(
                || Ok(LegacyTransparentBundleBytes::default()),
                LegacyTransparentBundleBytes::try_from,
            )
        };
        let consensus_branch_id = match body_version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => None,
            TxVersion::V5 | TxVersion::V6 => Some(u32::from(self.consensus_branch_id)),
            TxVersion::V7 => Some(u32::from(self.consensus_branch_id)),
        };
        let body = match body_version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                let sapling = match &self.sapling_bundle {
                    Some(bundle) if self.version.has_sapling() => {
                        Some(V4SaplingBundleBytes::from_bundle(bundle))
                    }
                    Some(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Sapling components may not be present if Sapling is not active.",
                        ));
                    }
                    None if self.version.has_sapling() => {
                        Some(V4SaplingBundleBytes::from_parts(0, vec![], vec![]))
                    }
                    None => None,
                };
                let sprout = self
                    .sprout_bundle
                    .as_deref()
                    .map(sprout::Bundle::to_bytes)
                    .transpose()?;
                let sapling_binding_sig = self
                    .sapling_bundle
                    .as_ref()
                    .map(|bundle| <[u8; 64]>::from(bundle.authorization().binding_sig));
                TransactionBodyBytes::Legacy(bytes::LegacyTransactionBodyBytes::from_parts(
                    transparent()?,
                    sapling,
                    sprout,
                    sapling_binding_sig,
                )?)
            }
            TxVersion::V5 => {
                let sapling = self
                    .sapling_bundle
                    .as_deref()
                    .map(SaplingBundleBytes::from_bundle);
                let orchard = self
                    .orchard_bundle
                    .as_deref()
                    .map(orchard_serialization::bundle_to_bytes)
                    .transpose()?;
                TransactionBodyBytes::V5(bytes::V5TransactionBodyBytes::from_parts(
                    transparent()?,
                    sapling,
                    orchard,
                ))
            }
            TxVersion::V6 => {
                if let Some(bundle) = &self.orchard_bundle {
                    orchard_serialization::check_v6_bundle_version(bundle.bundle_version())?;
                }
                if let Some(bundle) = &self.ironwood_bundle {
                    orchard_serialization::check_v6_bundle_version(bundle.bundle_version())?;
                }
                let sapling = self
                    .sapling_bundle
                    .as_deref()
                    .map(SaplingBundleBytes::from_bundle);
                let orchard = self
                    .orchard_bundle
                    .as_deref()
                    .map(orchard_serialization::bundle_to_bytes)
                    .transpose()?;
                let ironwood = self
                    .ironwood_bundle
                    .as_deref()
                    .map(orchard_serialization::bundle_to_bytes)
                    .transpose()?;
                TransactionBodyBytes::V6(bytes::V6TransactionBodyBytes::from_parts(
                    transparent()?,
                    sapling,
                    orchard,
                    ironwood,
                ))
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

    #[cfg(feature = "temporary-zcashd")]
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

        self.to_bytes(TxVersion::V4)?.write(writer)
    }

    pub fn write_transparent<W: Write>(&self, writer: W) -> io::Result<()> {
        if self.transparent_bundle.as_ref().is_some_and(|b| b.has_pq()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PQ data has no legacy transparent encoding",
            ));
        }
        let mut writer = writer;
        let (vin, vout) = self
            .transparent_bundle
            .as_ref()
            .map_or((&[][..], &[][..]), |bundle| (bundle.vin(), bundle.vout()));
        zcash_encoding::Vector::write(&mut writer, vin, |w, input| {
            components::transparent::write_txin(w, input)
        })?;
        zcash_encoding::Vector::write(&mut writer, vout, |w, output| {
            components::transparent::write_txout(w, output)
        })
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
        self.validate_effects_version_consistency(body_version)?;
        if body_version == TxVersion::V6 {
            for bundle in [
                self.orchard_bundle.as_deref(),
                self.ironwood_bundle.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                orchard_serialization::check_v6_bundle_version(bundle.bundle_version())?;
            }
        }
        self.write_v5_header(&mut writer)?;
        let sapling =
            |w: &mut W| sapling_serialization::write_v5_bundle(w, self.sapling_bundle.as_deref());
        let orchard =
            |w: &mut W| orchard_serialization::write_v5_bundle(self.orchard_bundle.as_deref(), w);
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
                |w| orchard_serialization::write_v6_bundle(self.ironwood_bundle.as_deref(), w),
            )
        }
    }

    /// Serializes this transaction in v7 (ZIP 248) wire format.
    ///
    /// [ZIP 248 §Transaction Format](https://zips.z.cash/zip-0248#transaction-format)
    pub fn write_v7<W: Write>(&self, writer: W) -> io::Result<()> {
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

    #[cfg(feature = "temporary-zcashd")]
    pub fn temporary_zcashd_write_v5_sapling<W: Write>(
        sapling_bundle: Option<&sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>,
        writer: W,
    ) -> io::Result<()> {
        sapling_serialization::write_v5_bundle(writer, sapling_bundle)
    }

    pub fn write_v5_sapling<W: Write>(&self, writer: W) -> io::Result<()> {
        sapling_serialization::write_v5_bundle(writer, self.sapling_bundle.as_deref())
    }

    /// Computes the authorizing-data commitment of this transaction.
    ///
    /// For version 7 this is the [ZIP 248] authorizing-data commitment; for
    /// earlier versions it is the [ZIP 244] or [ZIP 229] witness commitment.
    ///
    /// [ZIP 229]: https://zips.z.cash/zip-0229
    /// [ZIP 244]: https://zips.z.cash/zip-0244
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    ///
    /// Returns an error if a retained authorizing bundle needs a digest not
    /// supplied by `provider`, or if retained entries duplicate typed bundle slots.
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
    /// The V7 commitment to the count-prefixed PQ lists.
    pub(crate) pq_effects_digest: Option<A>,
}

impl<A> TransparentDigests<A> {
    /// Constructs pre-V7 transparent sub-digests.
    ///
    /// For V7, use [`Self::from_v7_parts`] instead.
    pub fn from_parts(prevouts_digest: A, sequence_digest: A, outputs_digest: A) -> Self {
        Self {
            prevouts_digest,
            sequence_digest,
            outputs_digest,
            lock_time: None,
            pq_effects_digest: None,
        }
    }

    /// Constructs V7 transparent sub-digests.
    ///
    /// The PQ commitment always covers both count-prefixed lists, even when
    /// empty. Supply `Some(lock_time)` exactly when either input list is nonempty.
    pub fn from_v7_parts(
        prevouts_digest: A,
        sequence_digest: A,
        outputs_digest: A,
        pq_effects_digest: A,
        lock_time: Option<u32>,
    ) -> Self {
        Self {
            prevouts_digest,
            sequence_digest,
            outputs_digest,
            lock_time,
            pq_effects_digest: Some(pq_effects_digest),
        }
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
pub trait TransactionDigest<A: Authorization> {
    type HeaderDigest;
    type TransparentDigest;
    type SaplingDigest;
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

    type Digest;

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
        transparent_bundle: Option<&transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        lock_time: u32,
    ) -> Self::TransparentDigest;

    /// Digests a Sapling bundle's effects in `version`.
    ///
    /// Returns an error if the bundle storage cannot represent that format's effects.
    fn digest_sapling(
        &self,
        version: TxVersion,
        sapling_bundle: Option<&sapling::Bundle<A::SaplingAuth, ZatBalance>>,
    ) -> Result<Self::SaplingDigest, V7DigestError>;

    /// Digests an Orchard bundle's effects in `version`.
    ///
    /// Returns an error if the bundle storage cannot represent that format's effects.
    fn digest_orchard(
        &self,
        version: TxVersion,
        orchard_bundle: Option<&orchard::Bundle<A::OrchardAuth, ZatBalance>>,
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
        ironwood_bundle: Option<&orchard::Bundle<A::OrchardAuth, ZatBalance>>,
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

/// Inconsistent parts supplied to [`TransactionData::from_parts_with_value_pool_deltas`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransactionPartsError {
    /// A retained bundle was stored under a different bundle type.
    RetainedBundleKeyMismatch {
        /// The map key used to store the retained bundle.
        map_key: BundleType,
        /// The identifier of the retained bundle.
        bundle: BundleId,
    },
    /// A typed or retained bundle disagrees with the variant in its value pool delta.
    ConflictingVariant {
        /// The identifier of the typed or retained bundle.
        bundle: BundleId,
        /// The variant in the value pool delta entry.
        delta_variant: BundleVariant,
    },
    /// A retained bundle duplicates the bundle type of a typed bundle.
    TypedBundleCollision {
        /// The identifier of the retained bundle.
        bundle: BundleId,
    },
    /// A transaction other than V7 included retained bundles.
    RetainedBundlesRequireV7 {
        /// The requested transaction version.
        version: TxVersion,
    },
}

impl fmt::Display for TransactionPartsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RetainedBundleKeyMismatch { map_key, bundle } => {
                write!(
                    f,
                    "retained bundle {bundle:?} is stored under bundle type {map_key}"
                )
            }
            Self::ConflictingVariant {
                bundle,
                delta_variant,
            } => {
                write!(
                    f,
                    "bundle {bundle:?} conflicts with value pool delta variant {delta_variant}"
                )
            }
            Self::TypedBundleCollision { bundle } => {
                write!(
                    f,
                    "retained bundle {bundle:?} duplicates a typed bundle slot"
                )
            }
            Self::RetainedBundlesRequireV7 { version } => {
                write!(
                    f,
                    "retained bundles require transaction version 7, not {version:?}"
                )
            }
        }
    }
}

impl core::error::Error for TransactionPartsError {}

/// Failure to project [`TransactionData<EffectsOnly>`] from wire data.
#[derive(Debug)]
#[non_exhaustive]
pub enum EffectsBytesError {
    /// Effects projection requires transaction version 7.
    UnsupportedVersion(TxVersion),
    /// The encoded consensus branch ID is not recognized.
    UnrecognizedBranchId {
        /// The raw `nConsensusBranchId` value.
        branch_id: u32,
    },
    /// The V7 body could not be represented as typed effects.
    Conversion(V7ConversionError),
}

impl fmt::Display for EffectsBytesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(f, "effects projection requires version 7, not {version:?}")
            }
            Self::UnrecognizedBranchId { branch_id } => {
                write!(f, "unrecognized consensus branch ID {branch_id:#010x}")
            }
            Self::Conversion(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for EffectsBytesError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Conversion(error) => Some(error),
            _ => None,
        }
    }
}

impl From<V7ConversionError> for EffectsBytesError {
    fn from(error: V7ConversionError) -> Self {
        Self::Conversion(error)
    }
}

/// Failure to represent a V7 wire body as typed transaction data.
#[derive(Debug)]
#[non_exhaustive]
pub enum V7ConversionError {
    /// A value pool delta is outside the typed monetary range.
    ValuePoolDelta(ValuePoolDeltaConversionError),
    /// A supported bundle's fields could not be interpreted.
    InvalidPayload {
        /// The identifier of the bundle being converted.
        bundle: BundleId,
        /// The error reported by the bundle codec.
        source: io::Error,
    },
    /// A variant-0 coinbase bundle has authorizing data.
    CoinbaseAuthorization,
    /// A shielded bundle is missing authorization needed for typed conversion.
    MissingAuthorization {
        /// The shielded bundle type.
        bundle_type: BundleType,
    },
    /// An effects-only projection would discard unsupported `sighashInfo`.
    UnsupportedSighashInfo {
        /// The identifier of the bundle declaring the unsupported information.
        bundle: BundleId,
    },
    /// Retained effecting and authorizing entries do not correspond.
    RetainedBundle(uninterpreted::Error),
    /// The converted parts are inconsistent with one another.
    InconsistentParts(TransactionPartsError),
}

impl V7ConversionError {
    fn invalid_payload(bundle_type: BundleType, source: io::Error) -> Self {
        Self::InvalidPayload {
            bundle: BundleId::new(bundle_type, BundleVariant::DEFAULT),
            source,
        }
    }
}

impl fmt::Display for V7ConversionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValuePoolDelta(error) => error.fmt(f),
            Self::InvalidPayload { bundle, source } => {
                write!(f, "invalid payload for bundle {bundle:?}: {source}")
            }
            Self::CoinbaseAuthorization => {
                f.write_str("variant-0 coinbase bundle cannot have typed authorizing data")
            }
            Self::MissingAuthorization { bundle_type } => {
                write!(f, "v7 bundle type {bundle_type} has no authorizing data")
            }
            Self::UnsupportedSighashInfo { bundle } => {
                write!(f, "cannot discard unsupported sighashInfo in {bundle:?}")
            }
            Self::RetainedBundle(error) => error.fmt(f),
            Self::InconsistentParts(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for V7ConversionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ValuePoolDelta(error) => Some(error),
            Self::InvalidPayload { source, .. } => Some(source),
            Self::RetainedBundle(error) => Some(error),
            Self::InconsistentParts(error) => Some(error),
            Self::CoinbaseAuthorization
            | Self::MissingAuthorization { .. }
            | Self::UnsupportedSighashInfo { .. } => None,
        }
    }
}

impl From<ValuePoolDeltaConversionError> for V7ConversionError {
    fn from(error: ValuePoolDeltaConversionError) -> Self {
        Self::ValuePoolDelta(error)
    }
}

impl From<uninterpreted::Error> for V7ConversionError {
    fn from(error: uninterpreted::Error) -> Self {
        Self::RetainedBundle(error)
    }
}

impl From<TransactionPartsError> for V7ConversionError {
    fn from(error: TransactionPartsError) -> Self {
        Self::InconsistentParts(error)
    }
}

impl From<V7ConversionError> for io::Error {
    fn from(error: V7ConversionError) -> Self {
        let kind = match &error {
            V7ConversionError::InvalidPayload { source, .. } => source.kind(),
            V7ConversionError::RetainedBundle(_) | V7ConversionError::InconsistentParts(_) => {
                io::ErrorKind::InvalidInput
            }
            _ => io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}

/// A V7 transaction map whose registry column is being checked.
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
#[derive(Debug)]
#[non_exhaustive]
pub enum V7ValidationError {
    /// The wire encoding could not be parsed.
    InvalidEncoding {
        /// The original read or parser error.
        source: io::Error,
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
        /// The unregistered bundle type.
        bundle_type: BundleType,
    },
    /// A bundle variant is not registered for its bundle type.
    UnknownBundleVariant {
        /// The bundle type with an unregistered variant.
        bundle_type: BundleType,
        /// The unregistered variant.
        bundle_variant: BundleVariant,
    },
    /// A reserved bundle type appears in a map.
    ReservedBundleType {
        /// The reserved bundle type.
        bundle_type: BundleType,
    },
    /// A bundle type appears in a map whose registry column is prohibited.
    ProhibitedBundleEntry {
        /// The bundle type prohibited in the map.
        bundle_type: BundleType,
        /// The map containing the prohibited entry.
        map: V7BundleMap,
    },
    /// A value pool delta entry has no corresponding effecting bundle.
    MissingEffectBundle {
        /// The bundle type without effects.
        bundle_type: BundleType,
    },
    /// A transparent effecting bundle with inputs has no authorizing data.
    MissingTransparentAuth {
        /// The number of transparent inputs.
        tx_in_count: usize,
    },
    /// A shielded effecting bundle has no authorizing data.
    MissingShieldedAuth {
        /// The shielded bundle type without authorization.
        bundle_type: BundleType,
    },
    /// A recognized bundle has unsupported signature-hash information.
    UnsupportedSighashInfo {
        /// The identifier of the bundle containing the information.
        bundle: BundleId,
    },
    /// The wire body could not be converted to typed transaction data.
    InvalidBundle {
        /// The typed conversion error.
        source: V7ConversionError,
    },
    /// The typed transaction identifier could not be computed.
    Digest(V7DigestError),
    /// A transaction-local consensus rule was violated.
    Consensus(V7ConsensusError),
}

impl core::fmt::Display for V7ValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidEncoding { source } => {
                write!(f, "invalid v7 transaction encoding: {source}")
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
            Self::UnsupportedSighashInfo { bundle } => write!(
                f,
                "unsupported signature-hash information in bundle ({}, {})",
                bundle.bundle_type(),
                bundle.bundle_variant(),
            ),
            Self::InvalidBundle { source } => {
                write!(f, "invalid v7 bundle: {source}")
            }
            Self::Digest(error) => write!(f, "{error}"),
            Self::Consensus(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for V7ValidationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidEncoding { source } => Some(source),
            Self::InvalidBundle { source } => Some(source),
            Self::Digest(error) => Some(error),
            Self::Consensus(error) => Some(error),
            _ => None,
        }
    }
}

/// Errors that can be returned by [`TransactionData::check_v7_consensus_rules`].
///
/// Each variant corresponds to a transaction-local consensus rule from
/// [ZIP 248] or the transaction rules it retains. Rules that require block or UTXO
/// context are not checked by this method and must be enforced by the consumer
/// when validating a block or resolving transparent inputs.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum V7ConsensusError {
    /// The transaction is not a version 7 transaction.
    NotV7,
    /// Retained bundles cannot be checked by this implementation.
    UnsupportedBundles,
    /// A PQ output uses a format/scheme pair not defined by the consensus rules.
    UndefinedPqOutputProtocol {
        /// The index within the PQ output list.
        index: usize,
        /// The encoded commitment format.
        format: transparent::pq::Format,
        /// The encoded scheme.
        scheme: transparent::pq::Scheme,
    },
    /// A PQ output value is outside the monetary range.
    InvalidPqOutputValue {
        /// The index within the PQ output list.
        index: usize,
    },
    /// A PQ input references the null outpoint.
    NullPqPrevout {
        /// The index within the PQ input list.
        index: usize,
    },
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
        /// The unregistered bundle type.
        bundle_type: BundleType,
    },
    /// A value pool delta entry names a bundle variant that is not registered
    /// for its bundle type.
    UnregisteredBundleVariant {
        /// The bundle type with an unregistered variant.
        bundle_type: BundleType,
        /// The unregistered variant.
        bundle_variant: BundleVariant,
    },
    /// A registered bundle type is unavailable at the supplied inclusion height.
    BundleNotActivated {
        /// The inactive bundle type.
        bundle_type: BundleType,
    },
    /// A value pool delta entry has no corresponding effecting bundle.
    MissingEffectBundle {
        /// The bundle type without effects.
        bundle_type: BundleType,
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
    /// only active from NU8, so the rule always applies. The Ironwood pool
    /// balance is unrestricted.)
    OrchardPoolBalanceNegative { value: ZatBalance },
    /// The Sapling pool balance is negative. ([ZIP 219] rule: from NU8 onward,
    /// `vSaplingPoolBalance` must be nonnegative. V7 is only active from NU8, so
    /// the rule always applies.)
    ///
    /// [ZIP 219]: https://zips.z.cash/zip-0219
    SaplingPoolBalanceNegative {
        /// The Sapling value pool delta.
        value: ZatBalance,
    },
    /// A coinbase transaction spends a transparent output. (Bundle-local
    /// rule: the transparent bundle of a coinbase transaction must have
    /// `tx_in_count = 0`.)
    CoinbaseTransparentInputs { tx_in_count: usize },
    /// A coinbase transaction has Sapling spends. (Bundle-local rule:
    /// `nSpendsSapling` must be 0 for coinbase transactions.)
    CoinbaseSaplingSpends { spend_count: usize },
    /// A coinbase transaction has Sapling outputs. ([ZIP 219] rule: from NU8
    /// onward, `nOutputsSapling` must be 0 for coinbase transactions, even for
    /// zero-valued outputs.)
    ///
    /// [ZIP 219]: https://zips.z.cash/zip-0219
    CoinbaseSaplingOutputs {
        /// The number of Sapling outputs.
        output_count: usize,
    },
    /// A coinbase transaction contains Orchard-pool actions, forbidden from NU6.3
    /// onward by the [transaction consensus rules](https://zips.z.cash/protocol/protocol.pdf#txnconsensus).
    CoinbaseOrchardActions,
    /// An Orchard-family bundle has actions but enables neither spends nor outputs.
    NoSpendsOrOutputs {
        /// The bundle whose flags are invalid.
        bundle_type: BundleType,
    },
    /// A transparent input refers to the null outpoint.
    NullPrevout,
    /// A transparent outpoint occurs more than once across the legacy and PQ input lists.
    DuplicateTransparentPrevout {
        /// The repeated outpoint.
        prevout: OutPoint,
    },
    /// The combined legacy and PQ output value exceeds the monetary range.
    TransparentOutputTotalOutOfRange,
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

/// Checks the rule of ZIP 248 (section "Shielded balance ranges") for the Orchard pool balance of a
/// V7 transaction: from NU6.3 onward, the balance must be nonnegative. V7 is only active from NU8, so
/// the rule always applies.
///
/// Returns [`V7ConsensusError::OrchardPoolBalanceNegative`] for a negative balance.
pub(crate) fn check_v7_orchard_pool_balance(value: ZatBalance) -> Result<(), V7ConsensusError> {
    if value < ZatBalance::zero() {
        Err(V7ConsensusError::OrchardPoolBalanceNegative { value })
    } else {
        Ok(())
    }
}

impl core::fmt::Display for V7ConsensusError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            V7ConsensusError::NotV7 => f.write_str("transaction is not a version 7 transaction"),
            V7ConsensusError::UnsupportedBundles => {
                f.write_str("transaction contains bundles this implementation cannot validate")
            }
            V7ConsensusError::UndefinedPqOutputProtocol {
                index,
                format,
                scheme,
            } => {
                write!(
                    f,
                    "PQ output {index} uses undefined format {}, scheme {}",
                    format.to_byte(),
                    scheme.to_byte()
                )
            }
            V7ConsensusError::InvalidPqOutputValue { index } => {
                write!(f, "PQ output {index} is outside the monetary range")
            }
            V7ConsensusError::NullPqPrevout { index } => {
                write!(f, "PQ input {index} references the null outpoint")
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
            V7ConsensusError::SaplingPoolBalanceNegative { value } => write!(
                f,
                "Sapling pool balance is negative ({})",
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
            V7ConsensusError::CoinbaseSaplingOutputs { output_count } => write!(
                f,
                "coinbase transaction has {output_count} Sapling output(s)"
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
            V7ConsensusError::DuplicateTransparentPrevout { prevout } => {
                write!(
                    f,
                    "transparent outpoint {prevout:?} is spent more than once"
                )
            }
            V7ConsensusError::TransparentDeltaMismatch => {
                f.write_str("transparent delta is inconsistent with the output total")
            }
            V7ConsensusError::TransparentOutputTotalOutOfRange => {
                f.write_str("combined transparent output value exceeds the monetary range")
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

impl core::error::Error for V7ConsensusError {}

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

impl<A: Authorization> TransactionData<A> {
    /// Checks transaction-local V7 rules and network availability at `height`.
    ///
    /// `height` is the actual containing or target block height, not the
    /// transaction's expiry height. This also checks that the encoded branch
    /// matches [`BranchId::for_height`]. Other block- and UTXO-context rules
    /// remain the caller's responsibility.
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
                return Err(V7ConsensusError::BundleNotActivated { bundle_type });
            }
        }
        Ok(())
    }

    /// Checks the transaction-local consensus rules from
    /// [ZIP 248 §Consensus Rules](https://zips.z.cash/zip-0248#consensus-rules).
    ///
    /// Checks registration and branch compatibility, balances, coinbase restrictions, expiry heights,
    /// Orchard-family flags, null and repeated transparent prevouts, PQ output protocol assignment,
    /// the combined transparent output range, and input/output presence. It also applies the
    /// [ZIP 219] rules: the Sapling pool balance must be nonnegative, and a coinbase transaction
    /// must contain no Sapling outputs.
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
    /// This does not verify proofs or signatures, detect repeated nullifiers,
    /// or enforce shielded spend, output, or action count limits. With transparent
    /// inputs, the consumer must check their actual values.
    ///
    /// [ZIP 219]: https://zips.z.cash/zip-0219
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
        if let Some(bundle) = &self.transparent_bundle {
            for (index, output) in bundle.pq_outputs().iter().enumerate() {
                check_pq_output_protocol(index, transparent::pq::Format::V0, output.scheme())?;
            }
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
                return Err(V7ConsensusError::UnregisteredBundleType { bundle_type });
            }
            if !bundle_variant.is_known() {
                return Err(V7ConsensusError::UnregisteredBundleVariant {
                    bundle_type,
                    bundle_variant: *bundle_variant,
                });
            }
            if zip248::bundle_registry_row(bundle_type).is_none_or(|row| !row.value_pool_deltas) {
                return Err(V7ConsensusError::UnregisteredBundleType { bundle_type });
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
                return Err(V7ConsensusError::MissingEffectBundle { bundle_type });
            }
        }

        // The Ironwood pool balance is unrestricted; the Sapling pool balance is
        // checked after the coinbase restrictions.
        if let Some(orchard_value) = self.value_pool_deltas.value_delta(BundleType::ORCHARD) {
            check_v7_orchard_pool_balance(orchard_value)?;
        }

        if is_coinbase {
            // [ZIP 248 §Bundle-local rules]: a coinbase transaction must not
            // spend any transparent output. The coinbase bundle replaces the
            // unspendable input that carried the block height in earlier
            // transaction versions.
            if let Some(transparent_bundle) = self.transparent_bundle.as_ref()
                && transparent_bundle.has_inputs()
            {
                return Err(V7ConsensusError::CoinbaseTransparentInputs {
                    tx_in_count: transparent_bundle.input_count(),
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

            // [ZIP 219 §Consensus rules]: from NU8 onward, a coinbase
            // transaction must not contain any Sapling outputs, including
            // zero-valued ones. V7 is only active from NU8, so the rule always
            // applies.
            if let Some(sapling_bundle) = self.sapling_bundle.as_ref()
                && !sapling_bundle.shielded_outputs().is_empty()
            {
                return Err(V7ConsensusError::CoinbaseSaplingOutputs {
                    output_count: sapling_bundle.shielded_outputs().len(),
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

        // [ZIP 219 §Consensus rules]: from NU8 onward, the Sapling pool balance
        // must be nonnegative, so no value enters the Sapling pool. V7 is only
        // active from NU8, so the rule always applies. Checked after the
        // coinbase restrictions so that a coinbase with Sapling outputs reports
        // the more specific error, as byte-level validation does.
        if let Some(sapling_value) = self.value_pool_deltas.value_delta(BundleType::SAPLING)
            && i64::from(sapling_value) < 0
        {
            return Err(V7ConsensusError::SaplingPoolBalanceNegative {
                value: sapling_value,
            });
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
        let sum = self.value_pool_deltas.sum();
        if sum != 0 {
            return Err(V7ConsensusError::ValueImbalance { sum });
        }

        // [ZIP 248 §Cross-bundle and chain-context rules]: input-side and
        // output-side conditions. Counts and flags are zero for an absent
        // bundle.
        let tx_in_count = self
            .transparent_bundle
            .as_ref()
            .map_or(0, |bundle| bundle.input_count());
        let tx_out_count = self
            .transparent_bundle
            .as_ref()
            .map_or(0, |bundle| bundle.output_count());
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
                .vin()
                .iter()
                .any(|input| input.prevout() == &OutPoint::NULL)
        }) {
            return Err(V7ConsensusError::NullPrevout);
        }
        if let Some(bundle) = &self.transparent_bundle {
            let mut prevouts = BTreeSet::new();
            for prevout in bundle.prevouts() {
                if !prevouts.insert(prevout) {
                    return Err(V7ConsensusError::DuplicateTransparentPrevout {
                        prevout: prevout.clone(),
                    });
                }
            }
        }
        let output_total = self
            .transparent_bundle
            .as_ref()
            .map_or(Some(Zatoshis::ZERO), |bundle| {
                bundle.output_values().sum::<Option<Zatoshis>>()
            })
            .ok_or(V7ConsensusError::TransparentOutputTotalOutOfRange)?;
        let output_total = i128::from(output_total.into_u64());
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

fn check_pq_output_protocol(
    index: usize,
    format: transparent::pq::Format,
    scheme: transparent::pq::Scheme,
) -> Result<(), V7ConsensusError> {
    // Format 0/Bonsai is defined from NU8, the first upgrade with V7.
    if format == transparent::pq::Format::V0 && scheme == transparent::pq::Scheme::BONSAI {
        Ok(())
    } else {
        Err(V7ConsensusError::UndefinedPqOutputProtocol {
            index,
            format,
            scheme,
        })
    }
}

#[cfg(test)]
mod v4_sapling_tests {
    use super::{
        BlockHeight, BranchId, Transaction, TransactionBodyBytes, TransactionBytes, TxVersion,
        V4SaplingBundleBytes, bytes::LegacyTransactionBodyBytes,
        bytes::LegacyTransparentBundleBytes,
    };
    use alloc::{vec, vec::Vec};
    use corez::io;
    use zcash_protocol::value::MAX_BALANCE;

    #[test]
    fn v4_empty_sapling_bundle_requires_zero_balance() {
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
            let typed = Transaction::read(&wire[..], BranchId::Sapling);
            if balance == 0 {
                let mut written = Vec::new();
                typed.unwrap().write(&mut written).unwrap();
                assert_eq!(written, wire);
            } else {
                assert_eq!(typed.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::*;

    use ::transparent::bundle::testing::{self as transparent};
    use zcash_protocol::{
        consensus::BranchId,
        value::{Zatoshis, testing::arb_zatoshis},
    };

    use super::{
        Authorized, Transaction, TransactionData, TxVersion,
        components::{
            orchard::testing::{self as orchard},
            sapling::testing::{self as sapling},
        },
    };

    use zcash_protocol::value::MAX_MONEY;

    pub use zcash_protocol::testing::arb_txid;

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
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(id) => arb_tx_version(id.assumed_rules()).boxed(),
        }
    }

    prop_compose! {
        pub fn arb_txdata(consensus_branch_id: BranchId)(
            version in arb_tx_version(consensus_branch_id)
        )(
            lock_time in any::<u32>(),
            expiry_height in any::<u32>(),
            zip233_amount in 0..=MAX_MONEY,
            transparent_bundle in transparent::arb_bundle(arb_zatoshis()),
            sapling_bundle in sapling::arb_bundle_for_version(version),
            orchard_bundle in orchard::arb_bundle_for_version(version),
            ironwood_bundle in orchard::arb_ironwood_bundle_for_version(version),
            version in Just(version),
        ) -> TransactionData<Authorized> {
            TransactionData::from_parts_deriving_shielded_deltas(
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
                None,
                sapling_bundle,
                orchard_bundle,
                ironwood_bundle,
            )
        }
    }

    prop_compose! {
        pub fn arb_tx(branch_id: BranchId)(tx_data in arb_txdata(branch_id)) -> Transaction {
            Transaction::from_data(tx_data).unwrap()
        }
    }
}
