//! Structs and methods for handling Zcash transactions.
//!
//! The wire layer ([`bytes`]) can retain unrecognized encodings without interpreting
//! them. The transaction layer selects each bundle's representation with [`Bundles`].
//! The `sapling` and `orchard` features add native shielded representations; neither
//! is needed to use checked byte-backed transactions.

#[cfg(all(feature = "sapling", feature = "orchard"))]
pub mod builder;
pub mod bytes;
pub mod coinbase;
pub mod components;
pub mod fees;
pub mod parts;
mod representation;
pub mod sighash;
mod sighash_v4;
mod sighash_v5;
mod sighash_v6;
mod sighash_v7;

pub mod txid;
pub mod uninterpreted;
pub mod util;
pub mod zip248;

#[cfg(test)]
mod capability_contract_tests {
    use alloc::{collections::BTreeMap, vec};
    use core::error::Error;

    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        value::ZatBalance,
    };

    use super::{
        TransactionData, TxVersion, V7ConsensusError,
        bytes::{OrchardActionBytes, V7OrchardBundleBytes},
        parts::{Absent, BundleSet, V7ByteOrchardEffects, V7ShieldedEffects},
        zip248::{V7DigestError, ValuePoolDeltas},
    };

    fn zero_bytes<const N: usize>() -> [u8; N] {
        [0; N]
    }

    #[test]
    fn local_rules_check_raw_effect_encodability_before_rule_facts() {
        type Selection = BundleSet<Absent, Absent, Absent, V7ByteOrchardEffects, Absent>;
        // Both defined flags are set so the masked rule facts allow input and output.
        const RESERVED_FLAGS: u8 = 0x83;
        let action = OrchardActionBytes::from_parts(
            zero_bytes(),
            zero_bytes(),
            zero_bytes(),
            zero_bytes(),
            zero_bytes(),
            zero_bytes(),
            zero_bytes(),
        );
        let data = TransactionData::<Selection>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(0),
            ValuePoolDeltas::empty(),
            None,
            None,
            None,
            Some(V7ShieldedEffects::new(
                V7OrchardBundleBytes::from_parts(vec![action], RESERVED_FLAGS),
                ZatBalance::zero(),
            )),
            None,
            None,
            BTreeMap::new(),
        )
        .unwrap();
        let error = data.check_v7_consensus_rules().unwrap_err();
        assert!(matches!(
            error,
            V7ConsensusError::Effects(V7DigestError::InvalidEffectsEncoding { .. }),
        ));
        assert!(error.source().is_some());
    }
}

#[cfg(test)]
mod representation_tests;

#[cfg(any(
    all(test, feature = "sapling", feature = "orchard"),
    all(not(test), feature = "test-dependencies")
))]
pub mod tests;

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
mod pq_tests;

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
mod zip248_pq_vectors;

#[cfg(test)]
#[path = "tests/legacy_structure.rs"]
mod legacy_structure;

#[cfg(test)]
mod zip248_vectors;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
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
    bytes::{V7EffectBundleBytes, ValuePoolDeltaConversionError},
    parts::{
        BundleCodecError, BundleContext, CheckLegacyEffects, CheckV7Effects, EffectsOnlyBundles,
        IronwoodPart, OrchardPart, OrchardV7Rules, SaplingPart, SaplingV7Rules, ShieldedBalance,
        SproutBalance, SproutPart, TransparentAccounting, TransparentInputEffects, TransparentPart,
    },
    txid::{TxIdDigester, to_txid},
    zip248::{
        BundleDigestProvider, BundleId, BundleType, BundleVariant, V7DigestError, ValuePoolDeltas,
    },
};

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
use self::{bytes::TransactionBytes, components::sprout};

#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
use ::sapling::builder as sapling_builder;

pub use self::parts::Bundles;
pub use self::representation::{RepresentationConversionError, RepresentationSlot};
pub use zcash_protocol::TxId;

type TransparentBundle<B> = <<B as Bundles>::Transparent as TransparentPart>::Bundle;
type SproutBundle<B> = <<B as Bundles>::Sprout as SproutPart>::Bundle;
type SaplingBundle<B> = <<B as Bundles>::Sapling as SaplingPart>::Bundle;
type OrchardBundle<B> = <<B as Bundles>::Orchard as OrchardPart>::Bundle;
type IronwoodBundle<B> = <<B as Bundles>::Ironwood as IronwoodPart>::Bundle;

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
    /// The transparent bundle embeds a different V7 lock time.
    TransparentLockTimeMismatch {
        /// The transaction's lock time.
        transaction_lock_time: u32,
        /// The lock time stored with the bundle's effects.
        bundle_lock_time: u32,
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
            Self::TransparentLockTimeMismatch {
                transaction_lock_time,
                bundle_lock_time,
            } => write!(
                f,
                "transparent bundle lock time {bundle_lock_time} does not match the transaction lock time {transaction_lock_time}"
            ),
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

/// Replacement accounting for an effect-changing V7 bundle mapping.
pub struct V7MapAccounting<'a> {
    transparent_balance: ZatBalance,
    prevout_value: &'a mut dyn FnMut(&OutPoint) -> Option<Zatoshis>,
    zip233_amount: Zatoshis,
    fee: Zatoshis,
}

impl<'a> V7MapAccounting<'a> {
    /// Supplies the replacement transparent balance, ZIP 233 amount, and fee.
    ///
    /// `prevout_value` must look up the replacement transaction's spent outputs
    /// from a trusted source.
    pub const fn new(
        transparent_balance: ZatBalance,
        prevout_value: &'a mut dyn FnMut(&OutPoint) -> Option<Zatoshis>,
        zip233_amount: Zatoshis,
        fee: Zatoshis,
    ) -> Self {
        Self {
            transparent_balance,
            prevout_value,
            zip233_amount,
            fee,
        }
    }
}

/// A failure to map transaction bundles and check the resulting effects.
#[derive(Debug)]
#[non_exhaustive]
pub enum BundleMapError<E> {
    /// A mapping callback failed.
    Mapper(E),
    /// The supplied replacement accounting did not match the effects.
    Balance(TransactionBalanceError),
    /// Replacement V7 accounting was supplied for a pre-V7 format.
    UnexpectedV7Accounting,
    /// Coinbase, retained bundles, or deltas outside the replacement accounting require explicit reconstruction.
    ExplicitPartsRequired,
    /// The format does not have an effects-only transaction identifier.
    AuthorizationMappingRequiresV5(TxVersion),
    /// An authorization-only mapping changed the transaction effects.
    EffectsChanged,
    /// The effects-only identifier could not be computed.
    Digest(V7DigestError),
    /// The replacement effects cannot be encoded in a pre-V7 format.
    LegacyEffects(io::Error),
    /// The replacement effects cannot be encoded in V7.
    V7Effects(V7DigestError),
}

impl<E: fmt::Display> fmt::Display for BundleMapError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapper(error) => write!(f, "bundle mapping failed: {error}"),
            Self::Balance(error) => write!(f, "replacement accounting failed: {error}"),
            Self::UnexpectedV7Accounting => {
                f.write_str("pre-v7 mapping does not accept v7 accounting")
            }
            Self::ExplicitPartsRequired => f.write_str(
                "coinbase, retained bundles, or retained deltas require explicit reconstruction",
            ),
            Self::AuthorizationMappingRequiresV5(version) => {
                write!(
                    f,
                    "authorization-only mapping requires v5 or later, not {version:?}"
                )
            }
            Self::EffectsChanged => {
                f.write_str("authorization mapping changed transaction effects")
            }
            Self::Digest(error) => write!(f, "could not identify transaction effects: {error}"),
            Self::LegacyEffects(error) => write!(f, "unrepresentable pre-v7 effects: {error}"),
            Self::V7Effects(error) => write!(f, "unrepresentable v7 effects: {error}"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for BundleMapError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Mapper(error) => Some(error),
            Self::Balance(error) => Some(error),
            Self::Digest(error) => Some(error),
            Self::LegacyEffects(error) => Some(error),
            Self::V7Effects(error) => Some(error),
            Self::UnexpectedV7Accounting
            | Self::ExplicitPartsRequired
            | Self::AuthorizationMappingRequiresV5(_)
            | Self::EffectsChanged => None,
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
            TxVersion::V7 => consensus_branch_id.supports_v7_transactions(),
        }
    }
}

/// Authorization state for the all-native bundle representation.
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub trait Authorization {
    /// Transparent protocol authorization.
    type TransparentAuth: transparent::Authorization;
    /// Native Sapling protocol authorization.
    type SaplingAuth: sapling::bundle::Authorization;
    /// Native Orchard protocol authorization.
    type OrchardAuth: orchard::bundle::Authorization;
}

/// [`Authorization`] marker type for fully-authorized transactions.
#[cfg(all(feature = "sapling", feature = "orchard"))]
#[derive(Clone, Debug)]
pub struct Authorized;

#[cfg(all(feature = "sapling", feature = "orchard"))]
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
///     TransactionData, parts::NativeEffectsBundles, sighash::PrecomputedSighashData,
/// };
///
/// fn digests(
///     tx: TransactionData<NativeEffectsBundles>,
///     context: &TransparentSigningContext<zcash_protocol::value::Zatoshis>,
/// ) {
///     let _ = tx.txid_digests(&());
///     let _ = PrecomputedSighashData::new_zip244_with_context(tx, &(), context);
/// }
/// ```
///
/// Freezing, complete-transaction writing, and authorizing commitments require
/// [`Authorized`]:
///
/// ```
/// use zcash_primitives::transaction::{
///     Authorized, Transaction, parts::NativeBundles, txid::BlockTxCommitmentDigester,
/// };
/// fn complete(tx: Transaction<NativeBundles<Authorized>>) {
///     let _ = tx.write(Vec::new());
///     let data = tx.into_data();
///     let _ = data.digest(BlockTxCommitmentDigester, &());
///     let _ = data.freeze();
/// }
/// ```
///
/// ```compile_fail
/// use zcash_primitives::transaction::{TransactionData, parts::NativeEffectsBundles};
/// fn freeze(tx: TransactionData<NativeEffectsBundles>) {
///     tx.freeze();
/// }
/// ```
///
/// ```compile_fail
/// use zcash_primitives::transaction::{Transaction, parts::NativeEffectsBundles};
/// fn write(tx: Transaction<NativeEffectsBundles>) {
///     tx.write(Vec::new());
/// }
/// ```
///
/// ```compile_fail
/// use zcash_primitives::transaction::{
///     TransactionData, parts::NativeEffectsBundles, txid::BlockTxCommitmentDigester,
/// };
/// fn auth_commitment(tx: TransactionData<NativeEffectsBundles>) {
///     tx.digest(BlockTxCommitmentDigester, &());
/// }
/// ```
///
/// Previous-output signing context is not stored in effects:
/// ```compile_fail
/// use transparent::sighash::TransparentAuthorizingContext;
/// use zcash_primitives::transaction::{TransactionData, parts::NativeEffectsBundles};
/// fn prevouts(tx: TransactionData<NativeEffectsBundles>) {
///     tx.transparent_bundle().unwrap().authorization().input_amounts();
/// }
/// ```
#[derive(Clone, Debug)]
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub struct EffectsOnly;

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl Authorization for EffectsOnly {
    type TransparentAuth = transparent::EffectsOnly;
    type SaplingAuth = sapling::bundle::EffectsOnly;
    type OrchardAuth = orchard::bundle::EffectsOnly;
}

/// [`Authorization`] marker type for non-coinbase transactions without authorization data.
///
/// Currently this includes Sapling proofs because the types in this crate support v4
/// transactions, which commit to the Sapling proofs in the transaction digest.
#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
pub struct Unauthorized;

#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
impl Authorization for Unauthorized {
    type TransparentAuth = ::transparent::builder::Unauthorized<Zatoshis>;
    type SaplingAuth =
        sapling_builder::InProgress<sapling_builder::Proven, sapling_builder::Unsigned>;
    type OrchardAuth =
        orchard::builder::InProgress<orchard::builder::Unproven, orchard::builder::Unauthorized>;
}

/// [`Authorization`] marker type for coinbase transactions without authorization data.
#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
struct Coinbase;

#[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
impl Authorization for Coinbase {
    type TransparentAuth = coinbase::Coinbase;
    type SaplingAuth =
        sapling_builder::InProgress<sapling_builder::Proven, sapling_builder::Unsigned>;
    type OrchardAuth =
        orchard::builder::InProgress<orchard::builder::Unproven, orchard::builder::Unauthorized>;
}

/// A transaction with a cached identifier and immutable transaction data.
///
/// The bundle set `B` specifies the representation of the transaction fields;
/// it does not change which data its identifier commits to. Equality compares
/// identifiers within the same representation. This type does not expose mutable
/// access to its data. Custom parts must keep all committed effects stable
/// while the identifier is cached, as required by [`Bundles`].
///
/// Complete writing, freezing, and authorizing commitments require authorization:
/// ```
/// use zcash_primitives::transaction::{Transaction, parts::ByteBundles};
/// use zcash_protocol::consensus::BranchId;
/// fn complete(tx: Transaction<ByteBundles>) {
///     let _ = tx.write(Vec::new());
///     let _ = tx.auth_commitment(&());
///     let _ = tx.into_data().freeze();
/// }
/// fn read() {
///     let _ = Transaction::<ByteBundles>::read(&[][..], BranchId::Nu5);
/// }
/// ```
/// ```compile_fail
/// use zcash_primitives::transaction::{Transaction, parts::V7ByteEffectsBundles};
/// fn write(tx: Transaction<V7ByteEffectsBundles>) {
///     tx.write(Vec::new());
/// }
/// ```
/// ```compile_fail
/// use zcash_primitives::transaction::{Transaction, parts::V7ByteEffectsBundles};
/// fn freeze(tx: Transaction<V7ByteEffectsBundles>) {
///     tx.into_data().freeze();
/// }
/// ```
/// ```compile_fail
/// use zcash_primitives::transaction::{Transaction, parts::V7ByteEffectsBundles};
/// fn auth(tx: Transaction<V7ByteEffectsBundles>) {
///     tx.auth_commitment(&());
/// }
/// ```
/// ```compile_fail
/// use zcash_primitives::transaction::{Transaction, parts::V7ByteEffectsBundles};
/// use zcash_protocol::consensus::BranchId;
/// let _ = Transaction::<V7ByteEffectsBundles>::read(&[][..], BranchId::Nu5);
/// ```
///
/// Equality does not compare different representations:
/// ```compile_fail
/// use zcash_primitives::transaction::{Transaction, parts::{ByteBundles, V7ByteEffectsBundles}};
/// fn compare(full: Transaction<ByteBundles>, effects: Transaction<V7ByteEffectsBundles>) -> bool {
///     full == effects
/// }
/// ```
///
/// Cached transaction data cannot be mutated:
/// ```compile_fail
/// use zcash_primitives::transaction::{Transaction, TransactionData, parts::V7ByteEffectsBundles};
/// fn mutate(tx: &mut Transaction<V7ByteEffectsBundles>) -> &mut TransactionData<V7ByteEffectsBundles> {
///     &mut **tx
/// }
/// ```
///
/// Effects-only transactions can be cloned without changing their identifier:
/// ```
/// use zcash_primitives::transaction::{Transaction, parts::V7ByteEffectsBundles};
/// fn clone(tx: Transaction<V7ByteEffectsBundles>) -> Transaction<V7ByteEffectsBundles> {
///     tx.clone()
/// }
/// ```
pub struct Transaction<B: Bundles> {
    txid: TxId,
    data: TransactionData<B>,
}

/// A complete transaction using native representations for every protocol.
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub type AllNativeTransaction = Transaction<parts::NativeBundles<Authorized>>;

/// A complete native transparent transaction with all shielded slots absent.
pub type TransparentTransaction = Transaction<
    parts::BundleSet<
        parts::Transparent<transparent::Authorized>,
        parts::Absent,
        parts::Absent,
        parts::Absent,
        parts::Absent,
    >,
>;

/// A complete native transparent and Sapling transaction; all other slots are absent.
#[cfg(feature = "sapling")]
pub type SaplingTransaction = Transaction<
    parts::BundleSet<
        parts::Transparent<transparent::Authorized>,
        parts::Absent,
        parts::Sapling<sapling::bundle::Authorized>,
        parts::Absent,
        parts::Absent,
    >,
>;

/// A complete native transparent, Orchard, and Ironwood transaction; other slots are absent.
#[cfg(feature = "orchard")]
pub type OrchardTransaction = Transaction<
    parts::BundleSet<
        parts::Transparent<transparent::Authorized>,
        parts::Absent,
        parts::Absent,
        parts::Orchard<orchard::bundle::Authorized>,
        parts::Ironwood<orchard::bundle::Authorized>,
    >,
>;

impl<B: Bundles> fmt::Debug for Transaction<B>
where
    TransactionData<B>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("txid", &self.txid)
            .field("data", &self.data)
            .finish()
    }
}

impl<B: Bundles> Deref for Transaction<B> {
    type Target = TransactionData<B>;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl<B: Bundles> PartialEq for Transaction<B> {
    fn eq(&self, other: &Self) -> bool {
        self.txid == other.txid
    }
}

impl<B: Bundles> Transaction<B> {
    /// Consumes this transaction, returning its data without the cached identifier.
    pub fn into_data(self) -> TransactionData<B> {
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
    /// Removing authorization would erase an unsupported V7 declaration.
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
                write!(f, "cannot project unsupported sighashInfo in {bundle:?}")
            }
            Self::Digest(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for EffectsTransactionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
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

impl<B: Bundles> Transaction<B>
where
    B::Transparent: TransparentAccounting + CheckV7Effects<TransparentBundle<B>>,
    B::Sapling: ShieldedBalance<SaplingBundle<B>> + CheckV7Effects<SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>> + CheckV7Effects<OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>> + CheckV7Effects<IronwoodBundle<B>>,
    TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
{
    /// Computes and caches the identifier of an effects-only transaction.
    ///
    /// Present byte-backed effects support V7. Native effects support V5, V6,
    /// and V7. Empty slots impose no representation-specific version restriction.
    /// Pass `&()` when no retained effects need a provider-supplied digest.
    /// This does not perform consensus validation.
    ///
    /// Returns [`EffectsTransactionError::UnsupportedVersion`] when the
    /// representation cannot cache an identifier for the transaction format.
    /// Also returns errors for invalid effects, missing effecting anchors,
    /// or unavailable retained digests.
    ///
    /// Complete bundle sets must use [`TransactionData::freeze`] instead:
    ///
    /// ```compile_fail
    /// use zcash_primitives::transaction::{Transaction, TransactionData, parts::ByteBundles};
    /// fn cache(data: TransactionData<ByteBundles>) {
    ///     let _ = Transaction::from_effects(data, &());
    /// }
    /// ```
    pub fn from_effects(
        data: TransactionData<B>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, EffectsTransactionError>
    where
        B: EffectsOnlyBundles,
    {
        if !B::supports_effects(&data) {
            return Err(EffectsTransactionError::UnsupportedVersion(data.version()));
        }
        Self::from_effecting_data(data, provider)
    }

    fn from_effecting_data(
        data: TransactionData<B>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, EffectsTransactionError> {
        if matches!(
            data.version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            return Err(EffectsTransactionError::UnsupportedVersion(data.version));
        }
        if data.version != TxVersion::V7 {
            if data.transparent_bundle.as_ref().is_some_and(|bundle| {
                B::Transparent::input_count(bundle) == 0
                    && B::Transparent::output_values(bundle).next().is_none()
            }) {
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
/// the typed monetary range. Use the byte layer ([`bytes::TransactionBytes`]) to parse
/// and re-serialize a transaction carrying opaque payloads.
pub struct TransactionData<B: Bundles> {
    version: TxVersion,
    consensus_branch_id: BranchId,
    lock_time: u32,
    expiry_height: BlockHeight,
    value_pool_deltas: zip248::ValuePoolDeltas,
    transparent_bundle: Option<TransparentBundle<B>>,
    sprout_bundle: Option<Box<SproutBundle<B>>>,
    sapling_bundle: Option<Box<SaplingBundle<B>>>,
    orchard_bundle: Option<Box<OrchardBundle<B>>>,
    ironwood_bundle: Option<Box<IronwoodBundle<B>>>,
    coinbase_bundle: Option<Box<zip248::CoinbaseBundle>>,
    uninterpreted_bundles: BTreeMap<BundleType, uninterpreted::Bundle>,
}

impl<B: Bundles> fmt::Debug for TransactionData<B>
where
    TransparentBundle<B>: fmt::Debug,
    SproutBundle<B>: fmt::Debug,
    SaplingBundle<B>: fmt::Debug,
    OrchardBundle<B>: fmt::Debug,
    IronwoodBundle<B>: fmt::Debug,
{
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

impl<B: Bundles> Clone for TransactionData<B>
where
    TransparentBundle<B>: Clone,
    SproutBundle<B>: Clone,
    SaplingBundle<B>: Clone,
    OrchardBundle<B>: Clone,
    IronwoodBundle<B>: Clone,
{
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

impl<B: Bundles> Clone for Transaction<B>
where
    TransactionData<B>: Clone,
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

impl<B: Bundles> TransactionData<B>
where
    B::Sapling: ShieldedBalance<SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>,
{
    fn v7_shielded_balance_mismatch(&self) -> Option<(BundleType, ZatBalance, ZatBalance)> {
        let balances: &[(BundleType, Option<ZatBalance>)] = &[
            (
                BundleType::SAPLING,
                self.sapling_bundle
                    .as_deref()
                    .map(B::Sapling::value_balance),
            ),
            (
                BundleType::ORCHARD,
                self.orchard_bundle
                    .as_deref()
                    .map(B::Orchard::value_balance),
            ),
            (
                BundleType::IRONWOOD,
                self.ironwood_bundle
                    .as_deref()
                    .map(B::Ironwood::value_balance),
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

    /// Derives the shielded value pool deltas from the bundles' value
    /// balances.
    fn shielded_value_pool_deltas(
        sapling_bundle: Option<&SaplingBundle<B>>,
        orchard_bundle: Option<&OrchardBundle<B>>,
        ironwood_bundle: Option<&IronwoodBundle<B>>,
    ) -> impl Iterator<Item = (BundleId, ZatBalance)> {
        [
            sapling_bundle.map(|bundle| {
                (
                    BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
                    B::Sapling::value_balance(bundle),
                )
            }),
            orchard_bundle.map(|bundle| {
                (
                    BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT),
                    B::Orchard::value_balance(bundle),
                )
            }),
            ironwood_bundle.map(|bundle| {
                (
                    BundleId::new(BundleType::IRONWOOD, BundleVariant::DEFAULT),
                    B::Ironwood::value_balance(bundle),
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
        transparent_bundle: Option<TransparentBundle<B>>,
        sprout_bundle: Option<SproutBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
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
        transparent_bundle: Option<TransparentBundle<B>>,
        sprout_bundle: Option<SproutBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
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
        transparent_bundle: Option<TransparentBundle<B>>,
        sprout_bundle: Option<SproutBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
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
    /// Orchard and Ironwood are distinct fields with distinct bundle domains.
    /// The `orchard_bundle` and `ironwood_bundle` arguments must match their
    /// respective V6 domains. Later serialization or commitment construction
    /// can reject a bundle placed in the wrong field.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v6(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_bundle: Option<TransparentBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
        ironwood_bundle: Option<IronwoodBundle<B>>,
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
        transparent_bundle: Option<TransparentBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
        ironwood_bundle: Option<IronwoodBundle<B>>,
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
    /// An embedded transparent lock time must equal `lock_time`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v7(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_value_balance: ZatBalance,
        prevout_value: impl FnMut(&OutPoint) -> Option<Zatoshis>,
        zip233_amount: Zatoshis,
        fee: Zatoshis,
        transparent_bundle: Option<TransparentBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
        ironwood_bundle: Option<IronwoodBundle<B>>,
    ) -> Result<Self, TransactionBalanceError>
    where
        B::Transparent: TransparentAccounting,
    {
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
    /// or exceeds the monetary range. An embedded transparent lock time must
    /// equal `lock_time`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_v7_balanced(
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent_value_balance: ZatBalance,
        prevout_value: impl FnMut(&OutPoint) -> Option<Zatoshis>,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<TransparentBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
        ironwood_bundle: Option<IronwoodBundle<B>>,
    ) -> Result<Self, TransactionBalanceError>
    where
        B::Transparent: TransparentAccounting,
    {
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
        transparent_bundle: Option<TransparentBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
        ironwood_bundle: Option<IronwoodBundle<B>>,
    ) -> Result<Self, TransactionBalanceError>
    where
        B::Transparent: TransparentAccounting,
    {
        if let Some(bundle_lock_time) = transparent_bundle
            .as_ref()
            .and_then(B::Transparent::embedded_lock_time)
            .filter(|&bundle_lock_time| bundle_lock_time != lock_time)
        {
            return Err(TransactionBalanceError::TransparentLockTimeMismatch {
                transaction_lock_time: lock_time,
                bundle_lock_time,
            });
        }
        // Offsetting input and output totals need not individually fit in ZatBalance.
        let mut actual_balance = 0i128;
        if let Some(bundle) = &transparent_bundle {
            for (index, prevout) in B::Transparent::prevouts(bundle).enumerate() {
                let value = prevout_value(&prevout)
                    .ok_or(TransactionBalanceError::UnknownTransparentInput { index })?;
                actual_balance += i128::from(value.into_u64());
            }
            for value in B::Transparent::output_values(bundle) {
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
                .map(|bundle| (BundleType::SAPLING, B::Sapling::value_balance(bundle))),
            orchard_bundle
                .as_ref()
                .map(|bundle| (BundleType::ORCHARD, B::Orchard::value_balance(bundle))),
            ironwood_bundle
                .as_ref()
                .map(|bundle| (BundleType::IRONWOOD, B::Ironwood::value_balance(bundle))),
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
        transparent_bundle: Option<TransparentBundle<B>>,
        sprout_bundle: Option<SproutBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
        ironwood_bundle: Option<IronwoodBundle<B>>,
    ) -> Self {
        let entries = Self::shielded_value_pool_deltas(
            sapling_bundle.as_ref(),
            orchard_bundle.as_ref(),
            ironwood_bundle.as_ref(),
        );
        let value_pool_deltas = ValuePoolDeltas::from_entries(entries.chain([(
            BundleId::new(BundleType::ZIP233_NSM, BundleVariant::DEFAULT),
            -zip233_amount,
        )]))
        .expect("derived entries have distinct bundle types");

        Self::from_parts_with_value_pool_deltas_inner(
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
}

impl<B: Bundles> TransactionData<B> {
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
    /// Also rejects a V7 transparent bundle whose embedded lock time conflicts
    /// with the supplied transaction lock time.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_with_value_pool_deltas(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        value_pool_deltas: zip248::ValuePoolDeltas,
        transparent_bundle: Option<TransparentBundle<B>>,
        sprout_bundle: Option<SproutBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
        ironwood_bundle: Option<IronwoodBundle<B>>,
        coinbase_bundle: Option<zip248::CoinbaseBundle>,
        uninterpreted_bundles: BTreeMap<BundleType, uninterpreted::Bundle>,
    ) -> Result<Self, TransactionPartsError>
    where
        B::Transparent: TransparentAccounting,
    {
        if version == TxVersion::V7
            && let Some(bundle_lock_time) = transparent_bundle
                .as_ref()
                .and_then(B::Transparent::embedded_lock_time)
                .filter(|&bundle_lock_time| bundle_lock_time != lock_time)
        {
            return Err(TransactionPartsError::TransparentLockTimeMismatch {
                transaction_lock_time: lock_time,
                bundle_lock_time,
            });
        }
        let lock_time = if version == TxVersion::V7
            && transparent_bundle
                .as_ref()
                .is_none_or(|bundle| B::Transparent::input_count(bundle) == 0)
        {
            v7_retained_lock_time(&uninterpreted_bundles)
        } else {
            lock_time
        };
        Self::from_parts_with_value_pool_deltas_inner(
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
            coinbase_bundle,
            uninterpreted_bundles,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts_with_value_pool_deltas_inner(
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        value_pool_deltas: ValuePoolDeltas,
        transparent_bundle: Option<TransparentBundle<B>>,
        sprout_bundle: Option<SproutBundle<B>>,
        sapling_bundle: Option<SaplingBundle<B>>,
        orchard_bundle: Option<OrchardBundle<B>>,
        ironwood_bundle: Option<IronwoodBundle<B>>,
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
    pub fn lock_time(&self) -> u32
    where
        B::Transparent: TransparentAccounting,
    {
        if self.version == TxVersion::V7
            && self
                .transparent_bundle
                .as_ref()
                .is_none_or(|bundle| B::Transparent::input_count(bundle) == 0)
        {
            return v7_retained_lock_time(&self.uninterpreted_bundles);
        }
        self.lock_time
    }

    /// Returns the transaction expiry height.
    pub fn expiry_height(&self) -> BlockHeight {
        self.expiry_height
    }

    /// Returns the interpreted transparent bundle.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    pub fn transparent_bundle(&self) -> Option<&TransparentBundle<B>> {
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

    pub fn sprout_bundle(&self) -> Option<&SproutBundle<B>> {
        self.sprout_bundle.as_deref()
    }

    /// Returns the interpreted Sapling bundle.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    pub fn sapling_bundle(&self) -> Option<&SaplingBundle<B>> {
        self.sapling_bundle.as_deref()
    }

    /// Returns the interpreted Orchard bundle.
    ///
    /// `None` means no interpreted bundle is available; a v7 transaction may still
    /// contain an uninterpreted entry of this type.
    pub fn orchard_bundle(&self) -> Option<&OrchardBundle<B>> {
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
    pub fn ironwood_bundle(&self) -> Option<&IronwoodBundle<B>> {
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
    #[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
    pub(crate) fn take_sapling(&mut self) -> Option<SaplingBundle<B>> {
        self.sapling_bundle.take().map(|bundle| *bundle)
    }

    /// Removes and returns the Orchard bundle, if present.
    #[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
    pub(crate) fn take_orchard(&mut self) -> Option<OrchardBundle<B>> {
        self.orchard_bundle.take().map(|bundle| *bundle)
    }

    /// Removes and returns the Ironwood bundle, if present.
    #[cfg(all(feature = "circuits", feature = "sapling", feature = "orchard"))]
    pub(crate) fn take_ironwood(&mut self) -> Option<IronwoodBundle<B>> {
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
        B::Transparent: TransparentAccounting + TransparentInputEffects,
        B::Sprout: SproutBalance,
        B::Sapling: ShieldedBalance<SaplingBundle<B>>,
        B::Orchard: ShieldedBalance<OrchardBundle<B>>,
        B::Ironwood: ShieldedBalance<IronwoodBundle<B>>,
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

        let transparent_balance = match self.transparent_bundle() {
            Some(bundle) => {
                let balance = components::transparent::value_balance_from_values(
                    B::Transparent::legacy_input_effects(bundle)
                        .map(|input| OutPoint::from(*input.prevout())),
                    || B::Transparent::output_values(bundle),
                    get_prevout,
                )?;
                let Some(balance) = balance else {
                    return Ok(None);
                };
                balance
            }
            None => ZatBalance::zero(),
        };

        let value_balances = [
            transparent_balance,
            self.sprout_bundle()
                .map_or_else(|| Ok(ZatBalance::zero()), B::Sprout::value_balance)?,
            self.sapling_bundle()
                .map_or_else(ZatBalance::zero, B::Sapling::value_balance),
            self.orchard_bundle()
                .map_or_else(ZatBalance::zero, B::Orchard::value_balance),
            self.ironwood_bundle()
                .map_or_else(ZatBalance::zero, B::Ironwood::value_balance),
            // A coinbase collects fees. Its positive delta cannot be
            // read through fee_amount, which negates the delta.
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

        Zatoshis::try_from(overall_balance)
            .map(Some)
            .map_err(|_| E::from(BalanceError::Underflow))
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
    /// This does not check consensus or require pruned authorization data.
    /// Pre-V7 transactions reject PQ effects and do not consult `provider`.
    pub fn digest<D: TransactionDigest<B>>(
        &self,
        digester: D,
        provider: &impl BundleDigestProvider,
    ) -> Result<D::Digest, V7DigestError>
    where
        B::Transparent: TransparentAccounting + CheckV7Effects<TransparentBundle<B>>,
        B::Sapling: ShieldedBalance<SaplingBundle<B>> + CheckV7Effects<SaplingBundle<B>>,
        B::Orchard: ShieldedBalance<OrchardBundle<B>> + CheckV7Effects<OrchardBundle<B>>,
        B::Ironwood: ShieldedBalance<IronwoodBundle<B>> + CheckV7Effects<IronwoodBundle<B>>,
    {
        let version = self.version;
        if version != TxVersion::V7
            && self
                .transparent_bundle
                .as_ref()
                .is_some_and(B::Transparent::has_pq)
        {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        if version == TxVersion::V7 {
            self.check_v7_representability()?;
        }
        self.digest_representable(digester, provider)
    }

    // Callers must check that the effects are representable in the selected format.
    fn digest_representable<D: TransactionDigest<B>>(
        &self,
        digester: D,
        provider: &impl BundleDigestProvider,
    ) -> Result<D::Digest, V7DigestError>
    where
        B::Transparent: TransparentAccounting,
    {
        let version = self.version();
        let header_digest = digester.digest_header(
            version,
            self.consensus_branch_id,
            self.lock_time(),
            self.expiry_height,
        );

        Ok(digester.combine(
            header_digest,
            digester.digest_transparent(
                self.bundle_context(version, BundleType::TRANSPARENT),
                self.transparent_bundle(),
            )?,
            digester.digest_sapling(
                self.bundle_context(version, BundleType::SAPLING),
                self.sapling_bundle(),
            )?,
            digester.digest_orchard(
                self.bundle_context(version, BundleType::ORCHARD),
                self.orchard_bundle(),
            )?,
            digester.digest_ironwood(
                self.bundle_context(version, BundleType::IRONWOOD),
                self.ironwood_bundle(),
            )?,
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
    /// Returns an error if version 7 fields are structurally inconsistent with
    /// their wire encoding, an effecting payload exceeds the per-entry size
    /// limit, or a required retained effecting bundle digest is missing or is
    /// not 32 bytes. See [`Self::digest`].
    pub fn txid_digests(
        &self,
        provider: &impl BundleDigestProvider,
    ) -> Result<Zip244Digests<blake2b_simd::Hash>, V7DigestError>
    where
        B::Transparent: TransparentAccounting + CheckV7Effects<TransparentBundle<B>>,
        B::Sapling: ShieldedBalance<SaplingBundle<B>> + CheckV7Effects<SaplingBundle<B>>,
        B::Orchard: ShieldedBalance<OrchardBundle<B>> + CheckV7Effects<OrchardBundle<B>>,
        B::Ironwood: ShieldedBalance<IronwoodBundle<B>> + CheckV7Effects<IronwoodBundle<B>>,
        TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
    {
        self.digest(txid::TxIdDigester, provider)
    }

    fn bundle_context(&self, version: TxVersion, bundle_type: BundleType) -> BundleContext
    where
        B::Transparent: TransparentAccounting,
    {
        BundleContext::new(
            version,
            self.consensus_branch_id,
            BundleId::new(bundle_type, BundleVariant::DEFAULT),
            self.lock_time(),
        )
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

    // The caller must preserve effects and slot presence or recheck the result
    // before exposing it.
    fn try_map_representation<C: Bundles, E>(
        self,
        f_transparent: impl FnOnce(
            Option<TransparentBundle<B>>,
        ) -> Result<Option<TransparentBundle<C>>, E>,
        f_sprout: impl FnOnce(Option<SproutBundle<B>>) -> Result<Option<SproutBundle<C>>, E>,
        f_sapling: impl FnOnce(Option<SaplingBundle<B>>) -> Result<Option<SaplingBundle<C>>, E>,
        f_orchard: impl FnOnce(Option<OrchardBundle<B>>) -> Result<Option<OrchardBundle<C>>, E>,
        f_ironwood: impl FnOnce(Option<IronwoodBundle<B>>) -> Result<Option<IronwoodBundle<C>>, E>,
    ) -> Result<TransactionData<C>, E> {
        Ok(TransactionData {
            version: self.version,
            consensus_branch_id: self.consensus_branch_id,
            lock_time: self.lock_time,
            expiry_height: self.expiry_height,
            value_pool_deltas: self.value_pool_deltas,
            transparent_bundle: f_transparent(self.transparent_bundle)?,
            sprout_bundle: f_sprout(self.sprout_bundle.map(|bundle| *bundle))?.map(Box::new),
            sapling_bundle: f_sapling(self.sapling_bundle.map(|b| *b))?.map(Box::new),
            orchard_bundle: f_orchard(self.orchard_bundle.map(|b| *b))?.map(Box::new),
            ironwood_bundle: f_ironwood(self.ironwood_bundle.map(|b| *b))?.map(Box::new),
            coinbase_bundle: self.coinbase_bundle,
            uninterpreted_bundles: self.uninterpreted_bundles,
        })
    }

    /// Maps the five protocol slots and checks the resulting effects and accounting.
    ///
    /// For pre-V7 data, pass `None` for `accounting`. Shielded deltas are derived
    /// from the replacement bundles. For ordinary V7 data, supply replacement
    /// accounting based on the replacement transaction's previous outputs.
    /// Coinbase, retained bundles, and deltas that replacement accounting cannot
    /// express require explicit reconstruction with
    /// [`TransactionData::from_parts_with_value_pool_deltas`].
    ///
    /// Returns a [`BundleMapError`] for a failed mapping, incorrect accounting
    /// or an unrepresentable result. This does not check contextual consensus rules.
    pub fn try_map_bundles<C: Bundles, E>(
        self,
        accounting: Option<V7MapAccounting<'_>>,
        f_transparent: impl FnOnce(
            Option<TransparentBundle<B>>,
        ) -> Result<Option<TransparentBundle<C>>, E>,
        f_sprout: impl FnOnce(Option<SproutBundle<B>>) -> Result<Option<SproutBundle<C>>, E>,
        f_sapling: impl FnOnce(Option<SaplingBundle<B>>) -> Result<Option<SaplingBundle<C>>, E>,
        f_orchard: impl FnOnce(Option<OrchardBundle<B>>) -> Result<Option<OrchardBundle<C>>, E>,
        f_ironwood: impl FnOnce(Option<IronwoodBundle<B>>) -> Result<Option<IronwoodBundle<C>>, E>,
    ) -> Result<TransactionData<C>, BundleMapError<E>>
    where
        B::Transparent: TransparentAccounting,
        C::Transparent: TransparentAccounting
            + CheckV7Effects<TransparentBundle<C>>
            + CheckLegacyEffects<TransparentBundle<C>>,
        C::Sprout: CheckLegacyEffects<SproutBundle<C>>,
        C::Sapling: ShieldedBalance<SaplingBundle<C>>
            + CheckV7Effects<SaplingBundle<C>>
            + CheckLegacyEffects<SaplingBundle<C>>,
        C::Orchard: ShieldedBalance<OrchardBundle<C>>
            + CheckV7Effects<OrchardBundle<C>>
            + CheckLegacyEffects<OrchardBundle<C>>,
        C::Ironwood: ShieldedBalance<IronwoodBundle<C>>
            + CheckV7Effects<IronwoodBundle<C>>
            + CheckLegacyEffects<IronwoodBundle<C>>,
    {
        let unsupported_v7_deltas = self.version == TxVersion::V7
            && self
                .value_pool_deltas
                .iter()
                .any(|(&bundle_type, &(variant, _))| {
                    variant != BundleVariant::DEFAULT
                        || !match bundle_type {
                            BundleType::TRANSPARENT | BundleType::FEE | BundleType::ZIP233_NSM => {
                                true
                            }
                            BundleType::SAPLING => self.sapling_bundle.is_some(),
                            BundleType::ORCHARD => self.orchard_bundle.is_some(),
                            BundleType::IRONWOOD => self.ironwood_bundle.is_some(),
                            _ => false,
                        }
                });
        if self.coinbase_bundle.is_some()
            || !self.uninterpreted_bundles.is_empty()
            || unsupported_v7_deltas
        {
            return Err(BundleMapError::ExplicitPartsRequired);
        }
        match (self.version == TxVersion::V7, accounting.is_some()) {
            (true, false) => {
                return Err(BundleMapError::Balance(
                    TransactionBalanceError::V7AccountingRequired,
                ));
            }
            (false, true) => return Err(BundleMapError::UnexpectedV7Accounting),
            _ => {}
        }

        let lock_time = self.lock_time();
        let mut mapped = self
            .try_map_representation(f_transparent, f_sprout, f_sapling, f_orchard, f_ironwood)
            .map_err(BundleMapError::Mapper)?;
        if let Some(accounting) = accounting {
            if mapped.sprout_bundle.is_some() {
                return Err(BundleMapError::V7Effects(
                    V7DigestError::EffectsVersionMismatch,
                ));
            }
            let mapped = TransactionData::<C>::from_parts_v7(
                mapped.consensus_branch_id,
                lock_time,
                mapped.expiry_height,
                accounting.transparent_balance,
                accounting.prevout_value,
                accounting.zip233_amount,
                accounting.fee,
                mapped.transparent_bundle,
                mapped.sapling_bundle.map(|bundle| *bundle),
                mapped.orchard_bundle.map(|bundle| *bundle),
                mapped.ironwood_bundle.map(|bundle| *bundle),
            )
            .map_err(BundleMapError::Balance)?;
            mapped
                .check_v7_representability()
                .map_err(BundleMapError::V7Effects)?;
            Ok(mapped)
        } else {
            mapped.refresh_legacy_shielded_deltas();
            mapped
                .validate_effects_version_consistency(mapped.version)
                .map_err(BundleMapError::LegacyEffects)?;
            mapped
                .check_legacy_bundle_effects()
                .map_err(BundleMapError::LegacyEffects)?;
            Ok(mapped)
        }
    }

    fn check_legacy_bundle_effects(&self) -> io::Result<()>
    where
        B::Transparent: CheckLegacyEffects<TransparentBundle<B>>,
        B::Sprout: CheckLegacyEffects<SproutBundle<B>>,
        B::Sapling: CheckLegacyEffects<SaplingBundle<B>>,
        B::Orchard: CheckLegacyEffects<OrchardBundle<B>>,
        B::Ironwood: CheckLegacyEffects<IronwoodBundle<B>>,
    {
        let (version, branch) = (self.version, self.consensus_branch_id);
        if let Some(bundle) = self.transparent_bundle() {
            B::Transparent::check_legacy_effects(bundle, version, branch)?;
        }
        if let Some(bundle) = self.sprout_bundle() {
            B::Sprout::check_legacy_effects(bundle, version, branch)?;
        }
        if let Some(bundle) = self.sapling_bundle() {
            B::Sapling::check_legacy_effects(bundle, version, branch)?;
        }
        if let Some(bundle) = self.orchard_bundle() {
            B::Orchard::check_legacy_effects(bundle, version, branch)?;
        }
        if let Some(bundle) = self.ironwood_bundle() {
            B::Ironwood::check_legacy_effects(bundle, version, branch)?;
        }
        Ok(())
    }
}

impl<B: Bundles> TransactionData<B>
where
    B::Sapling: ShieldedBalance<SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>,
{
    /// Replaces the bundle-derived entries without changing explicit v7 deltas.
    fn refresh_legacy_shielded_deltas(&mut self) {
        if self.version == TxVersion::V7 {
            return;
        }
        let balances: &[(BundleType, Option<ZatBalance>)] = &[
            (
                BundleType::SAPLING,
                self.sapling_bundle().map(B::Sapling::value_balance),
            ),
            (
                BundleType::ORCHARD,
                self.orchard_bundle().map(B::Orchard::value_balance),
            ),
            (
                BundleType::IRONWOOD,
                self.ironwood_bundle().map(B::Ironwood::value_balance),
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
}

impl<B: Bundles> TransactionData<B>
where
    B::Sapling: ShieldedBalance<SaplingBundle<B>>,
{
    /// Returns the Sapling bundle balance, or zero if no Sapling bundle is present.
    pub fn sapling_value_balance(&self) -> ZatBalance {
        self.sapling_bundle()
            .map_or_else(ZatBalance::zero, B::Sapling::value_balance)
    }
}

impl<B: Bundles> TransactionData<B> {
    /// Rejects retained byte entries that serialization cannot interpret.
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

impl<B: Bundles> TransactionData<B>
where
    B::Sapling: ShieldedBalance<SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>,
{
    /// Checks the transaction-level V7 encoding constraints, excluding individual payloads.
    fn check_v7_structure(&self) -> Result<(), V7DigestError> {
        bytes::validate_v7_branch_id(Some(self.consensus_branch_id.into()))
            .map_err(|_| V7DigestError::ZeroConsensusBranchId)?;
        if self.sprout_bundle.is_some() {
            return Err(V7DigestError::EffectsVersionMismatch);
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

        Ok(())
    }

    /// Checks V7 representability without requiring authorization or applying consensus rules.
    fn check_v7_representability(&self) -> Result<(), V7DigestError>
    where
        B::Transparent: TransparentAccounting + CheckV7Effects<TransparentBundle<B>>,
        B::Sapling: CheckV7Effects<SaplingBundle<B>>,
        B::Orchard: CheckV7Effects<OrchardBundle<B>>,
        B::Ironwood: CheckV7Effects<IronwoodBundle<B>>,
    {
        self.check_v7_structure()?;
        if let Some(bundle) = self.transparent_bundle() {
            B::Transparent::check_v7_effects(
                bundle,
                self.bundle_context(TxVersion::V7, BundleType::TRANSPARENT),
            )?;
        }
        if let Some(bundle) = self.coinbase_bundle() {
            bytes::check_v7_coinbase_effect_payload_size(bundle)?;
        }
        if let Some(bundle) = self.sapling_bundle() {
            B::Sapling::check_v7_effects(
                bundle,
                self.bundle_context(TxVersion::V7, BundleType::SAPLING),
            )?;
        }
        if let Some(bundle) = self.orchard_bundle() {
            B::Orchard::check_v7_effects(
                bundle,
                self.bundle_context(TxVersion::V7, BundleType::ORCHARD),
            )?;
        }
        if let Some(bundle) = self.ironwood_bundle() {
            B::Ironwood::check_v7_effects(
                bundle,
                self.bundle_context(TxVersion::V7, BundleType::IRONWOOD),
            )?;
        }
        Ok(())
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
    fn validate_effects_version_consistency(&self, body_version: TxVersion) -> io::Result<()>
    where
        B::Transparent: TransparentAccounting,
    {
        if body_version == TxVersion::V7 {
            return self
                .check_v7_structure()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error));
        }
        if self
            .transparent_bundle
            .as_ref()
            .is_some_and(B::Transparent::has_pq)
        {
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
                BundleType::SAPLING => self.sapling_bundle().map(B::Sapling::value_balance),
                BundleType::ORCHARD => self.orchard_bundle().map(B::Orchard::value_balance),
                BundleType::IRONWOOD => self.ironwood_bundle().map(B::Ironwood::value_balance),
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

/// Reads lock time from recognized transparent effects that were retained.
fn v7_retained_lock_time(bundles: &BTreeMap<BundleType, uninterpreted::Bundle>) -> u32 {
    match bundles
        .get(&BundleType::TRANSPARENT)
        .map(uninterpreted::Bundle::effects)
    {
        Some(V7EffectBundleBytes::Transparent(effects)) => effects.lock_time(),
        _ => 0,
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
pub trait TransactionDigest<B: Bundles> {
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
        context: BundleContext,
        transparent_bundle: Option<&TransparentBundle<B>>,
    ) -> Result<Self::TransparentDigest, V7DigestError>;

    /// Digests a Sapling bundle's effects in `version`.
    ///
    /// Returns an error if the bundle storage cannot represent that format's effects.
    fn digest_sapling(
        &self,
        context: BundleContext,
        sapling_bundle: Option<&SaplingBundle<B>>,
    ) -> Result<Self::SaplingDigest, V7DigestError>;

    /// Digests an Orchard bundle's effects in `version`.
    ///
    /// Returns an error if the bundle storage cannot represent that format's effects.
    fn digest_orchard(
        &self,
        context: BundleContext,
        orchard_bundle: Option<&OrchardBundle<B>>,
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
        context: BundleContext,
        ironwood_bundle: Option<&IronwoodBundle<B>>,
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
    /// The transparent bundle embeds a different V7 lock time.
    TransparentLockTimeMismatch {
        /// The transaction's lock time.
        transaction_lock_time: u32,
        /// The lock time stored with the bundle's effects.
        bundle_lock_time: u32,
    },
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
            Self::TransparentLockTimeMismatch {
                transaction_lock_time,
                bundle_lock_time,
            } => write!(
                f,
                "transparent bundle lock time {bundle_lock_time} does not match the transaction lock time {transaction_lock_time}"
            ),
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

/// Failure to project effects-only transaction data from V7 wire data.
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
    /// A recognized, present bundle is not supported by the selected representation.
    BundleUnavailable {
        /// The identifier of the bundle being converted.
        bundle: BundleId,
    },
    /// Removing authorization would erase the bundle's unsupported V7 declaration.
    UnsupportedSighashInfo {
        /// The identifier of the bundle being projected.
        bundle: BundleId,
    },
    /// A variant-0 coinbase bundle has authorizing data.
    CoinbaseAuthorization,
    /// A shielded bundle is missing authorization needed for typed conversion.
    MissingAuthorization {
        /// The shielded bundle type.
        bundle_type: BundleType,
    },
    /// Retained effecting and authorizing entries do not correspond.
    RetainedBundle(uninterpreted::Error),
    /// The converted parts are inconsistent with one another.
    InconsistentParts(TransactionPartsError),
}

impl V7ConversionError {
    fn from_bundle_codec(bundle: BundleId, error: BundleCodecError) -> Self {
        match error {
            BundleCodecError::BundleUnavailable { .. } | BundleCodecError::SproutUnavailable => {
                Self::BundleUnavailable { bundle }
            }
            BundleCodecError::InvalidEncoding(source) => Self::InvalidPayload { bundle, source },
        }
    }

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
            Self::BundleUnavailable { bundle } => {
                write!(f, "the selected representation cannot hold {bundle:?}")
            }
            Self::UnsupportedSighashInfo { bundle } => {
                write!(f, "cannot project unsupported sighashInfo in {bundle:?}")
            }
            Self::CoinbaseAuthorization => {
                f.write_str("variant-0 coinbase bundle cannot have typed authorizing data")
            }
            Self::MissingAuthorization { bundle_type } => {
                write!(f, "v7 bundle type {bundle_type} has no authorizing data")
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
            | Self::UnsupportedSighashInfo { .. }
            | Self::BundleUnavailable { .. } => None,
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

/// Failure to parse, interpret, or validate a V7 transaction.
///
/// Covers byte-level registry and map rules, native bundle conversion, and the
/// transaction-local consensus rules in [`V7ConsensusError`]. Strict validation
/// entry points require native Sapling, Orchard, and Ironwood support.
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
    /// Native fields of a present selected bundle are invalid or cannot be checked.
    BundleFields {
        /// The identifier of the selected bundle.
        bundle: BundleId,
        /// The field interpretation failure or explicit unavailability.
        source: parts::BundleFieldValidationError,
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
            Self::BundleFields { bundle, source } => {
                write!(f, "native field validation of {bundle:?} failed: {source}")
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
            Self::BundleFields { source, .. } => Some(source),
            Self::Digest(error) => Some(error),
            Self::Consensus(error) => Some(error),
            _ => None,
        }
    }
}

/// Transaction-local V7 consensus rule violations.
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
    /// Selected effects cannot be encoded in their V7 slots.
    Effects(V7DigestError),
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

impl core::fmt::Display for V7ConsensusError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            V7ConsensusError::NotV7 => f.write_str("transaction is not a version 7 transaction"),
            V7ConsensusError::Effects(source) => write!(f, "unrepresentable V7 effects: {source}"),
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

impl core::error::Error for V7ConsensusError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Effects(source) => Some(source),
            _ => None,
        }
    }
}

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

impl<B: Bundles> TransactionData<B>
where
    B::Transparent:
        TransparentAccounting + TransparentInputEffects + CheckV7Effects<TransparentBundle<B>>,
    B::Sapling:
        ShieldedBalance<SaplingBundle<B>> + SaplingV7Rules + CheckV7Effects<SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + OrchardV7Rules<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + OrchardV7Rules<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>,
{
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
        self.check_v7_contextual_rules_with(params, height, Self::check_v7_consensus_rules)
    }

    // Builders check the bundle fields before authorization. The transaction
    // encoding limits are enforced when signing or serializing a transaction.
    #[cfg(all(feature = "sapling", feature = "orchard"))]
    pub(crate) fn check_v7_builder_rules<P: zcash_protocol::consensus::Parameters>(
        &self,
        params: &P,
        height: BlockHeight,
    ) -> Result<(), V7ConsensusError> {
        self.check_v7_contextual_rules_with(params, height, Self::check_v7_local_rules)
    }

    fn check_v7_contextual_rules_with<P: zcash_protocol::consensus::Parameters>(
        &self,
        params: &P,
        height: BlockHeight,
        check_local: impl FnOnce(&Self) -> Result<(), V7ConsensusError>,
    ) -> Result<(), V7ConsensusError> {
        if self.version != TxVersion::V7 {
            return Err(V7ConsensusError::NotV7);
        }
        check_v7_network_context(params, height, self.consensus_branch_id)?;
        check_local(self)?;
        let types = self
            .value_pool_deltas
            .iter()
            .map(|(&bundle_type, _)| bundle_type);
        let effect_types = [
            (BundleType::TRANSPARENT, self.transparent_bundle.is_some()),
            (BundleType::COINBASE, self.coinbase_bundle.is_some()),
            (BundleType::SAPLING, self.sapling_bundle.is_some()),
            (BundleType::ORCHARD, self.orchard_bundle.is_some()),
            (BundleType::IRONWOOD, self.ironwood_bundle.is_some()),
        ]
        .into_iter()
        .filter_map(|(bundle_type, present)| present.then_some(bundle_type));
        for bundle_type in types.chain(effect_types) {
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
    /// the combined transparent output range, and input/output presence.
    /// The [ZIP 219] rules require a nonnegative Sapling pool balance and no Sapling
    /// outputs in a coinbase transaction.
    /// Checks effect encodability before evaluating local rule facts. Returns
    /// [`V7ConsensusError::Effects`] for unrepresentable effects, or the first
    /// local rule violation. Native field interpretation remains separate.
    ///
    /// Whether the transaction is a coinbase transaction is determined by the
    /// presence of its coinbase bundle, as ZIP 248 defines it.
    ///
    /// Each present shielded bundle's balance must equal its value pool delta,
    /// with an absent entry interpreted as zero. Orchard and Ironwood slots require
    /// `orchard_v3` and `ironwood_v3` bundles, respectively. Block- and UTXO-context checks
    /// remain the consumer's responsibility; see [`bytes::TransactionBytes::check_v7_rules`].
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
        if self.version == TxVersion::V7 && self.sprout_bundle.is_none() {
            self.check_v7_representability()
                .map_err(V7ConsensusError::Effects)?;
        }
        self.check_v7_local_rules()
    }

    fn check_v7_local_rules(&self) -> Result<(), V7ConsensusError> {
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
        let orchard = self.orchard_bundle().map(B::Orchard::facts);
        let ironwood = self.ironwood_bundle().map(B::Ironwood::facts);
        let orchard_slots = [
            (BundleType::ORCHARD, orchard),
            (BundleType::IRONWOOD, ironwood),
        ];
        for (bundle_type, facts) in orchard_slots {
            if facts.is_some_and(|facts| !facts.matching_bundle_version) {
                return Err(V7ConsensusError::InvalidBundleVersion { bundle_type });
            }
        }
        let transparent = self.transparent_bundle();
        let tx_in_count = transparent.map_or(0, B::Transparent::input_count);
        let tx_out_count =
            transparent.map_or(0, |bundle| B::Transparent::output_values(bundle).count());
        let sapling_counts = self.sapling_bundle().map(B::Sapling::counts);
        for (bundle_type, empty) in [
            (
                BundleType::TRANSPARENT,
                transparent.is_some() && tx_in_count == 0 && tx_out_count == 0,
            ),
            (BundleType::SAPLING, sapling_counts == Some((0, 0))),
            (
                BundleType::ORCHARD,
                orchard.is_some_and(|facts| facts.action_count == 0),
            ),
            (
                BundleType::IRONWOOD,
                ironwood.is_some_and(|facts| facts.action_count == 0),
            ),
        ] {
            if empty {
                return Err(V7ConsensusError::EmptyEffectBundle { bundle_type });
            }
        }
        if let Some(bundle) = transparent {
            for (index, (format, scheme)) in B::Transparent::pq_output_protocols(bundle).enumerate()
            {
                check_pq_output_protocol(index, format, scheme)?;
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

        // [ZIP 248 §Shielded balance ranges]: from NU6.3 onward, the Orchard
        // pool balance must be nonnegative. V7 is only active from NU8, so the
        // rule always applies. The Ironwood pool balance is unrestricted; the
        // Sapling pool balance is checked after the coinbase restrictions.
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
            if tx_in_count != 0 {
                return Err(V7ConsensusError::CoinbaseTransparentInputs { tx_in_count });
            }

            // [ZIP 248 §Bundle-local rules]: a coinbase transaction must not
            // spend shielded notes either.
            if let Some((spend_count, _)) = sapling_counts
                && spend_count != 0
            {
                return Err(V7ConsensusError::CoinbaseSaplingSpends { spend_count });
            }

            // [ZIP 219 §Consensus rules]: from NU8 onward, a coinbase
            // transaction must not contain any Sapling outputs, including
            // zero-valued ones. V7 is only active from NU8, so the rule always
            // applies.
            if let Some((_, output_count)) = sapling_counts
                && output_count != 0
            {
                return Err(V7ConsensusError::CoinbaseSaplingOutputs { output_count });
            }

            // [ZIP 248 §Bundle-local rules]: `enableSpends` must be 0 in every
            // Orchard protocol bundle of a coinbase transaction. (Coinbase
            // outputs are unspendable until maturity, and enabling spends
            // would allow circumventing the maturity rule.)
            if [orchard, ironwood]
                .into_iter()
                .flatten()
                .any(|facts| facts.spends_enabled)
            {
                return Err(V7ConsensusError::CoinbaseEnableSpendsOrchardSet);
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
        if orchard.is_some_and(|facts| facts.cross_address_enabled) {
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
        let (n_spends_sapling, n_outputs_sapling) = sapling_counts.unwrap_or_default();
        let [orchard_flags, ironwood_flags] =
            [orchard.unwrap_or_default(), ironwood.unwrap_or_default()];
        let zip233_amount = self
            .value_pool_deltas
            .zip233_amount()
            .unwrap_or(Zatoshis::ZERO);

        let has_input_side = is_coinbase
            || tx_in_count > 0
            || n_spends_sapling > 0
            || (orchard_flags.action_count > 0 && orchard_flags.spends_enabled)
            || (ironwood_flags.action_count > 0 && ironwood_flags.spends_enabled);
        if !has_input_side {
            return Err(V7ConsensusError::MissingInputSideCondition);
        }

        let has_output_side = tx_out_count > 0
            || n_outputs_sapling > 0
            || (orchard_flags.action_count > 0 && orchard_flags.outputs_enabled)
            || (ironwood_flags.action_count > 0 && ironwood_flags.outputs_enabled)
            || zip233_amount > Zatoshis::ZERO;
        if !has_output_side {
            return Err(V7ConsensusError::MissingOutputSideCondition);
        }

        if is_coinbase && self.orchard_bundle.is_some() {
            return Err(V7ConsensusError::CoinbaseOrchardActions);
        }
        for (bundle_type, facts) in orchard_slots {
            if facts.is_some_and(|facts| !facts.spends_enabled && !facts.outputs_enabled) {
                return Err(V7ConsensusError::NoSpendsOrOutputs { bundle_type });
            }
        }
        if transparent.is_some_and(|bundle| {
            B::Transparent::legacy_input_effects(bundle)
                .chain(B::Transparent::pq_input_effects(bundle))
                .any(|input| *input.prevout() == (&OutPoint::NULL).into())
        }) {
            return Err(V7ConsensusError::NullPrevout);
        }
        if let Some(bundle) = transparent {
            if let Some(index) = B::Transparent::pq_input_effects(bundle)
                .position(|input| *input.prevout() == (&OutPoint::NULL).into())
            {
                return Err(V7ConsensusError::NullPqPrevout { index });
            }
            let mut prevouts = BTreeSet::new();
            for prevout in B::Transparent::prevouts(bundle) {
                if !prevouts.insert(prevout.clone()) {
                    return Err(V7ConsensusError::DuplicateTransparentPrevout { prevout });
                }
            }
        }
        let output_total = transparent
            .map_or(Some(Zatoshis::ZERO), |bundle| {
                B::Transparent::output_values(bundle).sum()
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

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
mod v4_sapling_tests {
    use alloc::{vec, vec::Vec};

    use corez::io;
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        value::MAX_BALANCE,
    };

    use super::{
        AllNativeTransaction, TxVersion,
        bytes::{
            LegacyTransactionBodyBytes, LegacyTransparentBundleBytes, TransactionBodyBytes,
            TransactionBytes, V4SaplingBundleBytes,
        },
    };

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
            let typed = AllNativeTransaction::read(&wire[..], BranchId::Sapling);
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

#[cfg(all(
    any(test, feature = "test-dependencies"),
    feature = "sapling",
    feature = "orchard"
))]
pub mod testing {
    use proptest::prelude::*;

    use ::transparent::bundle::testing::{self as transparent};
    use zcash_protocol::{
        consensus::BranchId,
        value::{Zatoshis, testing::arb_zatoshis},
    };

    use super::{
        AllNativeTransaction, Authorized, Transaction, TransactionData, TxVersion,
        components::{
            orchard::testing::{self as orchard},
            sapling::testing::{self as sapling},
        },
        parts::NativeBundles,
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
        ) -> TransactionData<NativeBundles<Authorized>> {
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
        pub fn arb_tx(branch_id: BranchId)(tx_data in arb_txdata(branch_id)) -> AllNativeTransaction {
            if tx_data.version() == TxVersion::V7 {
                // Wire round trips also cover unbalanced V7 transactions.
                let digests = tx_data.txid_digests(&()).unwrap();
                let txid = super::to_txid(TxVersion::V7, branch_id, &digests).unwrap();
                Transaction { txid, data: tx_data }
            } else {
                tx_data.freeze().unwrap()
            }
        }
    }
}
