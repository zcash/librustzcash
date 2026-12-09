//! ZIP 248: Extensible Transaction Format types.
//!
//! Typed transactions hold each protocol bundle in its own field; there is no
//! all-typed bundle map. An effecting or authorizing payload whose bundle type
//! or variant this implementation does not interpret is retained in a separate
//! byte map. Value pool delta entries carry no payload, so they remain representable
//! in [`ValuePoolDeltas`] under their open identifiers, subject only to the
//! typed monetary range.

use alloc::{collections::BTreeMap, vec::Vec};
use core::fmt;

use zcash_encoding::MAX_COMPACT_SIZE;
use zcash_protocol::{
    consensus::BlockHeight,
    value::{ZatBalance, Zatoshis},
};

use crate::transaction::bytes::ValuePoolDeltaBytes;

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
use corez::io::{self, Read};
#[cfg(test)]
use {alloc::vec, zcash_encoding::CompactSize};

// ---------------------------------------------------------------------------
// Bundle type and variant identifiers
// ---------------------------------------------------------------------------

/// A bundle type identifier from the V7 Transaction Bundle Type Registry.
///
/// The registry is open: future ZIPs may assign identifiers this implementation
/// does not understand. The raw wire value is therefore retained rather than
/// represented by a closed enum.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BundleType(u64);

impl BundleType {
    /// Transparent inputs and outputs (bundleType 0).
    pub const TRANSPARENT: Self = Self(0);
    /// Coinbase issuance and metadata (bundleType 1). No authorizing data.
    pub const COINBASE: Self = Self(1);
    /// Sapling spends and outputs (bundleType 2).
    pub const SAPLING: Self = Self(2);
    /// Orchard actions acting on the *Orchard pool* (bundleType 3).
    pub const ORCHARD: Self = Self(3);
    /// Orchard actions acting on the *Ironwood pool* (bundleType 4).
    pub const IRONWOOD: Self = Self(4);
    /// Transaction fee, value-only (bundleType 5, ZIP 2002).
    pub const FEE: Self = Self(5);
    /// ZIP 233 NSM field, value-only (bundleType 6, ZIP 233).
    pub const ZIP233_NSM: Self = Self(6);

    /// Constructs a bundle type from its raw wire value, or returns `None` if
    /// the value has no `compactSize` encoding.
    pub const fn new(value: u64) -> Option<Self> {
        if value <= MAX_COMPACT_SIZE as u64 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Returns the raw wire value.
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// Returns `true` if this implementation recognizes the bundle type.
    pub const fn is_known(self) -> bool {
        self.0 <= Self::ZIP233_NSM.0
    }

    /// Returns whether this registered V7 bundle type is available on the network
    /// at the containing or target block height.
    ///
    /// Registration alone does not establish activation. ZIP 233 deploys with
    /// ZIP 248; unknown or reserved types are unavailable.
    pub fn is_available<P: zcash_protocol::consensus::Parameters>(
        self,
        params: &P,
        height: BlockHeight,
    ) -> bool {
        bundle_registry_row(self).is_some_and(|row| !row.reserved)
            && params.is_nu_active(zcash_protocol::consensus::NetworkUpgrade::Nu8, height)
    }
}

impl fmt::Display for BundleType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A bundle variant identifier from the V7 Transaction Bundle Type Registry.
///
/// The registry is open: future ZIPs may assign variants this implementation
/// does not understand. The raw wire value is therefore retained rather than
/// represented by a closed enum.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BundleVariant(u64);

impl BundleVariant {
    /// The default (and currently only assigned) variant for all bundle types.
    pub const DEFAULT: Self = Self(0);

    /// Constructs a bundle variant from its raw wire value, or returns `None`
    /// if the value has no `compactSize` encoding.
    pub const fn new(value: u64) -> Option<Self> {
        if value <= MAX_COMPACT_SIZE as u64 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Returns the raw wire value.
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// Returns `true` if this implementation recognizes the bundle variant.
    pub const fn is_known(self) -> bool {
        self.0 == Self::DEFAULT.0
    }
}

impl fmt::Display for BundleVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The registry columns for a registered V7 bundle type.
///
/// Each column records whether an entry for the bundle type may appear in the
/// corresponding transaction map. A `reserved` row may not appear in any map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BundleRegistryRow {
    pub(crate) value_pool_deltas: bool,
    pub(crate) effect_bundles: bool,
    pub(crate) auth_bundles: bool,
    pub(crate) reserved: bool,
}

/// Constructs a non-reserved registry row.
const fn registry_row(
    value_pool_deltas: bool,
    effect_bundles: bool,
    auth_bundles: bool,
) -> Option<BundleRegistryRow> {
    Some(BundleRegistryRow {
        value_pool_deltas,
        effect_bundles,
        auth_bundles,
        reserved: false,
    })
}

/// Registry rows indexed by bundle type.
const BUNDLE_REGISTRY_ROWS: [Option<BundleRegistryRow>; 7] = [
    registry_row(true, true, true),
    registry_row(true, true, false),
    registry_row(true, true, true),
    registry_row(true, true, true),
    registry_row(true, true, true),
    registry_row(true, false, false),
    registry_row(true, false, false),
];

const _: () = {
    assert!(BUNDLE_REGISTRY_ROWS.len() == BundleType::ZIP233_NSM.to_u64() as usize + 1);
    assert!(BundleType::TRANSPARENT.to_u64() == 0);
    assert!(BundleType::COINBASE.to_u64() == 1);
    assert!(BundleType::SAPLING.to_u64() == 2);
    assert!(BundleType::ORCHARD.to_u64() == 3);
    assert!(BundleType::IRONWOOD.to_u64() == 4);
    assert!(BundleType::FEE.to_u64() == 5);
    assert!(BundleType::ZIP233_NSM.to_u64() == 6);
    let mut index = 0;
    while index < BUNDLE_REGISTRY_ROWS.len() {
        assert!(BUNDLE_REGISTRY_ROWS[index].is_some());
        index += 1;
    }
};

/// Returns the V7 registry row for `bundle_type`, or `None` if the type is not
/// registered for V7.
///
/// No row in the registry is marked Reserved at this revision.
pub(crate) fn bundle_registry_row(bundle_type: BundleType) -> Option<BundleRegistryRow> {
    let index = usize::try_from(bundle_type.to_u64()).ok()?;
    BUNDLE_REGISTRY_ROWS.get(index).copied().flatten()
}

// ---------------------------------------------------------------------------
// BundleId
// ---------------------------------------------------------------------------

/// A `(bundleType, bundleVariant)` pair identifying a protocol bundle.
///
/// Within the period that a given transaction format version is used on the
/// Zcash network, the semantics of the bundle associated with a given
/// `(bundleType, bundleVariant)` pair are fixed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BundleId {
    bundle_type: BundleType,
    bundle_variant: BundleVariant,
}

impl BundleId {
    /// Constructs a BundleId from its type and variant.
    pub const fn new(bundle_type: BundleType, bundle_variant: BundleVariant) -> Self {
        Self {
            bundle_type,
            bundle_variant,
        }
    }

    /// Returns the protocol-level bundle type.
    pub const fn bundle_type(&self) -> BundleType {
        self.bundle_type
    }

    /// Returns the variant within the bundle type.
    pub const fn bundle_variant(&self) -> BundleVariant {
        self.bundle_variant
    }

    /// Returns `(bundleType, bundleVariant)` as raw `u64` values for wire encoding.
    pub const fn wire_key(&self) -> (u64, u64) {
        (self.bundle_type.to_u64(), self.bundle_variant.to_u64())
    }
}

// ---------------------------------------------------------------------------
// Bundle digest resolution
// ---------------------------------------------------------------------------

/// ZIP 248 hashes each bundle using BLAKE2b-256.
pub(super) const BUNDLE_DIGEST_LENGTH: usize = 32;

/// A source of canonical per-bundle digests for bundles the byte layer does not
/// interpret.
///
/// Effecting and authorizing digests are resolved independently: a bundle may
/// have an effecting digest without authorizing data, and a caller may know one
/// digest without the other. The provider is consulted only for bundles whose
/// payload the byte layer cannot digest itself. Each result records its variant;
/// digest consumers require it to match the transaction's variant exactly and
/// require the digest to be 32 bytes.
/// The unit value `()` supplies no digests.
/// A provider describes one transaction and binds each bundle type to a single
/// variant across both effecting and authorizing digests.
///
/// The provider is trusted. The byte layer cannot verify a digest for a bundle
/// it does not interpret, so a transaction identifier computed from supplied
/// digests is only as trustworthy as the source that supplied them. A caller
/// that accepts such a transaction must obtain the digests from a source it
/// trusts, or verify the bundle independently.
pub trait BundleDigestProvider {
    /// Returns the variant and canonical effecting-data digest for `bundle_type`.
    fn effects_digest(
        &self,
        bundle_type: BundleType,
    ) -> Option<(BundleVariant, blake2b_simd::Hash)>;

    /// Returns the variant and canonical authorizing-data digest for `bundle_type`.
    fn auth_digest(&self, bundle_type: BundleType) -> Option<(BundleVariant, blake2b_simd::Hash)>;
}

impl BundleDigestProvider for () {
    fn effects_digest(
        &self,
        _bundle_type: BundleType,
    ) -> Option<(BundleVariant, blake2b_simd::Hash)> {
        None
    }

    fn auth_digest(&self, _bundle_type: BundleType) -> Option<(BundleVariant, blake2b_simd::Hash)> {
        None
    }
}

/// A [`BundleDigestProvider`] backed by explicit per-bundle digests.
///
/// The map is keyed by bundle type, and each entry records its bundle variant
/// and digest. Only one variant of a bundle type may be supplied: insertion
/// rejects a digest for a second variant in either map. Insertion also rejects a second
/// digest for the same bundle and a digest that conflicts with one already
/// present. A digest supplied for a bundle that the transaction does not need
/// is not an error at insertion time; use [`Self::validate_for`] to reject
/// such bundles.
///
/// The supplied digests are trusted: see [`BundleDigestProvider`].
#[derive(Clone, Debug, Default)]
pub struct SuppliedBundleDigests {
    effects: BTreeMap<BundleType, (BundleVariant, blake2b_simd::Hash)>,
    auth: BTreeMap<BundleType, (BundleVariant, blake2b_simd::Hash)>,
}

impl SuppliedBundleDigests {
    /// Constructs an empty set of supplied digests.
    pub fn new() -> Self {
        Self::default()
    }

    /// Supplies the effecting-data digest for `key`.
    ///
    /// Returns [`V7DigestError::DuplicateEffectsDigest`] if a digest for `key`
    /// is already present, [`V7DigestError::ConflictingEffectsDigest`] if it
    /// differs from the one already present, or
    /// [`V7DigestError::ConflictingEffectsBundleVariant`] if a digest for
    /// another variant of `key`'s bundle type is already present.
    pub fn insert_effects(
        &mut self,
        key: BundleId,
        digest: blake2b_simd::Hash,
    ) -> Result<(), V7DigestError> {
        let bundle_type = key.bundle_type();
        if let Some(existing) = self.conflicting_variant(key) {
            return Err(V7DigestError::ConflictingEffectsBundleVariant {
                existing,
                supplied: key,
            });
        }
        match self.effects.get(&bundle_type) {
            Some((_, existing)) if existing == &digest => {
                Err(V7DigestError::DuplicateEffectsDigest { key })
            }
            Some(_) => Err(V7DigestError::ConflictingEffectsDigest { key }),
            None => {
                self.effects
                    .insert(bundle_type, (key.bundle_variant(), digest));
                Ok(())
            }
        }
    }

    /// Supplies the authorizing-data digest for `key`.
    ///
    /// Returns [`V7DigestError::DuplicateAuthDigest`] if a digest for `key` is
    /// already present, [`V7DigestError::ConflictingAuthDigest`] if it differs
    /// from the one already present, or
    /// [`V7DigestError::ConflictingAuthBundleVariant`] if a digest for another
    /// variant of `key`'s bundle type is already present.
    pub fn insert_auth(
        &mut self,
        key: BundleId,
        digest: blake2b_simd::Hash,
    ) -> Result<(), V7DigestError> {
        let bundle_type = key.bundle_type();
        if let Some(existing) = self.conflicting_variant(key) {
            return Err(V7DigestError::ConflictingAuthBundleVariant {
                existing,
                supplied: key,
            });
        }
        match self.auth.get(&bundle_type) {
            Some((_, existing)) if existing == &digest => {
                Err(V7DigestError::DuplicateAuthDigest { key })
            }
            Some(_) => Err(V7DigestError::ConflictingAuthDigest { key }),
            None => {
                self.auth
                    .insert(bundle_type, (key.bundle_variant(), digest));
                Ok(())
            }
        }
    }

    /// Returns the supplied effecting-data digest for `key`, if any.
    pub fn get_effects(&self, key: BundleId) -> Option<&blake2b_simd::Hash> {
        self.effects
            .get(&key.bundle_type())
            .and_then(|(variant, digest)| (*variant == key.bundle_variant()).then_some(digest))
    }

    /// Returns the supplied authorizing-data digest for `key`, if any.
    pub fn get_auth(&self, key: BundleId) -> Option<&blake2b_simd::Hash> {
        self.auth
            .get(&key.bundle_type())
            .and_then(|(variant, digest)| (*variant == key.bundle_variant()).then_some(digest))
    }

    fn conflicting_variant(&self, key: BundleId) -> Option<BundleId> {
        [
            self.effects.get(&key.bundle_type()),
            self.auth.get(&key.bundle_type()),
        ]
        .into_iter()
        .flatten()
        .find_map(|(variant, _)| {
            (*variant != key.bundle_variant()).then_some(BundleId::new(key.bundle_type(), *variant))
        })
    }

    /// Checks that the supplied digests exactly cover the required keys.
    ///
    /// `needed_effects` and `needed_auth` are the keys for which the caller
    /// requires a digest. Every supplied digest must be required, and every
    /// required key must have a supplied digest.
    pub fn validate_for<'a>(
        &self,
        needed_effects: impl IntoIterator<Item = &'a BundleId>,
        needed_auth: impl IntoIterator<Item = &'a BundleId>,
    ) -> Result<(), V7DigestError> {
        let needed_effects: alloc::collections::BTreeSet<BundleId> =
            needed_effects.into_iter().copied().collect();
        let needed_auth: alloc::collections::BTreeSet<BundleId> =
            needed_auth.into_iter().copied().collect();

        for (&bundle_type, &(variant, _)) in &self.effects {
            let key = BundleId::new(bundle_type, variant);
            if !needed_effects.contains(&key) {
                return Err(V7DigestError::UnexpectedEffectsDigest { key });
            }
        }
        for (&bundle_type, &(variant, _)) in &self.auth {
            let key = BundleId::new(bundle_type, variant);
            if !needed_auth.contains(&key) {
                return Err(V7DigestError::UnexpectedAuthDigest { key });
            }
        }
        for &key in &needed_effects {
            if self
                .effects
                .get(&key.bundle_type())
                .is_none_or(|&(variant, _)| variant != key.bundle_variant())
            {
                return Err(V7DigestError::MissingEffectsDigest { key });
            }
        }
        for &key in &needed_auth {
            if self
                .auth
                .get(&key.bundle_type())
                .is_none_or(|&(variant, _)| variant != key.bundle_variant())
            {
                return Err(V7DigestError::MissingAuthDigest { key });
            }
        }
        Ok(())
    }
}

impl BundleDigestProvider for SuppliedBundleDigests {
    fn effects_digest(
        &self,
        bundle_type: BundleType,
    ) -> Option<(BundleVariant, blake2b_simd::Hash)> {
        self.effects.get(&bundle_type).cloned()
    }

    fn auth_digest(&self, bundle_type: BundleType) -> Option<(BundleVariant, blake2b_simd::Hash)> {
        self.auth.get(&bundle_type).cloned()
    }
}

/// An error computing transaction or signature digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum V7DigestError {
    /// A previous PQ coin is missing or extra.
    MissingPqInputContext {
        /// The number of PQ inputs.
        expected: usize,
        /// The number of supplied PQ coins.
        actual: usize,
    },
    /// A previous PQ coin's identifier differs from the input at this position.
    MismatchedPqInputContext {
        /// The first mismatched PQ input.
        index: usize,
    },
    /// A previous-output identifier differs from the input at this position.
    MismatchedTransparentInputContext {
        /// The first context position without a matching transaction input.
        index: usize,
    },
    /// The selected legacy format commits to an anchor that is absent.
    MissingEffectingAnchor,
    /// The transaction is not a version 7 transaction.
    NotV7,
    /// The bundle is not supported by the selected transaction format.
    EffectsVersionMismatch,
    /// The version 7 header cannot encode a zero consensus branch ID.
    ZeroConsensusBranchId,
    /// A present effecting bundle must be omitted when empty.
    EmptyEffectBundle {
        /// The empty bundle's type.
        bundle_type: BundleType,
    },
    /// The explicit value pool delta disagrees with the shielded bundle's balance.
    ShieldedValueBalanceMismatch {
        /// The bundle whose balance is inconsistent.
        bundle_type: BundleType,
        /// The value balance in the typed bundle.
        balance: ZatBalance,
        /// The value pool delta, or zero if omitted.
        delta: ZatBalance,
    },
    /// The value pool delta for a typed bundle has a non-default variant.
    ConflictingValuePoolDeltaVariant {
        /// The value pool delta whose variant conflicts with the typed bundle.
        key: BundleId,
    },
    /// Two Sapling spends have different anchors, but version 7 encodes only one.
    InconsistentSaplingAnchors,
    /// The retained effecting fields cannot be encoded for this bundle.
    InvalidRetainedEffects {
        /// The retained bundle with invalid effecting fields.
        key: BundleId,
    },
    /// An effecting payload cannot be encoded.
    InvalidEffectsEncoding {
        /// The bundle whose effecting fields are invalid.
        key: BundleId,
    },
    /// An authorizing payload cannot be encoded.
    InvalidAuthEncoding {
        /// The bundle whose authorizing fields are invalid.
        key: BundleId,
    },
    /// An effecting payload exceeds the per-entry wire size limit.
    EffectPayloadTooLarge {
        /// The bundle whose effecting payload is too large.
        key: BundleId,
    },
    /// An authorizing payload exceeds the per-entry wire size limit.
    AuthPayloadTooLarge {
        /// The bundle whose authorizing payload is too large.
        key: BundleId,
    },
    /// Signature hashing requires one genuine previous output per transparent input.
    MissingTransparentInputContext {
        /// The number of transparent inputs.
        expected: usize,
        /// The number of supplied previous outputs.
        actual: usize,
    },
    /// An opaque transparent effecting bundle prevents identifying the spent outputs.
    OpaqueTransparentEffects(BundleId),
    /// A previous output's `scriptPubKey` exceeds the CompactSize length limit.
    TransparentInputScriptTooLarge {
        /// The input spending the previous output.
        index: usize,
        /// The script length in bytes.
        length: usize,
    },
    /// A retained entry duplicates a typed bundle slot.
    DuplicateBundleType {
        /// The retained entry that conflicts with the typed bundle.
        key: BundleId,
    },
    /// No effecting-data digest was supplied for an unsupported bundle.
    MissingEffectsDigest {
        /// The bundle whose digest is missing.
        key: BundleId,
    },
    /// No authorizing-data digest was supplied for an unsupported bundle that
    /// has authorizing data.
    MissingAuthDigest {
        /// The bundle whose digest is missing.
        key: BundleId,
    },
    /// A supplied effecting-data digest is not 32 bytes.
    InvalidEffectsDigestLength {
        /// The bundle for which the digest was supplied.
        key: BundleId,
        /// The digest's length in bytes.
        actual: usize,
    },
    /// A supplied authorizing-data digest is not 32 bytes.
    InvalidAuthDigestLength {
        /// The bundle for which the digest was supplied.
        key: BundleId,
        /// The digest's length in bytes.
        actual: usize,
    },
    /// An effecting-data digest was supplied more than once for the same key.
    DuplicateEffectsDigest {
        /// The duplicated key.
        key: BundleId,
    },
    /// An authorizing-data digest was supplied more than once for the same key.
    DuplicateAuthDigest {
        /// The duplicated key.
        key: BundleId,
    },
    /// Two different effecting-data digests were supplied for the same key.
    ConflictingEffectsDigest {
        /// The conflicting key.
        key: BundleId,
    },
    /// Two different authorizing-data digests were supplied for the same key.
    ConflictingAuthDigest {
        /// The conflicting key.
        key: BundleId,
    },
    /// An effecting-data digest was supplied for a second variant of a bundle
    /// type that already has one.
    ConflictingEffectsBundleVariant {
        /// The variant already present.
        existing: BundleId,
        /// The variant whose digest was rejected.
        supplied: BundleId,
    },
    /// An authorizing-data digest was supplied for a second variant of a
    /// bundle type that already has one.
    ConflictingAuthBundleVariant {
        /// The variant already present.
        existing: BundleId,
        /// The variant whose digest was rejected.
        supplied: BundleId,
    },
    /// An effecting-data digest was supplied for a key the transaction does not
    /// need.
    UnexpectedEffectsDigest {
        /// The unexpected key.
        key: BundleId,
    },
    /// An authorizing-data digest was supplied for a key the transaction does
    /// not need.
    UnexpectedAuthDigest {
        /// The unexpected key.
        key: BundleId,
    },
}

impl fmt::Display for V7DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPqInputContext { expected, actual } => write!(
                f,
                "signature hashing needs {expected} PQ coins, but has {actual}"
            ),
            Self::MismatchedPqInputContext { index } => {
                write!(f, "previous PQ coin differs at input {index}")
            }
            Self::MismatchedTransparentInputContext { index } => {
                write!(f, "previous output differs at input {index}")
            }
            Self::MissingEffectingAnchor => f.write_str("legacy effects require a real anchor"),
            Self::NotV7 => f.write_str("transaction is not a version 7 transaction"),
            Self::EffectsVersionMismatch => {
                f.write_str("bundle is not supported by this transaction format")
            }
            Self::ZeroConsensusBranchId => {
                f.write_str("version 7 requires a nonzero consensus branch ID")
            }
            Self::EmptyEffectBundle { bundle_type } => write!(
                f,
                "empty effecting bundleType {} must be omitted from a version 7 transaction",
                bundle_type.to_u64()
            ),
            Self::ShieldedValueBalanceMismatch {
                bundle_type,
                balance,
                delta,
            } => write!(
                f,
                "value pool delta {delta:?} for bundleType {} differs from its bundle's value balance {balance:?}",
                bundle_type.to_u64()
            ),
            Self::ConflictingValuePoolDeltaVariant { key } => write!(
                f,
                "bundleType {} has a typed bundle but its value pool delta has variant {}",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::InconsistentSaplingAnchors => {
                f.write_str("version 7 Sapling spends must share one anchor")
            }
            Self::InvalidRetainedEffects { key } => write!(
                f,
                "retained effects for bundle ({}, {}) are not representable",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::InvalidEffectsEncoding { key } => write!(
                f,
                "effecting payload for bundle ({}, {}) cannot be encoded",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::InvalidAuthEncoding { key } => write!(
                f,
                "authorizing payload for bundle ({}, {}) cannot be encoded",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::EffectPayloadTooLarge { key } => write!(
                f,
                "effecting payload for bundle ({}, {}) exceeds the per-entry size limit",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::AuthPayloadTooLarge { key } => write!(
                f,
                "authorizing payload for bundle ({}, {}) exceeds the per-entry size limit",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::MissingTransparentInputContext { expected, actual } => {
                write!(
                    f,
                    "signature hashing needs {expected} previous outputs, but has {actual}"
                )
            }
            Self::OpaqueTransparentEffects(key) => {
                write!(
                    f,
                    "cannot identify spent outputs for opaque transparent effects {key:?}"
                )
            }
            Self::TransparentInputScriptTooLarge { index, length } => write!(
                f,
                "previous-output script at transparent input {index} exceeds the encoding limit ({length} bytes)"
            ),
            Self::DuplicateBundleType { key } => write!(
                f,
                "retained bundle ({}, {}) duplicates a typed bundle slot",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::MissingEffectsDigest { key } => write!(
                f,
                "no effecting-data digest supplied for bundle ({}, {})",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::MissingAuthDigest { key } => write!(
                f,
                "no authorizing-data digest supplied for bundle ({}, {})",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::InvalidEffectsDigestLength { key, actual } => write!(
                f,
                "effecting-data digest for bundle ({}, {}) has {actual} bytes; expected {BUNDLE_DIGEST_LENGTH}",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::InvalidAuthDigestLength { key, actual } => write!(
                f,
                "authorizing-data digest for bundle ({}, {}) has {actual} bytes; expected {BUNDLE_DIGEST_LENGTH}",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::DuplicateEffectsDigest { key } => write!(
                f,
                "duplicate effecting-data digest for bundle ({}, {})",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::DuplicateAuthDigest { key } => write!(
                f,
                "duplicate authorizing-data digest for bundle ({}, {})",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::ConflictingEffectsDigest { key } => write!(
                f,
                "conflicting effecting-data digests for bundle ({}, {})",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::ConflictingAuthDigest { key } => write!(
                f,
                "conflicting authorizing-data digests for bundle ({}, {})",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::ConflictingEffectsBundleVariant { existing, supplied } => write!(
                f,
                "bundleType {} already has effecting-data for variant {}; cannot supply variant {}",
                existing.bundle_type().to_u64(),
                existing.bundle_variant().to_u64(),
                supplied.bundle_variant().to_u64()
            ),
            Self::ConflictingAuthBundleVariant { existing, supplied } => write!(
                f,
                "bundleType {} already has authorizing-data for variant {}; cannot supply variant {}",
                existing.bundle_type().to_u64(),
                existing.bundle_variant().to_u64(),
                supplied.bundle_variant().to_u64()
            ),
            Self::UnexpectedEffectsDigest { key } => write!(
                f,
                "effecting-data digest supplied for bundle ({}, {}), which the transaction does not need",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
            Self::UnexpectedAuthDigest { key } => write!(
                f,
                "authorizing-data digest supplied for bundle ({}, {}), which the transaction does not need",
                key.bundle_type().to_u64(),
                key.bundle_variant().to_u64()
            ),
        }
    }
}

impl core::error::Error for V7DigestError {}

// CoinbaseBundle
// ---------------------------------------------------------------------------

/// The maximum length of the coinbase bundle's `coinbaseData` field.
///
/// A coinbase `scriptSig` was limited to 100 bytes, of which the leading push
/// of the block height took 5; of the 95 bytes that remained, the
/// `compactSize` length prefix of `coinbaseData` now takes one.
pub const MAX_COINBASE_DATA_LEN: usize = 94;

/// The maximum number of miner signal entries in a coinbase bundle.
///
/// Signal codes are one byte each and must strictly ascend, so there can be at
/// most one entry per possible code.
pub const MAX_MINER_SIGNALS: usize = 256;

/// The size in bytes of a poll digest.
pub const POLL_DIGEST_SIZE: usize = 16;

/// A signal code identifying the subject of a [`MinerSignal`].
///
/// The code space is allocated outside consensus; see
/// [ZIP 248 §MinerSignal](https://zips.z.cash/zip-0248#minersignal).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SignalCode(u8);

impl SignalCode {
    /// Constructs a signal code from its wire value.
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for SignalCode {
    fn from(value: u8) -> Self {
        Self::new(value)
    }
}

/// A miner's level of support for a [`MinerSignal`]'s subject.
///
/// The scale is allocated outside consensus; see
/// [ZIP 248 §MinerSignal](https://zips.z.cash/zip-0248#minersignal).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct LevelOfSupport(u8);

impl LevelOfSupport {
    /// Constructs a level of support from its wire value.
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for LevelOfSupport {
    fn from(value: u8) -> Self {
        Self::new(value)
    }
}

/// One miner signal: a code identifying a subject and a level of support for
/// it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MinerSignal {
    signal_code: SignalCode,
    level_of_support: LevelOfSupport,
}

impl MinerSignal {
    /// Constructs a miner signal from its code and level of support.
    pub const fn from_parts(signal_code: SignalCode, level_of_support: LevelOfSupport) -> Self {
        Self {
            signal_code,
            level_of_support,
        }
    }

    /// Returns the signal code.
    pub const fn signal_code(&self) -> SignalCode {
        self.signal_code
    }

    /// Returns the level of support.
    pub const fn level_of_support(&self) -> LevelOfSupport {
        self.level_of_support
    }
}

/// A digest identifying the poll that a coinbase bundle's miner signals respond
/// to.
///
/// Consensus assigns no structure to the digest; see
/// [ZIP 248 §Coinbase Effecting Data](https://zips.z.cash/zip-0248#coinbase-effecting-data).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct PollDigest([u8; POLL_DIGEST_SIZE]);

impl PollDigest {
    /// Constructs a poll digest from its wire bytes.
    pub const fn new(bytes: [u8; POLL_DIGEST_SIZE]) -> Self {
        Self(bytes)
    }

    /// Returns the wire bytes.
    pub const fn to_bytes(self) -> [u8; POLL_DIGEST_SIZE] {
        self.0
    }

    /// Returns a reference to the wire bytes.
    pub const fn as_bytes(&self) -> &[u8; POLL_DIGEST_SIZE] {
        &self.0
    }
}

impl From<[u8; POLL_DIGEST_SIZE]> for PollDigest {
    fn from(bytes: [u8; POLL_DIGEST_SIZE]) -> Self {
        Self::new(bytes)
    }
}

/// A nonempty list of miner signals, in strictly ascending signal-code order,
/// together with the digest of the poll they respond to.
///
/// The list holds at most [`MAX_MINER_SIGNALS`] entries. The poll digest is
/// always present, because signals cannot exist without a poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinerSignals {
    signals: Vec<MinerSignal>,
    poll_digest: PollDigest,
}

impl MinerSignals {
    /// Constructs a miner signal list and its poll digest, returning `None` if
    /// the list is empty, exceeds [`MAX_MINER_SIGNALS`], or its signal codes do
    /// not strictly ascend.
    pub fn from_parts(signals: Vec<MinerSignal>, poll_digest: PollDigest) -> Option<Self> {
        if signals.is_empty()
            || signals.len() > MAX_MINER_SIGNALS
            || signals
                .windows(2)
                .any(|pair| pair[0].signal_code >= pair[1].signal_code)
        {
            return None;
        }
        Some(Self {
            signals,
            poll_digest,
        })
    }

    /// Returns the signals, in strictly ascending signal-code order.
    pub fn signals(&self) -> &[MinerSignal] {
        &self.signals
    }

    /// Returns the digest of the poll the signals respond to.
    pub fn poll_digest(&self) -> &PollDigest {
        &self.poll_digest
    }
}

/// The largest permitted non-coinbase `nExpiryHeight` value.
pub(crate) const MAX_EXPIRY_HEIGHT: u32 = 499_999_999;

/// The numerator of the fraction of transaction fees that ZIP 235 removes from
/// circulation as the NSM fee contribution.
pub(crate) const NSM_FEE_CONTRIBUTION_NUMERATOR: u64 = 6;

/// The denominator of the fraction of transaction fees that ZIP 235 removes
/// from circulation as the NSM fee contribution.
pub(crate) const NSM_FEE_CONTRIBUTION_DENOMINATOR: u64 = 10;

/// An open identifier from the ZIP 248 Lockbox Identifier Registry.
///
/// Retaining an identifier does not imply that it is assigned or receives
/// funding at any particular height.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct LockboxId(u64);

impl LockboxId {
    /// The deferred funding pool.
    pub const DEFERRED_POOL: Self = Self(0);
    /// The Future Dev and Legal Defense Fund pool.
    pub const FDLDF_POOL: Self = Self(1);

    /// Constructs an identifier, or returns `None` if it exceeds CompactSize's
    /// wire range.
    pub const fn new(value: u64) -> Option<Self> {
        if value <= MAX_COMPACT_SIZE as u64 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Returns the wire identifier.
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// Returns whether this implementation recognizes the assigned identifier.
    pub const fn is_known(self) -> bool {
        self.0 <= Self::FDLDF_POOL.0
    }
}

/// The effecting data of the ZIP 248 coinbase bundle (`bundleType = 1`).
/// [ZIP 248 §Coinbase Bundle](https://zips.z.cash/zip-0248#coinbase-bundle)
///
/// A transaction is a coinbase transaction if and only if it has a coinbase
/// bundle. The bundle replaces the otherwise-unspendable transparent input
/// that identified a coinbase transaction in previous transaction versions,
/// and carries the block height that that input was required to encode.
///
/// `block_subsidy` is the whole of the new issuance for the block, and
/// `lockbox_deposits` records the funding stream deposits by lockbox identifier.
/// The bundle's value pool delta is the subsidy less the total deposits
/// and less the ZIP 235 NSM fee contribution; see
/// [`Self::value_pool_delta`].
///
/// The coinbase bundle has no authorizing data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbaseBundle {
    block_height: BlockHeight,
    block_subsidy: Zatoshis,
    lockbox_deposits: Vec<(LockboxId, Zatoshis)>,
    coinbase_data: Vec<u8>,
    miner_signals: Option<MinerSignals>,
}

impl CoinbaseBundle {
    /// Constructs a coinbase bundle, returning `None` if any of the field
    /// constraints in ZIP 248 §"Coinbase Effecting Data" is violated.
    ///
    /// Deposits must be nonzero, in strictly ascending identifier order, and
    /// total at most the subsidy. Unknown identifiers are retained; registry
    /// validation and height-dependent funding amounts are separate checks.
    pub fn from_parts(
        block_height: BlockHeight,
        block_subsidy: Zatoshis,
        lockbox_deposits: Vec<(LockboxId, Zatoshis)>,
        coinbase_data: Vec<u8>,
        miner_signals: Option<MinerSignals>,
    ) -> Option<Self> {
        let height = u32::from(block_height);
        let total = lockbox_deposits
            .iter()
            .try_fold(Zatoshis::ZERO, |total, (_, value)| total + *value)?;
        if height == 0
            || total > block_subsidy
            || lockbox_deposits
                .iter()
                .any(|(_, value)| *value == Zatoshis::ZERO)
            || lockbox_deposits
                .windows(2)
                .any(|pair| pair[0].0 >= pair[1].0)
            || coinbase_data.len() > MAX_COINBASE_DATA_LEN
        {
            return None;
        }
        Some(Self {
            block_height,
            block_subsidy,
            lockbox_deposits,
            coinbase_data,
            miner_signals,
        })
    }

    /// Returns the height of the block in which the transaction is mined.
    pub fn block_height(&self) -> BlockHeight {
        self.block_height
    }

    /// Returns the block subsidy for that block.
    pub fn block_subsidy(&self) -> Zatoshis {
        self.block_subsidy
    }

    /// Returns nonzero deposits in strictly ascending lockbox identifier order.
    pub fn lockbox_deposits(&self) -> &[(LockboxId, Zatoshis)] {
        &self.lockbox_deposits
    }

    /// Returns the total deposited into all lockboxes.
    pub fn total_lockbox_deposits(&self) -> Zatoshis {
        self.lockbox_deposits
            .iter()
            .fold(Zatoshis::ZERO, |total, (_, value)| {
                (total + *value).expect("constructor bounds the total by the subsidy")
            })
    }

    /// Returns the miner-chosen data. Consensus assigns no meaning to it.
    pub fn coinbase_data(&self) -> &[u8] {
        &self.coinbase_data
    }

    /// Returns the miner signals and their poll digest, if the bundle has
    /// signals.
    pub fn miner_signals(&self) -> Option<&MinerSignals> {
        self.miner_signals.as_ref()
    }

    /// Returns the poll digest, if the bundle has miner signals.
    pub fn poll_digest(&self) -> Option<&PollDigest> {
        self.miner_signals.as_ref().map(MinerSignals::poll_digest)
    }

    /// Returns the value that this bundle contributes to the transparent
    /// transaction value pool, given the block's gross transaction fees: the
    /// block subsidy, less the total lockbox deposits and less the
    /// [ZIP 235 §Consensus rule changes](https://zips.z.cash/zip-0235#consensusrulechanges)
    /// NSM fee contribution `floor(6 * transaction_fees / 10)`. ZIP 235
    /// activates at NU7, before version 7 transactions are enabled at NU8.
    ///
    /// This is the value that
    /// $\mathsf{mValuePoolDeltas}[\mathsf{CoinbaseBundleId}]$
    /// is required to equal. It can be negative. Deriving the contribution
    /// here does not check that `transaction_fees` equals the block's total
    /// fees; that requires block context and is the consumer's responsibility.
    pub fn value_pool_delta(&self, transaction_fees: Zatoshis) -> ZatBalance {
        let subsidy = i128::from(u64::from(self.block_subsidy));
        let lockbox = i128::from(u64::from(self.total_lockbox_deposits()));
        let contribution = (i128::from(u64::from(transaction_fees))
            * i128::from(NSM_FEE_CONTRIBUTION_NUMERATOR))
            / i128::from(NSM_FEE_CONTRIBUTION_DENOMINATOR);
        // Both amounts are at most MAX_MONEY and the contribution is at most
        // 6/10 of MAX_MONEY, so the widened difference fits comfortably in an
        // i64.
        let delta = i64::try_from(subsidy - lockbox - contribution)
            .expect("subsidy, lockbox and fee contribution are at most MAX_MONEY");
        ZatBalance::from_i64(delta).expect("delta is within the ZatBalance range")
    }
}

// ---------------------------------------------------------------------------
// ValuePoolDeltas
// ---------------------------------------------------------------------------

/// An error constructing a value pool delta map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValuePoolDeltaError {
    /// A value pool delta must be nonzero.
    ZeroValue,
    /// The entry duplicates an existing wire key.
    DuplicateEntry,
    /// The bundle type already has an entry with a different variant.
    VariantMismatch {
        /// The bundle type shared by the conflicting entries.
        bundle_type: BundleType,
    },
}

impl fmt::Display for ValuePoolDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroValue => f.write_str("a value pool delta must be nonzero"),
            Self::DuplicateEntry => f.write_str("duplicate value pool delta entry"),
            Self::VariantMismatch { bundle_type } => write!(
                f,
                "bundleType {bundle_type} has entries with different bundleVariants"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ValuePoolDeltaError {}

/// `(bundle_variant, value)` for a value pool delta entry.
pub type VPDeltaValue = (BundleVariant, ZatBalance);

/// The value pool delta map from ZIP 248.
///
/// The map is keyed by the raw bundle type, so entries for bundle types or
/// variants this implementation does not understand are retained without a
/// separate opaque map. Retention is an inspection capability, not
/// recognition: an unknown entry's bundle is not thereby registered, activated,
/// understood, or safe to construct or sign, and consensus validation is a
/// separate step.
///
/// A map is immutable; construct one with [`Self::from_entries`].
/// Entries iterate in canonical order, sorted by bundle type.
#[derive(Clone, Debug, Default)]
pub struct ValuePoolDeltas {
    entries: BTreeMap<BundleType, VPDeltaValue>,
}

impl ValuePoolDeltas {
    /// Constructs a map from entries in any order, omitting zero deltas.
    ///
    /// # Errors
    ///
    /// Rejects duplicate bundle types, including zero-valued entries, with
    /// [`ValuePoolDeltaError::DuplicateEntry`] for equal variants or
    /// [`ValuePoolDeltaError::VariantMismatch`] for different variants.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (BundleId, ZatBalance)>,
    ) -> Result<Self, ValuePoolDeltaError> {
        let mut values = BTreeMap::new();
        for (id, value) in entries {
            if let Some(&(variant, _)) = values.get(&id.bundle_type()) {
                return Err(if variant == id.bundle_variant() {
                    ValuePoolDeltaError::DuplicateEntry
                } else {
                    ValuePoolDeltaError::VariantMismatch {
                        bundle_type: id.bundle_type(),
                    }
                });
            }
            values.insert(id.bundle_type(), (id.bundle_variant(), value));
        }
        values.retain(|_, (_, value)| *value != ZatBalance::zero());
        Ok(Self { entries: values })
    }

    /// Returns an empty value pool delta map.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns true if there are no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns an iterator over entries in canonical order.
    pub fn iter(&self) -> impl Iterator<Item = (&BundleType, &VPDeltaValue)> {
        self.entries.iter()
    }

    /// Sums all deltas, including unknown bundle types, without monetary-range
    /// bounds on intermediate totals.
    pub(crate) fn sum(&self) -> i128 {
        self.entries
            .values()
            .map(|&(_, value)| i128::from(i64::from(value)))
            .sum()
    }

    /// Returns the bundle variant for a given bundle type, if present.
    pub fn bundle_variant(&self, bundle_type: BundleType) -> Option<BundleVariant> {
        self.entries.get(&bundle_type).map(|&(variant, _)| variant)
    }

    /// Returns a bundle type's value pool delta.
    pub fn value_delta(&self, bundle_type: BundleType) -> Option<ZatBalance> {
        self.entries.get(&bundle_type).map(|&(_, value)| value)
    }

    /// Returns the transaction fee as a non-negative amount.
    pub fn fee(&self) -> Option<Zatoshis> {
        self.value_delta(BundleType::FEE)
            .and_then(|value| Zatoshis::try_from(-value).ok())
    }

    /// Returns the ZIP 233 NSM amount as a non-negative value.
    pub fn zip233_amount(&self) -> Option<Zatoshis> {
        self.value_delta(BundleType::ZIP233_NSM)
            .and_then(|value| Zatoshis::try_from(-value).ok())
    }

    /// Converts validated wire entries, which have unique types and nonzero values.
    pub(crate) fn from_wire_entries<E>(
        entries: impl IntoIterator<Item = Result<(BundleType, VPDeltaValue), E>>,
    ) -> Result<Self, E> {
        let mut result = Self::empty();
        for entry in entries {
            let (bundle_type, value) = entry?;
            result.entries.insert(bundle_type, value);
        }
        Ok(result)
    }

    /// Produces all value pool delta entries in canonical wire order, sorted by
    /// `bundleType`.
    pub fn to_wire_entries(&self) -> Vec<ValuePoolDeltaBytes> {
        self.entries
            .iter()
            .map(|(&bundle_type, &(variant, value))| {
                ValuePoolDeltaBytes::from_parts(bundle_type, variant, i64::from(value))
                    .expect("value pool delta map construction enforces wire invariants")
            })
            .collect()
    }
}

#[cfg(test)]
pub(crate) use fixtures::ValuePoolDeltasBuilder;

/// Fixture assembly for tests that vary individual deltas independently.
#[cfg(test)]
mod fixtures {
    use super::*;

    #[derive(Clone, Debug, Default)]
    pub(crate) struct ValuePoolDeltasBuilder {
        entries: BTreeMap<BundleType, VPDeltaValue>,
    }

    impl From<&ValuePoolDeltas> for ValuePoolDeltasBuilder {
        /// Copies a map's entries into a new builder.
        fn from(deltas: &ValuePoolDeltas) -> Self {
            Self {
                entries: deltas.entries.clone(),
            }
        }
    }

    impl ValuePoolDeltasBuilder {
        /// Constructs an empty builder.
        pub fn new() -> Self {
            Self::default()
        }

        /// Sets a bundle's value pool delta, replacing any entry of the same type.
        ///
        /// A zero value removes the entry, so the built map elides it.
        ///
        /// # Errors
        ///
        /// Returns [`ValuePoolDeltaError::VariantMismatch`] if
        /// the builder already has an entry for the bundle type with a different
        /// variant. The builder is unchanged on error.
        pub fn set(
            &mut self,
            bundle_id: BundleId,
            value: ZatBalance,
        ) -> Result<(), ValuePoolDeltaError> {
            let bundle_type = bundle_id.bundle_type();
            let bundle_variant = bundle_id.bundle_variant();
            self.check_variant(bundle_type, bundle_variant)?;
            if value == ZatBalance::zero() {
                self.entries.remove(&bundle_type);
            } else {
                self.entries.insert(bundle_type, (bundle_variant, value));
            }
            Ok(())
        }

        /// Sets the transaction fee as a negative delta.
        ///
        /// # Errors
        ///
        /// Returns [`ValuePoolDeltaError::VariantMismatch`] if the builder already
        /// has a fee entry with a different variant. The builder is unchanged in
        /// that case.
        pub fn set_fee(&mut self, value: Zatoshis) -> Result<(), ValuePoolDeltaError> {
            self.set(
                BundleId::new(BundleType::FEE, BundleVariant::DEFAULT),
                -value,
            )
        }

        /// Sets the ZIP 233 NSM amount as a negative delta.
        ///
        /// # Errors
        ///
        /// Returns [`ValuePoolDeltaError::VariantMismatch`] if the builder already
        /// has a ZIP 233 NSM entry with a different variant. The builder is
        /// unchanged in that case.
        pub fn set_zip233(&mut self, value: Zatoshis) -> Result<(), ValuePoolDeltaError> {
            self.set(
                BundleId::new(BundleType::ZIP233_NSM, BundleVariant::DEFAULT),
                -value,
            )
        }

        /// Inserts a value pool delta entry.
        ///
        /// # Errors
        ///
        /// Returns [`ValuePoolDeltaError::ZeroValue`] for a zero value or
        /// [`ValuePoolDeltaError::DuplicateEntry`] if the bundle type is already
        /// present, regardless of its variant. The builder is unchanged on error.
        pub fn insert(
            &mut self,
            bundle_type: BundleType,
            variant: BundleVariant,
            value: ZatBalance,
        ) -> Result<(), ValuePoolDeltaError> {
            if value == ZatBalance::zero() {
                return Err(ValuePoolDeltaError::ZeroValue);
            }
            if self.entries.contains_key(&bundle_type) {
                return Err(ValuePoolDeltaError::DuplicateEntry);
            }
            self.check_variant(bundle_type, variant)?;
            self.entries.insert(bundle_type, (variant, value));
            Ok(())
        }

        /// Builds the map.
        pub fn build(self) -> ValuePoolDeltas {
            ValuePoolDeltas::from_entries(
                self.entries
                    .into_iter()
                    .map(|(ty, (variant, value))| (BundleId::new(ty, variant), value)),
            )
            .unwrap()
        }

        /// Checks that `bundle_type` has no entry with a different variant.
        fn check_variant(
            &self,
            bundle_type: BundleType,
            variant: BundleVariant,
        ) -> Result<(), ValuePoolDeltaError> {
            if let Some(&(existing, _)) = self.entries.get(&bundle_type)
                && existing != variant
            {
                return Err(ValuePoolDeltaError::VariantMismatch { bundle_type });
            }
            Ok(())
        }
    }
}

/// The wire encoding of a sighash variant 0 `sighashInfo` prefix, shared by
/// `TransparentSighashInfo`, `SaplingSignature` and `OrchardSignature`.
///
/// Per [ZIP 248 §Sighash Variants](https://zips.z.cash/zip-0248#sighash-variants),
/// sighash variant 0 has empty `associatedData` for every bundle type, so
/// `sighashInfo = [0x00]` and the wire encoding is `compactSize(1) || [0x00]`.
/// Variant 0 is the only defined variant.
pub(crate) const V7_SIGHASH_V0_INFO_WIRE: &[u8; 2] = &[0x01, 0x00];

/// Reads and validates a sighash variant 0 `sighashInfo` prefix.
/// [ZIP 248 §Sighash Variants](https://zips.z.cash/zip-0248#sighash-variants)
///
/// Sighash variant 0 encodes as `[0x01, 0x00]` on the wire: compactSize(1) for the
/// info length, then `0x00` for the variant byte. This is the only defined variant.
#[cfg(all(test, feature = "sapling", feature = "orchard"))]
pub(crate) fn consume_v7_sighash_v0_info<R: Read>(
    reader: &mut R,
    _context: &'static str,
) -> io::Result<()> {
    let info_len = CompactSize::read_t::<_, usize>(&mut *reader)?;
    if info_len != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            #[cfg(not(feature = "std"))]
            "unexpected sighashInfo length; only sighash variant 0 is supported",
            #[cfg(feature = "std")]
            alloc::format!(
                "unexpected sighashInfo length {} for {}; only sighash variant 0 is supported",
                info_len,
                _context,
            ),
        ));
    }
    let mut variant = [0u8; 1];
    reader.read_exact(&mut variant)?;
    if variant[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            #[cfg(not(feature = "std"))]
            "unsupported sighash variant",
            #[cfg(feature = "std")]
            alloc::format!(
                "unsupported sighash variant {:#x} for {}",
                variant[0],
                _context,
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_pool_deltas_from_entries() {
        let unknown = BundleId::new(BundleType::new(99).unwrap(), BundleVariant::new(7).unwrap());
        let sapling = BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT);
        let fee = BundleId::new(BundleType::FEE, BundleVariant::DEFAULT);
        let value = ZatBalance::from_i64(10).unwrap();
        let deltas = ValuePoolDeltas::from_entries([
            (unknown, value),
            (fee, -value),
            (sapling, ZatBalance::zero()),
        ])
        .unwrap();
        let entries = deltas.to_wire_entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].bundle_type(), BundleType::FEE);
        assert_eq!(entries[1].bundle_type(), unknown.bundle_type());
        assert_eq!(entries[1].bundle_variant(), unknown.bundle_variant());
        assert_eq!(deltas.fee(), Some(Zatoshis::const_from_u64(10)));
        assert!(ValuePoolDeltas::from_entries([]).unwrap().is_empty());
    }

    #[test]
    fn value_pool_deltas_from_entries_rejects_duplicates_before_zero_elision() {
        let id = BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT);
        let other = BundleId::new(BundleType::SAPLING, BundleVariant::new(1).unwrap());
        for first in [ZatBalance::zero(), ZatBalance::from_i64(1).unwrap()] {
            for second in [ZatBalance::zero(), ZatBalance::from_i64(2).unwrap()] {
                assert!(matches!(
                    ValuePoolDeltas::from_entries([(id, first), (id, second)]),
                    Err(ValuePoolDeltaError::DuplicateEntry),
                ));
                assert!(matches!(
                    ValuePoolDeltas::from_entries([(id, first), (other, second)]),
                    Err(ValuePoolDeltaError::VariantMismatch { .. }),
                ));
            }
        }
    }

    #[test]
    fn registered_bundle_availability_uses_network_height() {
        let earlier = Some(BlockHeight::from_u32(1));
        let params = zcash_protocol::local_consensus::LocalNetwork {
            overwinter: earlier,
            sapling: earlier,
            blossom: earlier,
            heartwood: earlier,
            canopy: earlier,
            nu5: earlier,
            nu6: earlier,
            nu6_1: earlier,
            nu6_2: earlier,
            nu6_3: earlier,
            nu7: earlier,
            nu8: Some(BlockHeight::from_u32(100)),
            #[cfg(zcash_unstable = "nutachyon")]
            nu_tachyon: None,
        };
        for bundle_type in [
            BundleType::TRANSPARENT,
            BundleType::COINBASE,
            BundleType::SAPLING,
            BundleType::ORCHARD,
            BundleType::IRONWOOD,
            BundleType::FEE,
            BundleType::ZIP233_NSM,
        ] {
            assert!(!bundle_type.is_available(&params, BlockHeight::from_u32(99)));
            assert!(bundle_type.is_available(&params, BlockHeight::from_u32(100)));
            assert!(bundle_type.is_available(&params, BlockHeight::from_u32(101)));
        }
        assert!(
            !BundleType::new(u64::from(MAX_COMPACT_SIZE))
                .unwrap()
                .is_available(&params, BlockHeight::from_u32(100))
        );
    }

    #[test]
    fn supplied_digests_bind_one_variant_across_both_maps() {
        let bundle_type = BundleType::new(99).unwrap();
        let key = BundleId::new(bundle_type, BundleVariant::new(7).unwrap());
        let wrong = BundleId::new(bundle_type, BundleVariant::new(8).unwrap());
        let digest = blake2b_simd::Params::new().hash_length(32).hash(&[1]);
        let other = blake2b_simd::Params::new().hash_length(32).hash(&[2]);
        for conflicting_digest in [digest, other] {
            let mut supplied = SuppliedBundleDigests::new();
            supplied.insert_effects(key, digest).unwrap();
            assert_eq!(
                supplied.insert_auth(wrong, conflicting_digest),
                Err(V7DigestError::ConflictingAuthBundleVariant {
                    existing: key,
                    supplied: wrong,
                }),
            );
            assert_eq!(supplied.get_effects(key), Some(&digest));
            assert_eq!(supplied.get_auth(wrong), None);
            supplied.insert_auth(key, other).unwrap();

            let mut supplied = SuppliedBundleDigests::new();
            supplied.insert_auth(key, digest).unwrap();
            assert_eq!(
                supplied.insert_effects(wrong, conflicting_digest),
                Err(V7DigestError::ConflictingEffectsBundleVariant {
                    existing: key,
                    supplied: wrong,
                }),
            );
            assert_eq!(supplied.get_auth(key), Some(&digest));
            assert_eq!(supplied.get_effects(wrong), None);
            supplied.insert_effects(key, other).unwrap();
        }
    }

    #[test]
    fn coinbase_deposits_enforce_canonical_monetary_domain() {
        let bundle = |deposits| {
            CoinbaseBundle::from_parts(
                BlockHeight::from_u32(1),
                Zatoshis::const_from_u64(100),
                deposits,
                vec![],
                None,
            )
        };
        let entry = |id, value| (id, Zatoshis::const_from_u64(value));
        let deferred = LockboxId::DEFERRED_POOL;
        let legal = LockboxId::FDLDF_POOL;
        assert!(bundle(vec![]).is_some());
        for deposits in [
            vec![entry(deferred, 0)],
            vec![entry(deferred, 101)],
            vec![entry(deferred, 50), entry(legal, 51)],
            vec![entry(deferred, 1), entry(deferred, 1)],
            vec![entry(legal, 1), entry(deferred, 1)],
            vec![
                entry(deferred, zcash_protocol::value::MAX_MONEY),
                entry(legal, 1),
            ],
        ] {
            assert!(bundle(deposits).is_none());
        }
        let two = bundle(vec![entry(deferred, 60), entry(legal, 40)]).unwrap();
        assert_eq!(two.total_lockbox_deposits(), Zatoshis::const_from_u64(100));
        assert_eq!(two.value_pool_delta(Zatoshis::ZERO), ZatBalance::zero());
        assert_eq!(
            two.value_pool_delta(Zatoshis::const_from_u64(11)),
            ZatBalance::const_from_i64(-6)
        );
        let unknown = LockboxId::new(253).unwrap();
        assert!(!unknown.is_known());
        assert!(bundle(vec![entry(unknown, 1)]).is_some());
        assert!(LockboxId::new(u64::from(MAX_COMPACT_SIZE)).is_some());
        assert!(LockboxId::new(u64::from(MAX_COMPACT_SIZE) + 1).is_none());
    }

    #[test]
    fn coinbase_value_pool_delta_floors_nsm_fee_contribution() {
        /// Subsidy and lockbox leave 80 zatoshis before the fee contribution.
        const SUBSIDY: Zatoshis = Zatoshis::const_from_u64(100);
        const LOCKBOX: Zatoshis = Zatoshis::const_from_u64(20);
        /// ZIP 235 defines floor(6 * aggregate block fees / 10); 11 fees
        /// contribute 6, not the 7 that rounding to nearest would produce.
        const BLOCK_FEES: Zatoshis = Zatoshis::const_from_u64(11);
        const EXPECTED_DELTA: i64 = 74;
        let bundle = CoinbaseBundle::from_parts(
            BlockHeight::from_u32(1),
            SUBSIDY,
            vec![(LockboxId::DEFERRED_POOL, LOCKBOX)],
            vec![],
            None,
        )
        .unwrap();
        assert_eq!(
            bundle.value_pool_delta(BLOCK_FEES),
            ZatBalance::from_i64(EXPECTED_DELTA).unwrap(),
        );
    }

    #[test]
    fn registry_columns_match_zip248() {
        let row = |bundle_type| bundle_registry_row(bundle_type).unwrap();

        for bundle_type in [
            BundleType::TRANSPARENT,
            BundleType::COINBASE,
            BundleType::SAPLING,
            BundleType::ORCHARD,
            BundleType::IRONWOOD,
            BundleType::FEE,
            BundleType::ZIP233_NSM,
        ] {
            assert!(row(bundle_type).value_pool_deltas);
            assert!(!row(bundle_type).reserved);
        }

        assert!(row(BundleType::TRANSPARENT).effect_bundles);
        assert!(row(BundleType::TRANSPARENT).auth_bundles);
        assert!(row(BundleType::COINBASE).effect_bundles);
        assert!(!row(BundleType::COINBASE).auth_bundles);
        assert!(row(BundleType::SAPLING).effect_bundles);
        assert!(row(BundleType::SAPLING).auth_bundles);
        assert!(row(BundleType::ORCHARD).effect_bundles);
        assert!(row(BundleType::ORCHARD).auth_bundles);
        assert!(row(BundleType::IRONWOOD).effect_bundles);
        assert!(row(BundleType::IRONWOOD).auth_bundles);
        assert!(!row(BundleType::FEE).effect_bundles);
        assert!(!row(BundleType::FEE).auth_bundles);
        assert!(!row(BundleType::ZIP233_NSM).effect_bundles);
        assert!(!row(BundleType::ZIP233_NSM).auth_bundles);

        let unknown = BundleType::new(BundleType::ZIP233_NSM.to_u64() + 1).unwrap();
        assert!(bundle_registry_row(unknown).is_none());
        assert!(
            bundle_registry_row(BundleType::new(u64::from(MAX_COMPACT_SIZE)).unwrap()).is_none()
        );
    }

    #[test]
    fn bundle_id_ordering() {
        assert!(
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT)
                < BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT)
        );
        assert!(
            BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT)
                < BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT)
        );
        assert!(
            BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT)
                < BundleId::new(BundleType::FEE, BundleVariant::DEFAULT)
        );
        assert!(
            BundleId::new(BundleType::FEE, BundleVariant::DEFAULT)
                < BundleId::new(BundleType::ZIP233_NSM, BundleVariant::DEFAULT)
        );
    }

    #[test]
    fn value_pool_deltas_basic() {
        let mut vp = ValuePoolDeltasBuilder::new();
        let empty = vp.clone().build();
        assert!(empty.is_empty());
        assert_eq!(empty.fee(), None);
        assert_eq!(empty.zip233_amount(), None);

        vp.set_fee(Zatoshis::from_u64(1000).unwrap()).unwrap();
        let with_fee = vp.clone().build();
        assert!(!with_fee.is_empty());
        assert_eq!(with_fee.fee(), Some(Zatoshis::from_u64(1000).unwrap()));

        vp.set_zip233(Zatoshis::from_u64(5000).unwrap()).unwrap();
        assert_eq!(
            vp.clone().build().zip233_amount(),
            Some(Zatoshis::from_u64(5000).unwrap())
        );

        let sap_vb = ZatBalance::from_i64(100_000).unwrap();
        vp.set(
            BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
            sap_vb,
        )
        .unwrap();
        assert_eq!(
            vp.clone().build().value_delta(BundleType::SAPLING),
            Some(sap_vb)
        );

        // Iteration order should be by bundle type
        let types: Vec<BundleType> = vp
            .build()
            .iter()
            .map(|(bundle_type, _)| *bundle_type)
            .collect();
        assert_eq!(
            types,
            vec![BundleType::SAPLING, BundleType::FEE, BundleType::ZIP233_NSM,]
        );
    }

    #[test]
    fn value_pool_deltas_zero_omitted() {
        let mut vp = ValuePoolDeltasBuilder::new();
        vp.set(
            BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
            ZatBalance::zero(),
        )
        .unwrap();
        // Zero values should not be stored
        let vp = vp.build();
        assert!(vp.is_empty());
        assert_eq!(vp.value_delta(BundleType::SAPLING), None);
    }

    /// A finished map can seed a new builder, preserving its entries.
    #[test]
    fn value_pool_deltas_builder_from_existing() {
        let mut vp = ValuePoolDeltasBuilder::new();
        vp.insert(
            BundleType::SAPLING,
            BundleVariant::DEFAULT,
            ZatBalance::from_i64(1).unwrap(),
        )
        .unwrap();
        let existing = vp.build();

        let mut rebuilt = ValuePoolDeltasBuilder::from(&existing);
        rebuilt.set_fee(Zatoshis::const_from_u64(2)).unwrap();
        let rebuilt = rebuilt.build();
        assert_eq!(
            rebuilt.value_delta(BundleType::SAPLING),
            Some(ZatBalance::from_i64(1).unwrap())
        );
        assert_eq!(rebuilt.fee(), Some(Zatoshis::const_from_u64(2)));
    }

    #[test]
    fn value_pool_delta_bytes_roundtrip() {
        let entry =
            ValuePoolDeltaBytes::from_parts(BundleType::SAPLING, BundleVariant::DEFAULT, -50_000)
                .unwrap();

        let mut buf = Vec::new();
        entry.write(&mut buf).unwrap();

        let parsed = ValuePoolDeltaBytes::read(&buf[..]).unwrap();
        assert_eq!(parsed, entry);
    }

    /// The wire form is exactly two one-byte compact sizes followed by the
    /// eight value bytes, with no asset discriminant between them.
    #[test]
    fn value_pool_delta_bytes_wire_is_type_variant_value() {
        let entry =
            ValuePoolDeltaBytes::from_parts(BundleType::SAPLING, BundleVariant::DEFAULT, -50_000)
                .unwrap();

        let mut buf = Vec::new();
        entry.write(&mut buf).unwrap();

        let mut expected = vec![BundleType::SAPLING.to_u64() as u8, 0];
        expected.extend_from_slice(&(-50_000i64).to_le_bytes());
        assert_eq!(buf, expected);
    }

    #[test]
    fn value_pool_delta_bytes_rejects_zero() {
        let mut buf = Vec::new();
        CompactSize::write(&mut buf, 0).unwrap();
        CompactSize::write(&mut buf, 0).unwrap();
        buf.extend_from_slice(&0i64.to_le_bytes());

        assert!(ValuePoolDeltaBytes::read(&buf[..]).is_err());
    }

    #[test]
    fn value_pool_delta_bytes_rejects_zero_value() {
        assert!(
            ValuePoolDeltaBytes::from_parts(BundleType::SAPLING, BundleVariant::DEFAULT, 0)
                .is_err()
        );
    }

    #[test]
    fn bundle_identifiers_are_compact_size_bounded() {
        let max = u64::from(MAX_COMPACT_SIZE);
        assert!(BundleType::new(max - 1).is_some());
        assert_eq!(BundleType::new(max).map(BundleType::to_u64), Some(max));
        assert!(BundleType::new(max + 1).is_none());
        assert!(BundleVariant::new(max - 1).is_some());
        assert_eq!(
            BundleVariant::new(max).map(BundleVariant::to_u64),
            Some(max)
        );
        assert!(BundleVariant::new(max + 1).is_none());

        // Unknown identifiers within the encoding range are retained.
        let unknown = BundleType::new(max).unwrap();
        assert!(!unknown.is_known());
        let unknown_variant = BundleVariant::new(max).unwrap();
        assert!(!unknown_variant.is_known());
    }

    #[test]
    fn value_pool_deltas_reject_duplicate_entry() {
        let mut vp = ValuePoolDeltasBuilder::new();
        vp.insert(
            BundleType::SAPLING,
            BundleVariant::DEFAULT,
            ZatBalance::from_i64(1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            vp.insert(
                BundleType::SAPLING,
                BundleVariant::DEFAULT,
                ZatBalance::from_i64(2).unwrap()
            ),
            Err(ValuePoolDeltaError::DuplicateEntry)
        );
    }

    /// A duplicate bundle type is rejected even when its variant differs.
    #[test]
    fn value_pool_deltas_reject_duplicate_type_with_different_variant() {
        let mut vp = ValuePoolDeltasBuilder::new();
        vp.insert(
            BundleType::SAPLING,
            BundleVariant::DEFAULT,
            ZatBalance::from_i64(1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            vp.insert(
                BundleType::SAPLING,
                BundleVariant::new(1).unwrap(),
                ZatBalance::from_i64(3).unwrap()
            ),
            Err(ValuePoolDeltaError::DuplicateEntry)
        );

        let mut vp = ValuePoolDeltasBuilder::new();
        vp.insert(
            BundleType::new(8).unwrap(),
            BundleVariant::new(0).unwrap(),
            ZatBalance::from_i64(1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            vp.insert(
                BundleType::new(8).unwrap(),
                BundleVariant::new(0).unwrap(),
                ZatBalance::from_i64(2).unwrap()
            ),
            Err(ValuePoolDeltaError::DuplicateEntry)
        );
    }

    #[test]
    fn value_pool_deltas_setter_rejects_opaque_variant_conflict() {
        let mut vp = ValuePoolDeltasBuilder::new();
        vp.insert(
            BundleType::SAPLING,
            BundleVariant::new(1).unwrap(),
            ZatBalance::from_i64(1).unwrap(),
        )
        .unwrap();
        let before = vp.clone().build().to_wire_entries();

        let expected = Err(ValuePoolDeltaError::VariantMismatch {
            bundle_type: BundleType::SAPLING,
        });
        assert_eq!(
            vp.set(
                BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
                ZatBalance::from_i64(2).unwrap(),
            ),
            expected
        );
        assert_eq!(vp.clone().build().to_wire_entries(), before);
        assert_eq!(
            vp.set(
                BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
                ZatBalance::zero(),
            ),
            expected
        );
        assert_eq!(vp.build().to_wire_entries(), before);
    }

    /// The map is keyed and emitted purely by bundle type, including for
    /// unknown types and non-default variants.
    #[test]
    fn value_pool_deltas_emit_by_bundle_type() {
        let mut vp = ValuePoolDeltasBuilder::new();
        vp.insert(
            BundleType::SAPLING,
            BundleVariant::DEFAULT,
            ZatBalance::from_i64(1).unwrap(),
        )
        .unwrap();
        vp.insert(
            BundleType::ORCHARD,
            BundleVariant::DEFAULT,
            ZatBalance::from_i64(2).unwrap(),
        )
        .unwrap();
        vp.insert(
            BundleType::new(8).unwrap(),
            BundleVariant::new(3).unwrap(),
            ZatBalance::from_i64(3).unwrap(),
        )
        .unwrap();

        let entries = vp.build().to_wire_entries();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].bundle_type(), BundleType::SAPLING);
        assert_eq!(entries[1].bundle_type(), BundleType::ORCHARD);
        assert_eq!(entries[2].bundle_type(), BundleType::new(8).unwrap());
        assert_eq!(entries[2].bundle_variant(), BundleVariant::new(3).unwrap());
    }
}

#[cfg(test)]
mod miner_signal_tests {
    use super::*;

    fn signal(code: u8, level: u8) -> MinerSignal {
        MinerSignal::from_parts(SignalCode::new(code), LevelOfSupport::new(level))
    }

    fn digest() -> PollDigest {
        PollDigest::new([0x11; POLL_DIGEST_SIZE])
    }

    fn signals(signals: Vec<MinerSignal>) -> Option<MinerSignals> {
        MinerSignals::from_parts(signals, digest())
    }

    fn bundle(miner_signals: Option<MinerSignals>) -> Option<CoinbaseBundle> {
        CoinbaseBundle::from_parts(
            BlockHeight::from(100u32),
            Zatoshis::from_u64(1_000_000).unwrap(),
            vec![],
            vec![],
            miner_signals,
        )
    }

    #[test]
    fn accessors_round_trip() {
        let signals = signals(vec![signal(1, 0x10), signal(9, 0x90)]).unwrap();
        let bundle = bundle(Some(signals.clone())).unwrap();
        assert_eq!(bundle.miner_signals(), Some(&signals));
        assert_eq!(
            bundle.miner_signals().unwrap().signals()[1]
                .signal_code()
                .to_u8(),
            9
        );
        assert_eq!(
            bundle.miner_signals().unwrap().signals()[1]
                .level_of_support()
                .to_u8(),
            0x90
        );
        assert_eq!(bundle.poll_digest(), Some(&digest()));
    }

    #[test]
    fn absent_signals_have_no_digest() {
        let bundle = bundle(None).unwrap();
        assert_eq!(bundle.miner_signals(), None);
        assert_eq!(bundle.poll_digest(), None);
    }

    #[test]
    fn signal_lists_must_be_nonempty() {
        assert!(signals(vec![]).is_none());
        assert!(signals(vec![signal(1, 0)]).is_some());
    }

    #[test]
    fn signal_codes_must_strictly_ascend() {
        assert!(signals(vec![signal(1, 0), signal(1, 0)]).is_none());
        assert!(signals(vec![signal(2, 0), signal(1, 0)]).is_none());
        assert!(signals(vec![signal(1, 0), signal(2, 0)]).is_some());
    }

    #[test]
    fn signal_count_is_at_most_all_codes() {
        let all: Vec<_> = (0u8..=255).map(|code| signal(code, 0)).collect();
        assert_eq!(all.len(), MAX_MINER_SIGNALS);
        assert!(signals(all.clone()).is_some());

        let mut over = all;
        over.push(signal(0, 0));
        assert_eq!(over.len(), MAX_MINER_SIGNALS + 1);
        assert!(signals(over).is_none());
    }
}
