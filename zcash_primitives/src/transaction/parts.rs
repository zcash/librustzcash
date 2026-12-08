//! Wire, commitment, and projection capabilities of transaction parts.
//!
//! Implement a representation trait for each slot that uses your own bundle
//! type. Implement the associated complete or effects capability to use that
//! representation with [`super::Authorized`] or [`super::EffectsOnly`]. A
//! complete part's writer and commitments must describe the same data its
//! reader accepts. Effects projection must not retain authorization.
//!
//! A downstream Sprout part can reuse the canonical wire codec, for example:
//!
//! ```
//! use alloc::borrow::Cow;
//! use corez::io;
//! use zcash_primitives::transaction::{
//!     Authorized, bytes::SproutBundleBytes,
//!     components::{NoOrchard, NoSapling, RetainEntries, RetainSprout, SproutPart},
//!     parts::CompleteSprout,
//! };
//! use zcash_protocol::value::ZatBalance;
//!
//! extern crate alloc;
//!
//! struct Part;
//!
//! #[derive(Debug)]
//! struct Bundle(SproutBundleBytes);
//!
//! impl SproutPart for Part {
//!     type Bundle = Bundle;
//!     type Retention = RetainEntries;
//!
//!     fn value_balance(bundle: &Bundle) -> Option<ZatBalance> {
//!         RetainSprout::value_balance(&bundle.0)
//!     }
//! }
//!
//! impl CompleteSprout for Part {
//!     fn read_legacy(bundle: Option<SproutBundleBytes>) -> io::Result<Option<Bundle>> {
//!         Ok(bundle.map(Bundle))
//!     }
//!
//!     fn write_legacy(bundle: &Bundle) -> io::Result<Cow<'_, SproutBundleBytes>> {
//!         Ok(Cow::Borrowed(&bundle.0))
//!     }
//! }
//!
//! type WithCustomSprout = Authorized<NoSapling, NoOrchard, NoOrchard, Part>;
//! ```
//!
//! A custom complete representation is not proof of consensus validation.
//! Known formats have canonical commitment rules. For unknown v7 identifiers
//! or variants, an external [`super::zip248::BundleDigestProvider`] is required
//! when computing the corresponding effects or authorization commitment.

use alloc::borrow::Cow;

use blake2b_simd::Hash;
use corez::io::{self, Write};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};

use super::{
    TxVersion,
    bytes::{
        OrchardBundleBytes, SaplingBundleBytes, SproutBundleBytes, V4SaplingBundleBytes,
        V7OrchardAuthBytes, V7OrchardBundleBytes, V7SaplingAuthBytes, V7SaplingBundleBytes,
    },
    components::{
        NoOrchard, NoSapling, OrchardPart, RejectSprout, RetainSprout, SaplingPart, Sprout,
        SproutPart,
    },
    zip248::V7DigestError,
};

mod retained;
mod transparent;
pub use retained::{
    RetainOrchard, RetainSapling, RetainedOrchard, RetainedOrchardEffects, RetainedOrchardPart,
    RetainedSapling, RetainedSaplingEffects, RetainedSaplingPart,
};
pub use transparent::{
    CompleteTransparent, MapTransparentAuth, ProjectTransparent, RejectTransparent,
    RetainTransparent, RetainedTransparent, RetainedTransparentPart, Transparent, TransparentPart,
    TransparentSigningPart,
};

#[cfg(feature = "sapling")]
use super::components::{Sapling, sapling as sapling_serialization};
#[cfg(feature = "orchard")]
use {
    super::components::{Orchard, orchard as orchard_serialization},
    orchard::{ValuePool, bundle::BundleVersion},
};

/// A Sapling part that can represent a complete transaction.
pub trait AuthorizedSaplingPart: CompleteSapling {}
impl<S: CompleteSapling> AuthorizedSaplingPart for S {}

/// An Orchard part that can represent a complete transaction.
pub trait AuthorizedOrchardPart: CompleteOrchard {}
impl<O: CompleteOrchard> AuthorizedOrchardPart for O {}

/// A Sapling part that does not store authorizing data.
pub trait EffectsSaplingPart: ProjectSapling {}
impl<S: ProjectSapling> EffectsSaplingPart for S {}

/// An Orchard part that does not store authorizing data.
pub trait EffectsOrchardPart: ProjectOrchard {}
impl<O: ProjectOrchard> EffectsOrchardPart for O {}

/// Reads and writes a complete Sprout bundle. The legacy transaction codec
/// selects the JoinSplit proof format from the transaction version.
pub trait CompleteSprout: SproutPart {
    /// Interprets a bundle from the legacy transaction body.
    /// Returns an error if the representation cannot accept the bundle.
    fn read_legacy(bundle: Option<SproutBundleBytes>) -> io::Result<Option<Self::Bundle>>;

    /// Supplies the wire fields, including the JoinSplit signature.
    /// Returns an error if the bundle cannot be encoded.
    fn write_legacy(bundle: &Self::Bundle) -> io::Result<Cow<'_, SproutBundleBytes>>;
}

impl CompleteSprout for Sprout {
    fn read_legacy(bundle: Option<SproutBundleBytes>) -> io::Result<Option<Self::Bundle>> {
        bundle.map(SproutBundleBytes::into_bundle).transpose()
    }

    fn write_legacy(bundle: &Self::Bundle) -> io::Result<Cow<'_, SproutBundleBytes>> {
        bundle.to_bytes().map(Cow::Owned)
    }
}

impl CompleteSprout for RetainSprout {
    fn read_legacy(bundle: Option<SproutBundleBytes>) -> io::Result<Option<Self::Bundle>> {
        Ok(bundle)
    }

    fn write_legacy(bundle: &Self::Bundle) -> io::Result<Cow<'_, SproutBundleBytes>> {
        Ok(Cow::Borrowed(bundle))
    }
}

impl CompleteSprout for RejectSprout {
    fn read_legacy(bundle: Option<SproutBundleBytes>) -> io::Result<Option<Self::Bundle>> {
        if bundle.is_some() {
            Err(unselected_protocol("Sprout"))
        } else {
            Ok(None)
        }
    }

    fn write_legacy(bundle: &Self::Bundle) -> io::Result<Cow<'_, SproutBundleBytes>> {
        match *bundle {}
    }
}

/// Encoding, authorizing commitments, and effects projection for a complete
/// Sapling representation. A codec must preserve every field it accepts.
pub trait CompleteSapling: SaplingPart {
    /// Representation that cannot contain Sapling proofs or signatures.
    type Effects: EffectsSaplingPart;

    /// Interprets v4 components and their separately encoded binding signature.
    /// Errors if the components cannot be represented.
    fn read_v4(
        bundle: Option<V4SaplingBundleBytes>,
        binding_sig: Option<[u8; 64]>,
    ) -> io::Result<Option<Self::Bundle>>;

    /// Interprets v5/v6 components. Errors if they cannot be represented.
    fn read_v5(bundle: Option<SaplingBundleBytes>) -> io::Result<Option<Self::Bundle>>;

    /// Interprets v7 components and their pool balance.
    /// Errors if the components cannot be represented.
    fn read_v7(
        effects: &V7SaplingBundleBytes,
        auth: Option<&V7SaplingAuthBytes>,
        balance: ZatBalance,
    ) -> io::Result<Self::Bundle>;

    /// Encodes v4 components and their binding signature.
    fn write_v4(bundle: &Self::Bundle) -> io::Result<(V4SaplingBundleBytes, Option<[u8; 64]>)>;

    /// Writes v5/v6 components, including the absence encoding for `None`.
    /// Errors if the bundle cannot be encoded or the writer fails.
    fn write_v5<W: Write>(writer: W, bundle: Option<&Self::Bundle>) -> io::Result<()>;

    /// Encodes v7 effects and authorization. Errors if the bundle cannot be encoded.
    fn write_v7(
        bundle: &Self::Bundle,
    ) -> io::Result<(V7SaplingBundleBytes, Option<V7SaplingAuthBytes>)>;

    /// Removes proofs and signatures, keeping anchors only if effecting.
    /// Returns an error when the representation cannot be projected.
    fn into_effects(
        bundle: Self::Bundle,
        retain_anchor: bool,
    ) -> io::Result<<Self::Effects as SaplingPart>::Bundle>;

    /// Returns the legacy authorizing digest and optional v7 authorizing digest.
    /// The latter is absent for an absent bundle.
    fn witness_digest(
        version: TxVersion,
        bundle: Option<&Self::Bundle>,
    ) -> Result<(Hash, Option<Hash>), V7DigestError>;
}

/// Encoding, authorizing commitments, and effects projection for a complete
/// Orchard-protocol representation. A codec must preserve every field it accepts.
pub trait CompleteOrchard: OrchardPart {
    /// Representation that cannot contain Orchard-protocol proofs or signatures.
    type Effects: EffectsOrchardPart;

    /// Interprets v5/v6 components in the requested pool and branch.
    /// Errors if the components cannot be represented.
    fn read_v5(
        bundle: Option<OrchardBundleBytes>,
        branch_id: BranchId,
        ironwood: bool,
    ) -> io::Result<Option<Self::Bundle>>;

    /// Interprets v7 components in the requested pool and branch.
    /// Errors if the components cannot be represented.
    fn read_v7(
        effects: &V7OrchardBundleBytes,
        auth: Option<Cow<'_, V7OrchardAuthBytes>>,
        balance: ZatBalance,
        branch_id: BranchId,
        ironwood: bool,
    ) -> io::Result<Self::Bundle>;

    /// Writes v5/v6 components, including the absence encoding for `None`.
    /// Errors if the bundle cannot be encoded or the writer fails.
    fn write_v5<W: Write>(
        writer: W,
        bundle: Option<&Self::Bundle>,
        ironwood: bool,
    ) -> io::Result<()>;

    /// Encodes v7 effects and authorization. Errors if the bundle cannot be encoded.
    fn write_v7(
        bundle: &Self::Bundle,
    ) -> io::Result<(V7OrchardBundleBytes, Option<V7OrchardAuthBytes>)>;

    /// Removes proofs and signatures, keeping the anchor only if effecting.
    fn into_effects(
        bundle: Self::Bundle,
        retain_anchor: bool,
    ) -> <Self::Effects as OrchardPart>::Bundle;

    /// Returns the legacy authorizing digest and optional v7 authorizing digest
    /// in the requested pool's domain. Errors if the bundle cannot be committed.
    fn witness_digest(
        version: TxVersion,
        bundle: Option<&Self::Bundle>,
        ironwood: bool,
    ) -> Result<(Hash, Option<Hash>), V7DigestError>;
}

/// A Sapling representation that contains only effects, never authorization.
pub trait ProjectSapling: SaplingPart {
    /// Interprets v7 effects with the associated balance.
    /// Errors if the effects cannot be represented.
    fn project(effects: &V7SaplingBundleBytes, balance: ZatBalance) -> io::Result<Self::Bundle>;
}

/// An Orchard-protocol representation containing only effects.
pub trait ProjectOrchard: OrchardPart {
    /// Interprets v7 effects in the requested pool.
    /// Errors if the effects cannot be represented.
    fn project(
        effects: &V7OrchardBundleBytes,
        balance: ZatBalance,
        ironwood: bool,
    ) -> io::Result<Self::Bundle>;
}

pub(super) fn unselected_protocol(protocol: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        alloc::format!(
            "{protocol} is not interpreted by this transaction type; use TransactionBytes"
        ),
    )
}

impl<const RETAIN: bool> CompleteSapling for NoSapling<RETAIN> {
    type Effects = Self;

    fn read_v4(
        bundle: Option<V4SaplingBundleBytes>,
        _: Option<[u8; 64]>,
    ) -> io::Result<Option<Self::Bundle>> {
        if bundle.is_some_and(|bundle| !bundle.is_empty() || bundle.value_balance() != 0) {
            Err(unselected_protocol("Sapling"))
        } else {
            Ok(None)
        }
    }

    fn read_v5(bundle: Option<SaplingBundleBytes>) -> io::Result<Option<Self::Bundle>> {
        if bundle.is_some() {
            Err(unselected_protocol("Sapling"))
        } else {
            Ok(None)
        }
    }

    fn read_v7(
        _: &V7SaplingBundleBytes,
        _: Option<&V7SaplingAuthBytes>,
        _: ZatBalance,
    ) -> io::Result<Self::Bundle> {
        Err(unselected_protocol("Sapling"))
    }

    fn write_v4(bundle: &Self::Bundle) -> io::Result<(V4SaplingBundleBytes, Option<[u8; 64]>)> {
        match *bundle {}
    }

    fn write_v5<W: Write>(writer: W, _: Option<&Self::Bundle>) -> io::Result<()> {
        SaplingBundleBytes::write_opt(writer, None)
    }

    fn write_v7(
        bundle: &Self::Bundle,
    ) -> io::Result<(V7SaplingBundleBytes, Option<V7SaplingAuthBytes>)> {
        match *bundle {}
    }

    fn into_effects(
        bundle: Self::Bundle,
        _: bool,
    ) -> io::Result<<Self::Effects as SaplingPart>::Bundle> {
        match bundle {}
    }

    fn witness_digest(
        version: TxVersion,
        _: Option<&Self::Bundle>,
    ) -> Result<(Hash, Option<Hash>), V7DigestError> {
        Ok((super::txid::sapling_witness_empty(version), None))
    }
}

impl<const RETAIN: bool> CompleteOrchard for NoOrchard<RETAIN> {
    type Effects = Self;

    fn read_v5(
        bundle: Option<OrchardBundleBytes>,
        _: BranchId,
        ironwood: bool,
    ) -> io::Result<Option<Self::Bundle>> {
        if bundle.is_some() {
            Err(unselected_protocol(if ironwood {
                "Ironwood"
            } else {
                "Orchard"
            }))
        } else {
            Ok(None)
        }
    }

    fn read_v7(
        _: &V7OrchardBundleBytes,
        _: Option<Cow<'_, V7OrchardAuthBytes>>,
        _: ZatBalance,
        _: BranchId,
        ironwood: bool,
    ) -> io::Result<Self::Bundle> {
        Err(unselected_protocol(if ironwood {
            "Ironwood"
        } else {
            "Orchard"
        }))
    }

    fn write_v5<W: Write>(writer: W, _: Option<&Self::Bundle>, _: bool) -> io::Result<()> {
        OrchardBundleBytes::write_opt(writer, None)
    }

    fn write_v7(
        bundle: &Self::Bundle,
    ) -> io::Result<(V7OrchardBundleBytes, Option<V7OrchardAuthBytes>)> {
        match *bundle {}
    }

    fn into_effects(bundle: Self::Bundle, _: bool) -> <Self::Effects as OrchardPart>::Bundle {
        match bundle {}
    }

    fn witness_digest(
        version: TxVersion,
        _: Option<&Self::Bundle>,
        ironwood: bool,
    ) -> Result<(Hash, Option<Hash>), V7DigestError> {
        let version = if ironwood { TxVersion::V6 } else { version };
        Ok((
            super::txid::orchard_empty_digest(version, ironwood, true),
            None,
        ))
    }
}

impl<const RETAIN: bool> ProjectSapling for NoSapling<RETAIN> {
    fn project(_: &V7SaplingBundleBytes, _: ZatBalance) -> io::Result<Self::Bundle> {
        Err(unselected_protocol("Sapling"))
    }
}

impl<const RETAIN: bool> ProjectOrchard for NoOrchard<RETAIN> {
    fn project(
        _: &V7OrchardBundleBytes,
        _: ZatBalance,
        ironwood: bool,
    ) -> io::Result<Self::Bundle> {
        Err(unselected_protocol(if ironwood {
            "Ironwood"
        } else {
            "Orchard"
        }))
    }
}

#[cfg(feature = "sapling")]
impl CompleteSapling for Sapling<sapling::bundle::Authorized> {
    type Effects = Sapling<sapling::bundle::EffectsOnly>;

    fn read_v4(
        bundle: Option<V4SaplingBundleBytes>,
        binding_sig: Option<[u8; 64]>,
    ) -> io::Result<Option<Self::Bundle>> {
        match bundle {
            Some(bundle) => bundle.to_authorized(binding_sig),
            None => Ok(None),
        }
    }

    fn read_v5(bundle: Option<SaplingBundleBytes>) -> io::Result<Option<Self::Bundle>> {
        bundle
            .as_ref()
            .map(SaplingBundleBytes::to_authorized)
            .transpose()
    }

    fn read_v7(
        effects: &V7SaplingBundleBytes,
        auth: Option<&V7SaplingAuthBytes>,
        balance: ZatBalance,
    ) -> io::Result<Self::Bundle> {
        auth.ok_or_else(|| missing_v7_auth("Sapling"))?
            .to_authorized(effects, balance)
    }

    fn write_v4(bundle: &Self::Bundle) -> io::Result<(V4SaplingBundleBytes, Option<[u8; 64]>)> {
        Ok((
            V4SaplingBundleBytes::from_bundle(bundle),
            Some(bundle.authorization().binding_sig.into()),
        ))
    }

    fn write_v5<W: Write>(writer: W, bundle: Option<&Self::Bundle>) -> io::Result<()> {
        sapling_serialization::write_v5_bundle(writer, bundle)
    }

    fn write_v7(
        bundle: &Self::Bundle,
    ) -> io::Result<(V7SaplingBundleBytes, Option<V7SaplingAuthBytes>)> {
        Ok((
            V7SaplingBundleBytes::from_bundle(bundle),
            Some(V7SaplingAuthBytes::from_bundle(bundle)?),
        ))
    }

    fn into_effects(
        bundle: Self::Bundle,
        retain_anchor: bool,
    ) -> io::Result<<Self::Effects as SaplingPart>::Bundle> {
        Ok(bundle.map_authorization_with_anchor(
            (),
            |_, anchor| retain_anchor.then_some(anchor),
            |_, _| (),
            |_, _| (),
            |_, _| (),
            |_, _| sapling::bundle::EffectsOnly,
        ))
    }

    fn witness_digest(
        version: TxVersion,
        bundle: Option<&Self::Bundle>,
    ) -> Result<(Hash, Option<Hash>), V7DigestError> {
        Ok(if version == TxVersion::V7 {
            let digest = super::txid::hash_v7_sapling_auth(bundle);
            (digest, bundle.map(|_| digest))
        } else {
            (super::txid::sapling_witness_digest(version, bundle), None)
        })
    }
}

#[cfg(feature = "orchard")]
impl CompleteOrchard for Orchard<orchard::bundle::Authorized> {
    type Effects = Orchard<orchard::bundle::EffectsOnly>;

    fn read_v5(
        bundle: Option<OrchardBundleBytes>,
        branch_id: BranchId,
        ironwood: bool,
    ) -> io::Result<Option<Self::Bundle>> {
        let pool = if ironwood {
            ValuePool::Ironwood
        } else {
            ValuePool::Orchard
        };
        bundle
            .map(|bundle| {
                bundle.into_authorized(orchard_serialization::bundle_version_for_branch(
                    branch_id, pool,
                ))
            })
            .transpose()
    }

    fn read_v7(
        effects: &V7OrchardBundleBytes,
        auth: Option<Cow<'_, V7OrchardAuthBytes>>,
        balance: ZatBalance,
        branch_id: BranchId,
        ironwood: bool,
    ) -> io::Result<Self::Bundle> {
        let pool = if ironwood {
            ValuePool::Ironwood
        } else {
            ValuePool::Orchard
        };
        let version = orchard_serialization::bundle_version_for_branch(branch_id, pool);
        match auth.ok_or_else(|| missing_v7_auth(if ironwood { "Ironwood" } else { "Orchard" }))? {
            Cow::Borrowed(auth) => auth.to_authorized(effects, balance, version),
            Cow::Owned(auth) => auth.into_authorized(effects, balance, version),
        }
    }

    fn write_v5<W: Write>(
        writer: W,
        bundle: Option<&Self::Bundle>,
        ironwood: bool,
    ) -> io::Result<()> {
        if ironwood {
            orchard_serialization::write_v6_bundle(bundle, writer)
        } else {
            orchard_serialization::write_v5_bundle(bundle, writer)
        }
    }

    fn write_v7(
        bundle: &Self::Bundle,
    ) -> io::Result<(V7OrchardBundleBytes, Option<V7OrchardAuthBytes>)> {
        orchard_serialization::v7_bundle_to_bytes(bundle)
            .map(|(effects, auth)| (effects, Some(auth)))
    }

    fn into_effects(
        bundle: Self::Bundle,
        retain_anchor: bool,
    ) -> <Self::Effects as OrchardPart>::Bundle {
        bundle.map_authorization_with_anchor(
            &mut (),
            |_, anchor| retain_anchor.then_some(anchor),
            |_, _, _| (),
            |_, _| orchard::bundle::EffectsOnly,
        )
    }

    fn witness_digest(
        version: TxVersion,
        bundle: Option<&Self::Bundle>,
        ironwood: bool,
    ) -> Result<(Hash, Option<Hash>), V7DigestError> {
        if version == TxVersion::V7 {
            let digest = if ironwood {
                super::txid::hash_v7_ironwood_auth(bundle)
            } else {
                super::txid::hash_v7_orchard_auth(bundle)
            };
            Ok((digest, bundle.map(|_| digest)))
        } else {
            let pool = if ironwood {
                ValuePool::Ironwood
            } else {
                ValuePool::Orchard
            };
            Ok((
                super::txid::orchard_witness_digest(version, pool, bundle)?,
                None,
            ))
        }
    }
}

#[cfg(any(feature = "sapling", feature = "orchard"))]
fn missing_v7_auth(protocol: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        alloc::format!("v7 {protocol} effecting data has no authorizing data"),
    )
}

#[cfg(feature = "sapling")]
impl ProjectSapling for Sapling<sapling::bundle::EffectsOnly> {
    fn project(effects: &V7SaplingBundleBytes, balance: ZatBalance) -> io::Result<Self::Bundle> {
        sapling_serialization::effects_from_v7_bytes(effects, balance)
    }
}

#[cfg(feature = "orchard")]
impl ProjectOrchard for Orchard<orchard::bundle::EffectsOnly> {
    fn project(
        effects: &V7OrchardBundleBytes,
        balance: ZatBalance,
        ironwood: bool,
    ) -> io::Result<Self::Bundle> {
        let version = if ironwood {
            BundleVersion::ironwood_v3()
        } else {
            BundleVersion::orchard_v3()
        };
        orchard_serialization::effects_from_v7_bytes(effects, balance, version)
    }
}
