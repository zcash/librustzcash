use core::convert::Infallible;

use corez::io;

use super::{
    Absent, BundleContext, BundleSet, Bundles, ByteIronwood, ByteOrchard, ByteSapling, ByteSprout,
    ByteTransparent, CheckLegacyEffects, CheckV7Effects, DecodeBundle, EffectsOnlyBundles,
    IronwoodPart, LegacySproutContext, OrchardPart, OrchardWire, SaplingPart, SaplingWire,
    ShieldedBalance, Sprout, SproutPart, Transparent, TransparentAccounting, TransparentPart,
    TransparentWire, V7ByteIronwoodEffects, V7ByteOrchardEffects, V7ByteSaplingEffects,
    V7ByteTransparentEffects,
};
use crate::transaction::{
    EffectsTransactionError, TransactionData, TxVersion, bytes::V7AuthBundleBytes, uninterpreted,
    zip248::BundleType,
};

#[cfg(feature = "sapling")]
use super::Sapling;
#[cfg(feature = "orchard")]
use super::{Ironwood, Orchard};

/// A slot representation that cannot contain transaction authorization.
///
/// Implementations must not encode proofs, signatures, or other authorizing
/// fields. Native Sprout does not satisfy this contract.
pub trait EffectsOnlyPart {
    /// Returns whether a present slot can preserve effect commitments in `version`.
    ///
    /// An empty slot does not require this capability for its transaction's format.
    fn supports_effects_version(version: TxVersion) -> bool;
}

impl<T, Sp, Sa, O, I> EffectsOnlyBundles for BundleSet<T, Sp, Sa, O, I>
where
    T: TransparentPart + EffectsOnlyPart,
    Sp: SproutPart + EffectsOnlyPart,
    Sa: SaplingPart + EffectsOnlyPart,
    O: OrchardPart + EffectsOnlyPart,
    I: IronwoodPart + EffectsOnlyPart,
{
    fn supports_effects_version(version: TxVersion) -> bool {
        matches!(version, TxVersion::V5 | TxVersion::V6 | TxVersion::V7)
            && T::supports_effects_version(version)
            && Sp::supports_effects_version(version)
            && Sa::supports_effects_version(version)
            && O::supports_effects_version(version)
            && I::supports_effects_version(version)
    }

    fn supports_effects(data: &TransactionData<Self>) -> bool {
        Self::supports_effects_in(data)
    }
}

impl<T, Sp, Sa, O, I> BundleSet<T, Sp, Sa, O, I>
where
    T: TransparentPart + EffectsOnlyPart,
    Sp: SproutPart + EffectsOnlyPart,
    Sa: SaplingPart + EffectsOnlyPart,
    O: OrchardPart + EffectsOnlyPart,
    I: IronwoodPart + EffectsOnlyPart,
{
    // Projection preserves slot presence while changing the selected representations.
    fn supports_effects_in<B: Bundles>(data: &TransactionData<B>) -> bool {
        let version = data.version;
        matches!(version, TxVersion::V5 | TxVersion::V6 | TxVersion::V7)
            && (data.transparent_bundle.is_none() || T::supports_effects_version(version))
            && (data.sprout_bundle.is_none() || Sp::supports_effects_version(version))
            && (data.sapling_bundle.is_none() || Sa::supports_effects_version(version))
            && (data.orchard_bundle.is_none() || O::supports_effects_version(version))
            && (data.ironwood_bundle.is_none() || I::supports_effects_version(version))
    }
}

impl EffectsOnlyPart for Absent {
    fn supports_effects_version(version: TxVersion) -> bool {
        matches!(version, TxVersion::V5 | TxVersion::V6 | TxVersion::V7)
    }
}

impl EffectsOnlyPart for Transparent<transparent::bundle::EffectsOnly> {
    fn supports_effects_version(version: TxVersion) -> bool {
        Absent::supports_effects_version(version)
    }
}

#[cfg(feature = "sapling")]
impl EffectsOnlyPart for Sapling<sapling::bundle::EffectsOnly> {
    fn supports_effects_version(version: TxVersion) -> bool {
        Absent::supports_effects_version(version)
    }
}

#[cfg(feature = "orchard")]
macro_rules! orchard_effects_version {
    ($selection:ident) => {
        impl EffectsOnlyPart for $selection<orchard::bundle::EffectsOnly> {
            fn supports_effects_version(version: TxVersion) -> bool {
                Absent::supports_effects_version(version)
            }
        }
    };
}

#[cfg(feature = "orchard")]
orchard_effects_version!(Orchard);
#[cfg(feature = "orchard")]
orchard_effects_version!(Ironwood);

macro_rules! byte_effects_version {
    ($($selection:ident),+ $(,)?) => {$(
        impl EffectsOnlyPart for $selection {
            fn supports_effects_version(version: TxVersion) -> bool {
                version == TxVersion::V7
            }
        }
    )+};
}

byte_effects_version!(
    V7ByteTransparentEffects,
    V7ByteSaplingEffects,
    V7ByteOrchardEffects,
    V7ByteIronwoodEffects,
);

macro_rules! projection_role {
    ($role:ident, $part:ident, $context:ty) => {
        /// Removes a slot's authorization without changing its effect commitments or balance.
        ///
        /// V5 effecting anchors are retained; V6 and V7 authorizing anchors are
        /// discarded. Recognizable unsupported signature-hash declarations must
        /// return an error before their authorization is erased.
        pub trait $role: $part {
            /// The effect-only representation of the same protocol slot.
            type Effects: $part + EffectsOnlyPart;

            /// Projects a present bundle, rejecting unsupported formats or declarations.
            fn project_effects(
                bundle: Self::Bundle,
                context: $context,
            ) -> Result<<Self::Effects as $part>::Bundle, EffectsTransactionError>;
        }

        impl $role for Absent {
            type Effects = Absent;

            fn project_effects(
                bundle: Infallible,
                _: $context,
            ) -> Result<Infallible, EffectsTransactionError> {
                match bundle {}
            }
        }
    };
}

projection_role!(ProjectTransparentEffects, TransparentPart, BundleContext);
projection_role!(ProjectSproutEffects, SproutPart, LegacySproutContext);
projection_role!(ProjectSaplingEffects, SaplingPart, BundleContext);
projection_role!(ProjectOrchardEffects, OrchardPart, BundleContext);
projection_role!(ProjectIronwoodEffects, IronwoodPart, BundleContext);

/// Composes effect projection across the explicitly selected protocol slots.
///
/// Implementations preserve headers, slot presence, balances, coinbase data, and
/// retained effects. They reject unsupported declarations before discarding
/// selected or retained authorization. Present byte effects require V7; empty
/// byte-backed slots do not restrict the transaction format.
pub trait ProjectEffectsBundles: Bundles {
    /// The resulting effect-only selection.
    type Effects: EffectsOnlyBundles;

    /// Checks representability and projects the selected slots.
    ///
    /// Returns an error for unsupported formats, inconsistent effects, or a
    /// signature-hash declaration that cannot be discarded.
    fn project_effects(
        data: TransactionData<Self>,
    ) -> Result<TransactionData<Self::Effects>, EffectsTransactionError>
    where
        Self: Sized;
}

impl<T, Sp, Sa, O, I> ProjectEffectsBundles for BundleSet<T, Sp, Sa, O, I>
where
    T: ProjectTransparentEffects
        + TransparentAccounting
        + CheckLegacyEffects<<T as TransparentPart>::Bundle>
        + CheckV7Effects<<T as TransparentPart>::Bundle>,
    Sp: ProjectSproutEffects + CheckLegacyEffects<<Sp as SproutPart>::Bundle>,
    Sa: ProjectSaplingEffects
        + ShieldedBalance<<Sa as SaplingPart>::Bundle>
        + CheckLegacyEffects<<Sa as SaplingPart>::Bundle>
        + CheckV7Effects<<Sa as SaplingPart>::Bundle>,
    O: ProjectOrchardEffects
        + ShieldedBalance<<O as OrchardPart>::Bundle>
        + CheckLegacyEffects<<O as OrchardPart>::Bundle>
        + CheckV7Effects<<O as OrchardPart>::Bundle>,
    I: ProjectIronwoodEffects
        + ShieldedBalance<<I as IronwoodPart>::Bundle>
        + CheckLegacyEffects<<I as IronwoodPart>::Bundle>
        + CheckV7Effects<<I as IronwoodPart>::Bundle>,
{
    type Effects = BundleSet<T::Effects, Sp::Effects, Sa::Effects, O::Effects, I::Effects>;

    fn project_effects(
        data: TransactionData<Self>,
    ) -> Result<TransactionData<Self::Effects>, EffectsTransactionError> {
        if !Self::Effects::supports_effects_in(&data) {
            return Err(EffectsTransactionError::UnsupportedVersion(data.version));
        }
        if data.version == TxVersion::V7 {
            data.check_v7_representability()?;
        } else {
            data.validate_effects_version_consistency(data.version)
                .and_then(|()| data.check_legacy_bundle_effects())
                .map_err(EffectsTransactionError::InconsistentData)?;
        }
        for auth in data
            .uninterpreted_bundles
            .values()
            .filter_map(uninterpreted::Bundle::auth)
        {
            check_auth(auth)?;
        }
        let transparent = data.bundle_context(data.version, BundleType::TRANSPARENT);
        let sprout = LegacySproutContext::new(data.version, data.consensus_branch_id);
        let sapling = data.bundle_context(data.version, BundleType::SAPLING);
        let orchard = data.bundle_context(data.version, BundleType::ORCHARD);
        let ironwood = data.bundle_context(data.version, BundleType::IRONWOOD);
        let mut projected = data.try_map_representation::<Self::Effects, _>(
            |b| b.map(|b| T::project_effects(b, transparent)).transpose(),
            |b| b.map(|b| Sp::project_effects(b, sprout)).transpose(),
            |b| b.map(|b| Sa::project_effects(b, sapling)).transpose(),
            |b| b.map(|b| O::project_effects(b, orchard)).transpose(),
            |b| b.map(|b| I::project_effects(b, ironwood)).transpose(),
        )?;
        projected.uninterpreted_bundles = projected
            .uninterpreted_bundles
            .into_iter()
            .map(|(key, bundle)| (key, bundle.into_effects()))
            .collect();
        Ok(projected)
    }
}

fn check_auth(auth: &V7AuthBundleBytes) -> Result<(), EffectsTransactionError> {
    if auth.has_unsupported_sighash_info() {
        Err(EffectsTransactionError::UnsupportedSighashInfo(
            auth.digest_key(),
        ))
    } else {
        Ok(())
    }
}

fn wrong_format() -> EffectsTransactionError {
    EffectsTransactionError::InconsistentData(io::Error::new(
        io::ErrorKind::InvalidInput,
        "bundle cannot be projected in this transaction format",
    ))
}

fn check_projection<P, B>(bundle: &B, context: BundleContext) -> Result<(), EffectsTransactionError>
where
    P: CheckLegacyEffects<B> + CheckV7Effects<B>,
{
    match context.version() {
        TxVersion::V7 => P::check_v7_effects(bundle, context).map_err(Into::into),
        TxVersion::V5 | TxVersion::V6 => {
            P::check_legacy_effects(bundle, context.version(), context.branch_id())
                .map_err(EffectsTransactionError::InconsistentData)
        }
        version => Err(EffectsTransactionError::UnsupportedVersion(version)),
    }
}

macro_rules! sprout_projection {
    ($selection:ident) => {
        impl ProjectSproutEffects for $selection {
            type Effects = Absent;

            fn project_effects(
                _: Self::Bundle,
                _: LegacySproutContext,
            ) -> Result<Infallible, EffectsTransactionError> {
                Err(wrong_format())
            }
        }
    };
}

sprout_projection!(Sprout);
sprout_projection!(ByteSprout);

impl ProjectTransparentEffects for Transparent<transparent::bundle::Authorized> {
    type Effects = Transparent<transparent::bundle::EffectsOnly>;

    fn project_effects(
        bundle: Self::Bundle,
        context: BundleContext,
    ) -> Result<<Self::Effects as TransparentPart>::Bundle, EffectsTransactionError> {
        check_projection::<Self, _>(&bundle, context)?;
        Ok(bundle.map_authorization_with(|_| (), |_| transparent::bundle::EffectsOnly))
    }
}

impl ProjectTransparentEffects for Transparent<transparent::bundle::EffectsOnly> {
    type Effects = Self;

    fn project_effects(
        bundle: Self::Bundle,
        context: BundleContext,
    ) -> Result<<Self::Effects as TransparentPart>::Bundle, EffectsTransactionError> {
        check_projection::<Self, _>(&bundle, context)?;
        Ok(bundle)
    }
}

#[cfg(feature = "sapling")]
impl ProjectSaplingEffects for Sapling<sapling::bundle::Authorized> {
    type Effects = Sapling<sapling::bundle::EffectsOnly>;

    fn project_effects(
        bundle: Self::Bundle,
        context: BundleContext,
    ) -> Result<<Self::Effects as SaplingPart>::Bundle, EffectsTransactionError> {
        check_projection::<Self, _>(&bundle, context)?;
        Ok(bundle.map_authorization_with_anchor(
            (),
            |_, anchor| (context.version() == TxVersion::V5).then_some(anchor),
            |_, _| (),
            |_, _| (),
            |_, _| (),
            |_, _| sapling::bundle::EffectsOnly,
        ))
    }
}

#[cfg(feature = "sapling")]
impl ProjectSaplingEffects for Sapling<sapling::bundle::EffectsOnly> {
    type Effects = Self;

    fn project_effects(
        bundle: Self::Bundle,
        context: BundleContext,
    ) -> Result<<Self::Effects as SaplingPart>::Bundle, EffectsTransactionError> {
        check_projection::<Self, _>(&bundle, context)?;
        Ok(bundle.map_authorization_with_anchor(
            (),
            |_, anchor| {
                if context.version() == TxVersion::V5 {
                    anchor
                } else {
                    None
                }
            },
            |_, _| (),
            |_, _| (),
            |_, _| (),
            |_, _| sapling::bundle::EffectsOnly,
        ))
    }
}

#[cfg(feature = "orchard")]
macro_rules! orchard_projection {
    ($role:ident, $part:ident, $selection:ident) => {
        impl $role for $selection<orchard::bundle::Authorized> {
            type Effects = $selection<orchard::bundle::EffectsOnly>;

            fn project_effects(
                bundle: Self::Bundle,
                context: BundleContext,
            ) -> Result<<Self::Effects as $part>::Bundle, EffectsTransactionError> {
                check_projection::<Self, _>(&bundle, context)?;
                Ok(bundle.map_authorization_with_anchor(
                    &mut (),
                    |_, anchor| (context.version() == TxVersion::V5).then_some(anchor),
                    |_, _, _| (),
                    |_, _| orchard::bundle::EffectsOnly,
                ))
            }
        }

        impl $role for $selection<orchard::bundle::EffectsOnly> {
            type Effects = Self;

            fn project_effects(
                bundle: Self::Bundle,
                context: BundleContext,
            ) -> Result<<Self::Effects as $part>::Bundle, EffectsTransactionError> {
                check_projection::<Self, _>(&bundle, context)?;
                Ok(bundle.map_authorization_with_anchor(
                    &mut (),
                    |_, anchor| {
                        if context.version() == TxVersion::V5 {
                            anchor
                        } else {
                            None
                        }
                    },
                    |_, _, _| (),
                    |_, _| orchard::bundle::EffectsOnly,
                ))
            }
        }
    };
}

#[cfg(feature = "orchard")]
orchard_projection!(ProjectOrchardEffects, OrchardPart, Orchard);
#[cfg(feature = "orchard")]
orchard_projection!(ProjectIronwoodEffects, IronwoodPart, Ironwood);

impl ProjectTransparentEffects for ByteTransparent {
    type Effects = V7ByteTransparentEffects;

    fn project_effects(
        bundle: Self::Bundle,
        context: BundleContext,
    ) -> Result<<Self::Effects as TransparentPart>::Bundle, EffectsTransactionError> {
        check_projection::<Self, _>(&bundle, context)?;
        let TransparentWire::V7(wire) = bundle.into_wire() else {
            return Err(wrong_format());
        };
        let (effects, auth) = wire.into_parts();
        if let Some(auth) = auth {
            check_auth(&V7AuthBundleBytes::Transparent(auth))?;
        }
        V7ByteTransparentEffects::decode_bundle(effects, context).map_err(|error| {
            EffectsTransactionError::InconsistentData(io::Error::new(
                io::ErrorKind::InvalidInput,
                error,
            ))
        })
    }
}

impl ProjectSaplingEffects for ByteSapling {
    type Effects = V7ByteSaplingEffects;

    fn project_effects(
        bundle: Self::Bundle,
        context: BundleContext,
    ) -> Result<<Self::Effects as SaplingPart>::Bundle, EffectsTransactionError> {
        check_projection::<Self, _>(&bundle, context)?;
        let SaplingWire::V7(effects, auth) = bundle.into_wire() else {
            return Err(wrong_format());
        };
        check_auth(&V7AuthBundleBytes::Sapling(auth))?;
        Ok(effects)
    }
}

macro_rules! byte_orchard_projection {
    ($role:ident, $part:ident, $selection:ident, $effects:ident, $auth:ident) => {
        impl $role for $selection {
            type Effects = $effects;

            fn project_effects(
                bundle: Self::Bundle,
                context: BundleContext,
            ) -> Result<<Self::Effects as $part>::Bundle, EffectsTransactionError> {
                check_projection::<Self, _>(&bundle, context)?;
                let OrchardWire::V7(effects, auth) = bundle.into_wire() else {
                    return Err(wrong_format());
                };
                check_auth(&V7AuthBundleBytes::$auth(auth))?;
                Ok(effects)
            }
        }
    };
}

byte_orchard_projection!(
    ProjectOrchardEffects,
    OrchardPart,
    ByteOrchard,
    V7ByteOrchardEffects,
    Orchard
);

macro_rules! byte_effects_projection {
    ($role:ident, $part:ident, $selection:ident) => {
        impl $role for $selection {
            type Effects = Self;

            fn project_effects(
                bundle: Self::Bundle,
                context: BundleContext,
            ) -> Result<<Self::Effects as $part>::Bundle, EffectsTransactionError> {
                check_projection::<Self, _>(&bundle, context)?;
                Ok(bundle)
            }
        }
    };
}

byte_effects_projection!(
    ProjectTransparentEffects,
    TransparentPart,
    V7ByteTransparentEffects
);
byte_effects_projection!(ProjectSaplingEffects, SaplingPart, V7ByteSaplingEffects);
byte_effects_projection!(ProjectOrchardEffects, OrchardPart, V7ByteOrchardEffects);
byte_effects_projection!(ProjectIronwoodEffects, IronwoodPart, V7ByteIronwoodEffects);

#[cfg(test)]
mod tests {
    use alloc::vec;

    use zcash_protocol::consensus::{BlockHeight, BranchId};

    use super::{
        Absent, BundleContext, BundleSet, EffectsTransactionError, ProjectTransparentEffects,
        TransactionData, Transparent, TxVersion,
    };
    use crate::transaction::zip248::{BundleId, BundleType, BundleVariant};

    #[test]
    fn legacy_projection_rejects_empty_present_native_bundles() {
        type Selection =
            BundleSet<Transparent<transparent::bundle::Authorized>, Absent, Absent, Absent, Absent>;
        let bundle = transparent::bundle::Bundle::from_legacy_parts(
            vec![],
            vec![],
            transparent::bundle::Authorized,
        );
        let context = BundleContext::new(
            TxVersion::V5,
            BranchId::Nu5,
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            0,
        );
        assert!(matches!(
            Transparent::<transparent::bundle::Authorized>::project_effects(
                bundle.clone(),
                context
            ),
            Err(EffectsTransactionError::InconsistentData(_)),
        ));
        let data = TransactionData::<Selection>::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            BlockHeight::from_u32(0),
            Some(bundle),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(
            data.into_effects(),
            Err(EffectsTransactionError::InconsistentData(_))
        ));
    }
}
byte_orchard_projection!(
    ProjectIronwoodEffects,
    IronwoodPart,
    ByteIronwood,
    V7ByteIronwoodEffects,
    Ironwood
);
