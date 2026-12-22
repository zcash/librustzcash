use super::{IronwoodPart, OrchardPart, SaplingPart, SproutPart, Transparent, TransparentPart};

#[cfg(feature = "sapling")]
use super::Sapling;
#[cfg(feature = "orchard")]
use super::{Ironwood, Orchard};

/// Preserves a slot's representation, effects, and authorization unchanged.
pub struct KeepAuthorization;

/// Adapts a protocol's native authorization mapper to a selected transaction slot.
pub struct NativeAuthorizationMap<M>(M);

impl<M> NativeAuthorizationMap<M> {
    /// Wraps a native protocol authorization mapper.
    pub const fn new(mapper: M) -> Self {
        Self(mapper)
    }
}

macro_rules! mapping_role {
    ($name:ident, $part:ident) => {
        /// Effect-preserving, infallible authorization mapping for one protocol slot.
        ///
        /// Implementations preserve all effecting fields, including V5 anchors and
        /// value balances. The mapper may change only authorization typestate.
        pub trait $name<To: $part, M>: $part {
            /// Maps authorization without changing the bundle's effects.
            fn map_authorization(bundle: Self::Bundle, mapper: M) -> To::Bundle;
        }

        impl<P: $part> $name<P, KeepAuthorization> for P {
            fn map_authorization(bundle: Self::Bundle, _: KeepAuthorization) -> Self::Bundle {
                bundle
            }
        }
    };
}

mapping_role!(MapTransparentAuthorization, TransparentPart);
mapping_role!(MapSproutAuthorization, SproutPart);
mapping_role!(MapSaplingAuthorization, SaplingPart);
mapping_role!(MapOrchardAuthorization, OrchardPart);
mapping_role!(MapIronwoodAuthorization, IronwoodPart);

impl<A, B, M> MapTransparentAuthorization<Transparent<B>, NativeAuthorizationMap<M>>
    for Transparent<A>
where
    A: transparent::bundle::Authorization,
    B: transparent::bundle::Authorization,
    M: transparent::bundle::MapAuth<A, B>,
{
    fn map_authorization(
        bundle: Self::Bundle,
        mapper: NativeAuthorizationMap<M>,
    ) -> <Transparent<B> as TransparentPart>::Bundle {
        bundle.map_authorization(mapper.0)
    }
}

#[cfg(feature = "sapling")]
impl<A, B, M> MapSaplingAuthorization<Sapling<B>, NativeAuthorizationMap<M>> for Sapling<A>
where
    A: sapling::bundle::Authorization,
    B: sapling::bundle::Authorization<Anchor = A::Anchor>,
    M: crate::transaction::components::sapling::MapAuth<A, B>,
{
    fn map_authorization(
        bundle: Self::Bundle,
        mapper: NativeAuthorizationMap<M>,
    ) -> <Sapling<B> as SaplingPart>::Bundle {
        bundle.map_authorization(
            mapper.0,
            |f, p| f.map_spend_proof(p),
            |f, p| f.map_output_proof(p),
            |f, s| f.map_auth_sig(s),
            |f, a| f.map_authorization(a),
        )
    }
}

#[cfg(feature = "orchard")]
macro_rules! orchard_mapping {
    ($role:ident, $part:ident, $selection:ident) => {
        impl<A, B, M> $role<$selection<B>, NativeAuthorizationMap<M>> for $selection<A>
        where
            A: orchard::bundle::Authorization,
            B: orchard::bundle::Authorization<Anchor = A::Anchor>,
            M: crate::transaction::components::orchard::MapAuth<A, B>,
        {
            fn map_authorization(
                bundle: Self::Bundle,
                mut mapper: NativeAuthorizationMap<M>,
            ) -> <$selection<B> as $part>::Bundle {
                bundle.map_authorization(
                    &mut mapper.0,
                    |f, _, s| f.map_spend_auth(s),
                    |f, a| f.map_authorization(a),
                )
            }
        }
    };
}

#[cfg(feature = "orchard")]
orchard_mapping!(MapOrchardAuthorization, OrchardPart, Orchard);
#[cfg(feature = "orchard")]
orchard_mapping!(MapIronwoodAuthorization, IronwoodPart, Ironwood);
