//! Retained bundle components that have not been interpreted as typed data.

use core::fmt;

use corez::io;

use super::{
    bytes::{V7AuthBundleBytes, V7EffectBundleBytes},
    zip248::BundleId,
};

#[cfg(test)]
use {super::zip248::BundleType, alloc::collections::BTreeMap};

/// A bundle's retained effects and optional authorizing data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    effects: V7EffectBundleBytes,
    auth: Option<V7AuthBundleBytes>,
}

/// An error joining retained effecting and authorizing components.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The components identify different bundle types or variants.
    IdentifierMismatch {
        /// The effecting component's identifier.
        effects: BundleId,
        /// The authorizing component's identifier.
        auth: BundleId,
    },
    /// Authorizing fields do not correspond to the effecting fields.
    InvalidAuthorization(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdentifierMismatch { effects, auth } => {
                write!(
                    f,
                    "bundle identifiers differ: effects {effects:?}, auth {auth:?}"
                )
            }
            Self::InvalidAuthorization(error) => write!(f, "{error}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IdentifierMismatch { .. } => None,
            Self::InvalidAuthorization(error) => Some(error),
        }
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        io::Error::new(io::ErrorKind::InvalidInput, alloc::format!("{error}"))
    }
}

impl Bundle {
    /// Joins retained effects with optional authorizing data.
    ///
    /// Returns [`Error::IdentifierMismatch`] for differing identifiers, or
    /// [`Error::InvalidAuthorization`] for inconsistent component fields.
    /// This checks correspondence, not registry permissions or consensus validity.
    pub fn from_parts(
        effects: V7EffectBundleBytes,
        auth: Option<V7AuthBundleBytes>,
    ) -> Result<Self, Error> {
        if let Some(auth) = &auth {
            if effects.digest_key() != auth.digest_key() {
                return Err(Error::IdentifierMismatch {
                    effects: effects.digest_key(),
                    auth: auth.digest_key(),
                });
            }
            auth.validate_for_effect(&effects)
                .map_err(Error::InvalidAuthorization)?;
        }
        Ok(Self { effects, auth })
    }

    /// Returns the identifier shared by the bundle's components.
    pub fn id(&self) -> BundleId {
        self.effects.digest_key()
    }

    /// Returns the retained effects.
    pub fn effects(&self) -> &V7EffectBundleBytes {
        &self.effects
    }

    /// Returns retained authorizing data, if present.
    pub fn auth(&self) -> Option<&V7AuthBundleBytes> {
        self.auth.as_ref()
    }

    /// Discards authorizing data, retaining the effects.
    pub fn into_effects(self) -> Self {
        Self {
            effects: self.effects,
            auth: None,
        }
    }
}

#[cfg(test)]
pub(super) fn from_maps(
    effects: BTreeMap<BundleType, V7EffectBundleBytes>,
    mut auth: BTreeMap<BundleType, V7AuthBundleBytes>,
) -> io::Result<BTreeMap<BundleType, Bundle>> {
    let mut bundles = BTreeMap::new();
    for (key, effects) in effects {
        bundles.insert(key, Bundle::from_parts(effects, auth.remove(&key))?);
    }
    if !auth.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "retained authorizing entry has no corresponding effecting entry",
        ));
    }
    Ok(bundles)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{Bundle, Error};
    use crate::transaction::{
        bytes::{
            OpaqueAuthBundleBytes, OpaqueEffectBundleBytes, V7AuthBundleBytes, V7EffectBundleBytes,
        },
        zip248::{BundleId, BundleType, BundleVariant},
    };

    fn effects(id: BundleId) -> V7EffectBundleBytes {
        V7EffectBundleBytes::Opaque(OpaqueEffectBundleBytes::from_parts(id, vec![1, 2]).unwrap())
    }

    fn auth(id: BundleId) -> V7AuthBundleBytes {
        V7AuthBundleBytes::Opaque(OpaqueAuthBundleBytes::from_parts(id, vec![3, 4]).unwrap())
    }

    #[test]
    fn joins_exact_identifiers_and_projects_effects() {
        let id = BundleId::new(BundleType::new(99).unwrap(), BundleVariant::new(7).unwrap());
        let bundle = Bundle::from_parts(effects(id), Some(auth(id))).unwrap();
        assert_eq!(bundle.id(), id);
        assert_eq!(bundle.effects(), &effects(id));
        assert_eq!(bundle.auth(), Some(&auth(id)));
        assert_eq!(
            bundle.into_effects(),
            Bundle::from_parts(effects(id), None).unwrap()
        );
    }

    #[test]
    fn rejects_mismatched_types_and_variants() {
        let id = BundleId::new(BundleType::new(99).unwrap(), BundleVariant::DEFAULT);
        for other in [
            BundleId::new(BundleType::new(100).unwrap(), id.bundle_variant()),
            BundleId::new(id.bundle_type(), BundleVariant::new(7).unwrap()),
        ] {
            assert!(matches!(
                Bundle::from_parts(effects(id), Some(auth(other))),
                Err(Error::IdentifierMismatch { effects, auth }) if effects == id && auth == other
            ));
        }
    }

    #[test]
    fn joining_does_not_enforce_registry_permissions() {
        let id = BundleId::new(BundleType::FEE, BundleVariant::DEFAULT);
        assert!(Bundle::from_parts(effects(id), Some(auth(id))).is_ok());
    }
}
