use core::fmt;

use corez::io;

use super::BundleContext;

/// A failure or unavailability of native field interpretation.
#[derive(Debug)]
#[non_exhaustive]
pub enum BundleFieldValidationError {
    /// The selected validator cannot check native fields of a present bundle.
    Unavailable,
    /// Native field interpretation rejected a field.
    InvalidFields(io::Error),
}

impl fmt::Display for BundleFieldValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("native bundle field validation is unavailable"),
            Self::InvalidFields(source) => source.fmt(f),
        }
    }
}

impl core::error::Error for BundleFieldValidationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Unavailable => None,
            Self::InvalidFields(source) => Some(source),
        }
    }
}

impl From<io::Error> for BundleFieldValidationError {
    fn from(source: io::Error) -> Self {
        Self::InvalidFields(source)
    }
}

/// Native field interpretation, separate from framing and transaction-local rules.
///
/// A successful result checks native field encodings without verifying proofs,
/// signatures, scripts, or contextual consensus rules. Validators consume canonical
/// wire data independently of its storage representation. Unavailable checks must
/// return [`BundleFieldValidationError::Unavailable`]. Absent slots are skipped by
/// the caller, never counted as a successful check of present data.
pub trait ValidateBundleFields<W> {
    /// Checks native field encodings, or explicitly reports unavailable checks.
    ///
    /// Returns an error for an invalid field or unavailable native interpretation.
    fn validate_bundle_fields(
        &self,
        wire: &W,
        context: BundleContext,
    ) -> Result<(), BundleFieldValidationError>;
}

/// Explicitly unavailable native field interpretation, regardless of enabled features.
///
/// Every invocation returns [`BundleFieldValidationError::Unavailable`].
#[derive(Clone, Copy, Debug)]
pub struct UnavailableFields;

impl<W> ValidateBundleFields<W> for UnavailableFields {
    fn validate_bundle_fields(
        &self,
        _: &W,
        _: BundleContext,
    ) -> Result<(), BundleFieldValidationError> {
        Err(BundleFieldValidationError::Unavailable)
    }
}

/// Native interpretation of transparent wire fields.
///
/// Does not execute scripts or verify signatures.
#[derive(Clone, Copy, Debug)]
pub struct NativeTransparentFields;

/// Native interpretation of Sapling wire fields.
///
/// Does not verify proofs or signatures.
#[cfg(feature = "sapling")]
#[derive(Clone, Copy, Debug)]
pub struct NativeSaplingFields;

/// Native interpretation of Orchard wire fields.
///
/// Does not verify proofs or signatures.
#[cfg(feature = "orchard")]
#[derive(Clone, Copy, Debug)]
pub struct NativeOrchardFields;

/// Native interpretation of Ironwood wire fields.
///
/// Does not verify proofs or signatures.
#[cfg(feature = "orchard")]
#[derive(Clone, Copy, Debug)]
pub struct NativeIronwoodFields;

/// Explicit field validators in transparent, Sapling, Orchard, Ironwood order.
///
/// Features make native validators available but do not select them. There is no
/// default policy. Use [`UnavailableFields`] for slots that cannot be checked;
/// absent slots do not invoke their validator.
#[derive(Clone, Copy, Debug)]
pub struct BundleFieldValidators<T, Sa, O, I> {
    transparent: T,
    sapling: Sa,
    orchard: O,
    ironwood: I,
}

impl<T, Sa, O, I> BundleFieldValidators<T, Sa, O, I> {
    /// Selects a validator for each V7 protocol slot.
    pub const fn new(transparent: T, sapling: Sa, orchard: O, ironwood: I) -> Self {
        Self {
            transparent,
            sapling,
            orchard,
            ironwood,
        }
    }

    /// Returns the transparent field validator.
    pub const fn transparent(&self) -> &T {
        &self.transparent
    }

    /// Returns the Sapling field validator.
    pub const fn sapling(&self) -> &Sa {
        &self.sapling
    }

    /// Returns the Orchard field validator.
    pub const fn orchard(&self) -> &O {
        &self.orchard
    }

    /// Returns the Ironwood field validator.
    pub const fn ironwood(&self) -> &I {
        &self.ironwood
    }
}
