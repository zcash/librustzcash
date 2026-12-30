//! A low-level variant of the Signer role, for dependency-constrained environments.
//!
//! Transaction-wide invariants and stored V7 accounting are checked before signing.
//! Signing callbacks remain responsible for validating signature digests and the
//! correspondence between private note data, commitments, and displayed recipients.
//! For V7, a callback that requests user confirmation must display a nonzero
//! `Global::zip233_amount()` as an amount removed from circulation, separately
//! from the outputs and `Global::fee()`. The library does not implement a UI.
//!
//! `Signer::new` does not parse the transparent bundle. The Sapling, Orchard and
//! Ironwood signing methods do not parse it either. So a callback of these methods can
//! receive a PQ coin with an unsupported format or scheme, a body that does not match
//! its commitment, or invalid key origins. Every version 7 signature digest commits to
//! the format, the scheme and the commitment of each PQ coin, but not to its body or its
//! key origins. A callback that shows or uses the body or the key origins checks them
//! first, for example by parsing the transparent bundle.

use crate::{Pczt, validation::BranchPolicy};

pub struct Signer {
    pczt: Pczt,
    #[cfg_attr(
        not(any(feature = "orchard", feature = "sapling", feature = "transparent")),
        allow(dead_code)
    )]
    branch_policy: BranchPolicy,
}

impl Signer {
    /// Instantiates the low-level Signer role with the given PCZT.
    ///
    /// Rejects invalid modification flags, repeated outpoints, and dummy spend secret
    /// keys. V7 also requires a supported version group and branch, a valid expiry
    /// height, representable signature indices, no value sum on an empty shielded
    /// bundle, shielded deltas within the V7 pool-specific ranges, and a stored fee and
    /// ZIP 233 amount that balance.
    ///
    /// With `pq-key-request`, this removes every answer to a request for post-quantum
    /// public keys that the PCZT holds, because this signer did not write them.
    pub fn new(pczt: Pczt) -> Result<Self, crate::ValidationError> {
        Self::with_branch_policy(pczt, BranchPolicy::RecognizedOnly)
    }

    /// Instantiates the low-level Signer role with the given PCZT, whether or not this
    /// build recognizes the consensus branch ID of the PCZT.
    ///
    /// The Signer cannot know the rules of an unrecognized branch. It checks the PCZT
    /// under the rules of the latest branch that this build recognizes, and those rules can
    /// be wrong for the branch of the PCZT. Before signing, tell the user that the branch
    /// is unrecognized, and ask the user to confirm.
    ///
    /// - Preconditions: None.
    /// - Inputs: `pczt` is the PCZT to sign.
    /// - Outputs: the Signer, or an error for a PCZT that [`Self::new`] rejects for a
    ///   reason other than an unrecognized branch.
    /// - Side effects: None. With `pq-key-request`, the Signer removes every answer to a
    ///   request for post-quantum public keys that the PCZT holds.
    #[cfg(zcash_unrecognized_consensus_branch = "allow")]
    pub fn new_allowing_unrecognized_branch(pczt: Pczt) -> Result<Self, crate::ValidationError> {
        Self::with_branch_policy(pczt, BranchPolicy::AllowUnrecognized)
    }

    fn with_branch_policy(
        pczt: Pczt,
        branch_policy: BranchPolicy,
    ) -> Result<Self, crate::ValidationError> {
        pczt.validate_for_signer(branch_policy)?;
        #[cfg(feature = "pq-key-request")]
        let pczt = {
            let mut pczt = pczt;
            crate::pq_key_request::redact_responses(&mut pczt.global);
            pczt
        };
        Ok(Self {
            pczt,
            branch_policy,
        })
    }

    /// Exposes the capability to sign the Ironwood spends.
    ///
    /// The bundle is parsed with a preverified signing parse that skips deriving each
    /// spend's `FullViewingKey` (an expensive step the spend authorization signature
    /// does not depend on). Callers that rely on the wire `fvk` bytes MUST have
    /// already run the full Verifier checks over the identical PCZT bytes: they are
    /// not validated here, and the signing closure sees each spend's `fvk` as `None`.
    ///
    /// The signing closure must not add, remove, or reorder actions. A well-behaved
    /// closure leaves the returned PCZT's wire `fvk` bytes unchanged; a violating one
    /// is detected and returns [`OrchardParseError::SigningClosureModifiedActions`],
    /// leaving the PCZT unmodified.
    ///
    /// The signing closure must also leave the bundle's anchor and the spend witnesses
    /// unchanged. This method keeps any change that the closure makes to them, without
    /// the checks that the Updater role makes; use the Updater to set them.
    #[cfg(feature = "orchard")]
    pub fn sign_ironwood_with<E, F>(self, f: F) -> Result<Self, Error<E>>
    where
        F: FnOnce(&Pczt, &mut orchard::pczt::Bundle, &mut u8) -> Result<(), E>,
    {
        let branch_policy = self.branch_policy;
        let mut pczt = self.pczt;

        let mut tx_modifiable = pczt.global.tx_modifiable;
        let anchor_requirement =
            crate::common::AnchorRequirement::for_pre_authorization(pczt.global.tx_version);

        let fvk_snapshot = snapshot_spend_fvks(&pczt.ironwood);
        let mut parsed = pczt
            .ironwood
            .clone()
            .into_ironwood_parsed_preverified_for_signing(anchor_requirement)
            .map_err(|e| Error::OrchardParse(OrchardParseError::Parse(e)))?;

        f(&pczt, &mut parsed, &mut tx_modifiable).map_err(Error::Custom)?;

        pczt.global.tx_modifiable = tx_modifiable;
        pczt.ironwood = crate::orchard::Bundle::serialize_from(parsed);
        restore_spend_fvks(&mut pczt.ironwood, &fvk_snapshot).map_err(Error::OrchardParse)?;
        validate_and_freeze(&mut pczt, branch_policy).map_err(Error::InvalidPczt)?;

        Ok(Self {
            pczt,
            branch_policy,
        })
    }

    /// Exposes the capability to sign the Orchard spends.
    ///
    /// The bundle is parsed with a preverified signing parse that skips deriving each
    /// spend's `FullViewingKey` (an expensive step the spend authorization signature
    /// does not depend on). Callers that rely on the wire `fvk` bytes MUST have
    /// already run the full Verifier checks over the identical PCZT bytes: they are
    /// not validated here, and the signing closure sees each spend's `fvk` as `None`.
    ///
    /// The signing closure must not add, remove, or reorder actions. A well-behaved
    /// closure leaves the returned PCZT's wire `fvk` bytes unchanged; a violating one
    /// is detected and returns [`OrchardParseError::SigningClosureModifiedActions`],
    /// leaving the PCZT unmodified.
    ///
    /// The signing closure must also leave the bundle's anchor and the spend witnesses
    /// unchanged. This method keeps any change that the closure makes to them, without
    /// the checks that the Updater role makes; use the Updater to set them.
    #[cfg(feature = "orchard")]
    pub fn sign_orchard_with<E, F>(self, f: F) -> Result<Self, Error<E>>
    where
        F: FnOnce(&Pczt, &mut orchard::pczt::Bundle, &mut u8) -> Result<(), E>,
    {
        let branch_policy = self.branch_policy;
        let mut pczt = self.pczt;

        let mut tx_modifiable = pczt.global.tx_modifiable;
        let anchor_requirement =
            crate::common::AnchorRequirement::for_pre_authorization(pczt.global.tx_version);

        let bundle_version = crate::orchard::orchard_bundle_version(&pczt.global, branch_policy)
            .ok_or(Error::OrchardParse(
                OrchardParseError::UnsupportedConsensusBranchId,
            ))?;
        let fvk_snapshot = snapshot_spend_fvks(&pczt.orchard);
        let mut parsed = pczt
            .orchard
            .clone()
            .into_parsed_with_version_preverified_for_signing(bundle_version, anchor_requirement)
            .map_err(|e| Error::OrchardParse(OrchardParseError::Parse(e)))?;

        f(&pczt, &mut parsed, &mut tx_modifiable).map_err(Error::Custom)?;

        pczt.global.tx_modifiable = tx_modifiable;
        pczt.orchard = crate::orchard::Bundle::serialize_from(parsed);
        restore_spend_fvks(&mut pczt.orchard, &fvk_snapshot).map_err(Error::OrchardParse)?;
        validate_and_freeze(&mut pczt, branch_policy).map_err(Error::InvalidPczt)?;

        Ok(Self {
            pczt,
            branch_policy,
        })
    }

    /// Exposes the capability to sign the Sapling spends.
    ///
    /// When the bundle's anchor is absent and the transaction format permits that, the
    /// closure sees a bundle whose anchor is deferred.
    ///
    /// The signing closure must leave the bundle's anchor and the spend witnesses
    /// unchanged. This method keeps any change that the closure makes to them, without
    /// the checks that the Updater role makes; use the Updater to set them.
    #[cfg(feature = "sapling")]
    pub fn sign_sapling_with<E, F>(self, f: F) -> Result<Self, Error<E>>
    where
        F: FnOnce(&Pczt, &mut sapling::pczt::Bundle, &mut u8) -> Result<(), E>,
    {
        let branch_policy = self.branch_policy;
        let mut pczt = self.pczt;

        let mut tx_modifiable = pczt.global.tx_modifiable;
        let anchor_requirement =
            crate::common::AnchorRequirement::for_pre_authorization(pczt.global.tx_version);

        let mut parsed = pczt
            .sapling
            .clone()
            .into_parsed(anchor_requirement)
            .map_err(Error::SaplingParse)?;

        f(&pczt, &mut parsed, &mut tx_modifiable).map_err(Error::Custom)?;

        pczt.global.tx_modifiable = tx_modifiable;
        pczt.sapling = crate::sapling::Bundle::serialize_from(parsed);
        validate_and_freeze(&mut pczt, branch_policy).map_err(Error::InvalidPczt)?;

        Ok(Self {
            pczt,
            branch_policy,
        })
    }

    /// Exposes the capability to sign the transparent spends.
    ///
    /// Rejects non-ALL V7 sighash metadata before invoking the callback and after it returns.
    #[cfg(feature = "transparent")]
    pub fn sign_transparent_with<E, F>(self, f: F) -> Result<Self, Error<E>>
    where
        F: FnOnce(
            &Pczt,
            &mut transparent::pczt::Bundle<zcash_protocol::value::Zatoshis>,
            &mut u8,
        ) -> Result<(), E>,
    {
        let branch_policy = self.branch_policy;
        let mut pczt = self.pczt;

        let mut tx_modifiable = pczt.global.tx_modifiable;

        let mut bundle = pczt
            .transparent
            .clone()
            .into_parsed()
            .map_err(Error::TransparentParse)?;

        f(&pczt, &mut bundle, &mut tx_modifiable).map_err(Error::Custom)?;

        pczt.global.tx_modifiable = tx_modifiable;
        pczt.transparent = crate::transparent::Bundle::serialize_from(bundle);
        validate_and_freeze(&mut pczt, branch_policy).map_err(Error::InvalidPczt)?;

        Ok(Self {
            pczt,
            branch_policy,
        })
    }

    /// Answers the request for post-quantum public keys that the PCZT holds.
    ///
    /// - Preconditions: none.
    /// - Inputs: `seed_fingerprint` is the ZIP 32 fingerprint of the seed of the signer.
    ///   The method answers only the requested origins that name this seed. A requested
    ///   origin that names another seed belongs to another signer: the method does not
    ///   give it to `answer`, and it gets no answer. `answer` returns the public key of a
    ///   requested origin, or `None` if the signer does not hold the key or does not
    ///   disclose it. `answer` also decides how many keys the signer derives for one
    ///   request: the limit of the [`pq_key_request`] module bounds only the work of a
    ///   party that reads a request.
    /// - Outputs: the Signer, or one of these errors:
    ///   - [`Error::InvalidOrigin`] if the coin type of a requested origin is not the
    ///     coin type of the PCZT;
    ///   - [`Error::MalformedRequest`] if a request field is malformed;
    ///   - [`Error::TooManyOrigins`] if the PCZT requests more origins than the
    ///     [`pq_key_request`] module supports.
    /// - Side effects: removes the answers of an earlier call. Then calls `answer` once
    ///   for each requested origin that names the seed of the signer, in canonical order,
    ///   and stores each returned key. [`Signer::new`] has already removed the answers
    ///   that the PCZT held before. Because a call removes the answers of an earlier call,
    ///   one PCZT holds the answers for one seed.
    ///
    /// Deliver the result directly to the wallet over an authenticated channel:
    /// the PCZT does not authenticate these answers.
    ///
    /// [`Error::InvalidOrigin`]: crate::pq_key_request::Error::InvalidOrigin
    /// [`Error::MalformedRequest`]: crate::pq_key_request::Error::MalformedRequest
    /// [`Error::TooManyOrigins`]: crate::pq_key_request::Error::TooManyOrigins
    /// [`pq_key_request`]: crate::pq_key_request
    #[cfg(feature = "pq-key-request")]
    pub fn answer_pq_key_requests(
        mut self,
        seed_fingerprint: &zip32::fingerprint::SeedFingerprint,
        answer: impl FnMut(
            &crate::pq_key_request::RequestedPqKey,
        ) -> Option<::transparent::bundle::pq::bonsai::PublicKey>,
    ) -> Result<Self, crate::pq_key_request::Error> {
        crate::pq_key_request::answer_requests(&mut self.pczt.global, seed_fingerprint, answer)?;
        Ok(self)
    }

    /// Finishes the low-level Signer role, returning the updated PCZT.
    pub fn finish(self) -> Pczt {
        self.pczt
    }
}

/// Errors from validating a PCZT, parsing a signing bundle, or running a signing callback.
///
/// When `E` implements [`core::error::Error`], [`core::error::Error::source`] exposes
/// the wrapped error, including a callback error's own source chain.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error<E> {
    /// A transaction-wide invariant or stored V7 balance is invalid.
    InvalidPczt(crate::ValidationError),
    /// The transparent bundle cannot be parsed.
    #[cfg(feature = "transparent")]
    TransparentParse(transparent::pczt::ParseError),
    /// The Sapling bundle cannot be parsed.
    #[cfg(feature = "sapling")]
    SaplingParse(crate::sapling::ParseError),
    /// An Orchard-protocol bundle cannot be parsed or its actions were changed.
    #[cfg(feature = "orchard")]
    OrchardParse(OrchardParseError),
    /// The signing callback failed.
    Custom(E),
}

impl<E: core::fmt::Display> core::fmt::Display for Error<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidPczt(error) => write!(f, "invalid PCZT: {error}"),
            #[cfg(feature = "transparent")]
            Self::TransparentParse(error) => {
                write!(f, "could not parse the transparent bundle: {error}")
            }
            #[cfg(feature = "sapling")]
            Self::SaplingParse(error) => write!(f, "could not parse the Sapling bundle: {error}"),
            #[cfg(feature = "orchard")]
            Self::OrchardParse(error) => {
                write!(f, "could not parse the Orchard-protocol bundle: {error}")
            }
            Self::Custom(error) => write!(f, "signing callback failed: {error}"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidPczt(error) => Some(error),
            #[cfg(feature = "transparent")]
            Self::TransparentParse(error) => Some(error),
            #[cfg(feature = "sapling")]
            Self::SaplingParse(error) => Some(error),
            #[cfg(feature = "orchard")]
            Self::OrchardParse(error) => Some(error),
            Self::Custom(error) => Some(error),
        }
    }
}

#[cfg(any(feature = "orchard", feature = "sapling", feature = "transparent"))]
fn validate_and_freeze(
    pczt: &mut Pczt,
    branch_policy: BranchPolicy,
) -> Result<(), crate::ValidationError> {
    pczt.validate_for_signer(branch_policy)?;
    if pczt.global.is_v7() {
        pczt.global.freeze_modifications();
    }
    Ok(())
}

/// A by-position snapshot of each spend's wire `(rk, fvk)` bytes: the `fvk` that the
/// preverified signing parse drops and must restore, paired with the `rk` used as a
/// per-position tamper check. See [`restore_spend_fvks`].
#[cfg(feature = "orchard")]
type SpendFvkSnapshot = alloc::vec::Vec<([u8; 32], Option<[u8; 96]>)>;

/// Snapshots each action's spend `(rk, fvk)` wire bytes, by position, for
/// [`restore_spend_fvks`] to restore after serialization.
#[cfg(feature = "orchard")]
fn snapshot_spend_fvks(bundle: &crate::orchard::Bundle) -> SpendFvkSnapshot {
    bundle
        .actions()
        .iter()
        .map(|action| (action.spend.rk, action.spend.fvk))
        .collect()
}

/// Restores the wire `fvk` bytes from [`snapshot_spend_fvks`] into each spend by
/// position, after checking the signing closure did not resize or reorder the action
/// list.
///
/// Positional restore is only sound if each position still holds its original action,
/// so this checks the action count and each position's wire `rk` — the one
/// always-present spend field that pins an action's identity, since a nullifier can
/// be shared — against the snapshot before writing any `fvk`. On a mismatch it writes
/// nothing and returns [`OrchardParseError::SigningClosureModifiedActions`].
#[cfg(feature = "orchard")]
fn restore_spend_fvks(
    bundle: &mut crate::orchard::Bundle,
    snapshot: &SpendFvkSnapshot,
) -> Result<(), OrchardParseError> {
    // Reject a resized or reordered list before writing: a count change misaligns
    // every later `fvk`, and a reorder moves `rk`s off their snapshotted positions.
    if bundle.actions.len() != snapshot.len() {
        return Err(OrchardParseError::SigningClosureModifiedActions);
    }
    for (action, (rk, _)) in bundle.actions.iter().zip(snapshot) {
        if action.spend.rk != *rk {
            return Err(OrchardParseError::SigningClosureModifiedActions);
        }
    }
    for (action, (_, fvk)) in bundle.actions.iter_mut().zip(snapshot) {
        action.spend.fvk = *fvk;
    }
    Ok(())
}

/// Errors that can occur while parsing an Orchard-protocol bundle of a PCZT for
/// signing.
#[cfg(feature = "orchard")]
#[derive(Debug)]
#[non_exhaustive]
pub enum OrchardParseError {
    /// The bundle data was structurally invalid.
    Parse(crate::orchard::ParseError),
    /// The PCZT's consensus branch ID is unrecognized, or predates NU5 (under which
    /// the Orchard protocol is not supported).
    UnsupportedConsensusBranchId,
    /// A signing closure passed to [`Signer::sign_orchard_with`] or
    /// [`Signer::sign_ironwood_with`] added, removed, or reordered actions, which
    /// those methods forbid. The PCZT is left unmodified.
    SigningClosureModifiedActions,
}

#[cfg(feature = "orchard")]
impl core::fmt::Display for OrchardParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Parse(error) => error.fmt(f),
            Self::UnsupportedConsensusBranchId => {
                f.write_str("the consensus branch ID does not support Orchard")
            }
            Self::SigningClosureModifiedActions => {
                f.write_str("the signing callback added, removed, or reordered actions")
            }
        }
    }
}

#[cfg(feature = "orchard")]
impl core::error::Error for OrchardParseError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Parse(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(feature = "orchard")]
impl From<crate::orchard::ParseError> for OrchardParseError {
    fn from(e: crate::orchard::ParseError) -> Self {
        OrchardParseError::Parse(e)
    }
}

#[cfg(test)]
mod error_tests {
    use alloc::string::ToString;
    use core::{convert::Infallible, error::Error as _};

    use super::Error;
    use crate::ValidationError;

    #[cfg(feature = "transparent")]
    use {
        super::Signer,
        crate::{common::EXPIRY_DISABLED, testing::empty_v7_pczt},
        core::num::ParseIntError,
        zcash_protocol::consensus::BlockHeight,
    };

    #[cfg(feature = "transparent")]
    #[derive(Debug)]
    struct CallbackError(ParseIntError);

    #[cfg(feature = "transparent")]
    impl core::fmt::Display for CallbackError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "invalid signing configuration: {}", self.0)
        }
    }

    #[cfg(feature = "transparent")]
    impl core::error::Error for CallbackError {
        fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[cfg(feature = "transparent")]
    #[test]
    fn callback_error_preserves_its_source_chain() {
        let pczt = empty_v7_pczt(BlockHeight::from_u32(EXPIRY_DISABLED));
        let error = Signer::new(pczt)
            .unwrap()
            .sign_transparent_with::<CallbackError, _>(|_, _, _| {
                let _: u64 = "not an integer".parse().map_err(CallbackError)?;
                Ok(())
            })
            .err()
            .expect("the signing callback fails");

        let callback = error.source().expect("callback error is the source");
        assert!(callback.is::<CallbackError>());
        let cause = callback.source().expect("callback cause is preserved");
        assert!(cause.is::<ParseIntError>());
        assert!(cause.source().is_none());
        assert_eq!(
            error.to_string(),
            alloc::format!("signing callback failed: {callback}")
        );
    }

    #[test]
    fn invalid_pczt_error_exposes_validation_source() {
        let error = Error::<Infallible>::InvalidPczt(ValidationError::InvalidFlags);
        assert!(matches!(
            error.source().unwrap().downcast_ref::<ValidationError>(),
            Some(ValidationError::InvalidFlags)
        ));
        assert_eq!(
            error.to_string(),
            "invalid PCZT: invalid transaction modification flags"
        );
    }

    #[cfg(feature = "transparent")]
    #[test]
    fn transparent_parse_error_exposes_parse_source() {
        let error = Error::<Infallible>::TransparentParse(
            transparent::pczt::ParseError::InvalidSighashType,
        );
        assert!(matches!(
            error
                .source()
                .unwrap()
                .downcast_ref::<transparent::pczt::ParseError>(),
            Some(transparent::pczt::ParseError::InvalidSighashType)
        ));
        assert_eq!(
            error.to_string(),
            "could not parse the transparent bundle: invalid `sighash_type`"
        );
    }

    #[cfg(feature = "sapling")]
    #[test]
    fn sapling_parse_error_exposes_parse_source() {
        let error = Error::<Infallible>::SaplingParse(crate::sapling::ParseError::MissingAnchor);
        assert!(matches!(
            error
                .source()
                .unwrap()
                .downcast_ref::<crate::sapling::ParseError>(),
            Some(crate::sapling::ParseError::MissingAnchor)
        ));
        assert_eq!(
            error.to_string(),
            "could not parse the Sapling bundle: missing Sapling anchor"
        );

        let bundle_error =
            crate::sapling::ParseError::Bundle(sapling::pczt::ParseError::InvalidAnchor);
        assert_eq!(bundle_error.to_string(), "invalid anchor");
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn orchard_parse_error_exposes_nested_parse_source() {
        let error = Error::<Infallible>::OrchardParse(super::OrchardParseError::Parse(
            crate::orchard::ParseError::MissingAnchor,
        ));
        let parse_error = error.source().unwrap();
        assert!(parse_error.is::<super::OrchardParseError>());
        assert!(matches!(
            parse_error
                .source()
                .unwrap()
                .downcast_ref::<crate::orchard::ParseError>(),
            Some(crate::orchard::ParseError::MissingAnchor)
        ));
        assert_eq!(
            error.to_string(),
            "could not parse the Orchard-protocol bundle: missing Orchard-protocol anchor"
        );

        let bundle_error =
            crate::orchard::ParseError::Bundle(orchard::pczt::ParseError::InvalidAnchor);
        assert_eq!(bundle_error.to_string(), "invalid anchor");
        for error in [
            super::OrchardParseError::UnsupportedConsensusBranchId,
            super::OrchardParseError::SigningClosureModifiedActions,
        ] {
            assert!(error.source().is_none());
        }
    }
}

#[cfg(all(test, feature = "orchard"))]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec::Vec;

    use crate::orchard::{Action, Bundle, EncCiphertext, NoteVersion, Output, Spend};

    use super::{OrchardParseError, restore_spend_fvks, snapshot_spend_fvks};

    #[test]
    fn restore_spend_fvks_preserves_duplicate_nullifiers_by_position() {
        let first_fvk = Some([7u8; 96]);
        let second_fvk = Some([9u8; 96]);
        // Shared nullifier, distinct `rk`s: proves the restore keys on position, not
        // the (here ambiguous) nullifier.
        let mut bundle = bundle_with_duplicate_nullifier_fvks([first_fvk, second_fvk]);
        let snapshot = snapshot_spend_fvks(&bundle);

        bundle.actions[0].spend.fvk = None;
        bundle.actions[1].spend.fvk = None;

        restore_spend_fvks(&mut bundle, &snapshot).expect("actions were not modified");

        assert_eq!(bundle.actions[0].spend.fvk, first_fvk);
        assert_eq!(bundle.actions[1].spend.fvk, second_fvk);
    }

    #[test]
    fn restore_spend_fvks_rejects_reordered_actions() {
        let first_fvk = Some([7u8; 96]);
        let second_fvk = Some([9u8; 96]);
        let mut bundle = bundle_with_duplicate_nullifier_fvks([first_fvk, second_fvk]);
        let snapshot = snapshot_spend_fvks(&bundle);

        // A signing closure swaps the two actions; their distinct wire `rk`s move too.
        bundle.actions.swap(0, 1);

        assert!(matches!(
            restore_spend_fvks(&mut bundle, &snapshot),
            Err(OrchardParseError::SigningClosureModifiedActions)
        ));
        // Left as the closure left it: `fvk`s were not restored onto swapped actions.
        assert_eq!(bundle.actions[0].spend.fvk, second_fvk);
        assert_eq!(bundle.actions[1].spend.fvk, first_fvk);
    }

    /// Returns a two-action bundle whose spends share a nullifier but carry
    /// distinct wire `rk`s and the given distinct `fvk`s.
    fn bundle_with_duplicate_nullifier_fvks(fvks: [Option<[u8; 96]>; 2]) -> Bundle {
        Bundle {
            actions: fvks
                .into_iter()
                .enumerate()
                // Distinct `rk` per action (`[10; 32]`, `[11; 32]`), shared
                // nullifier `[3; 32]`.
                .map(|(i, fvk)| Action {
                    cv_net: Some([0; 32]),
                    spend: Spend {
                        nullifier: [3u8; 32],
                        rk: [10 + i as u8; 32],
                        spend_auth_sig: None,
                        recipient: None,
                        value: None,
                        rho: None,
                        rseed: None,
                        fvk,
                        witness: None,
                        alpha: None,
                        zip32_derivation: None,
                        dummy_sk: None,
                        proprietary: BTreeMap::new(),
                    },
                    output: Output {
                        cmx: Some([0; 32]),
                        ephemeral_key: [0; 32],
                        enc_ciphertext: EncCiphertext::Encrypted(Vec::new()),
                        out_ciphertext: Vec::new(),
                        recipient: None,
                        value: None,
                        rseed: None,
                        ock: None,
                        zip32_derivation: None,
                        user_address: Option::<String>::None,
                        proprietary: BTreeMap::new(),
                    },
                    rcv: None,
                })
                .collect(),
            flags: 0,
            value_sum: (0, false),
            anchor: Some([0; 32]),
            note_version: NoteVersion::V2,
            zkproof: None,
            bsk: None,
        }
    }
}

#[cfg(all(test, feature = "transparent"))]
mod v7_flag_tests {
    use core::convert::Infallible;

    use proptest::prelude::*;
    use zcash_protocol::consensus::BlockHeight;

    use super::{Error, Signer};
    use crate::{
        ValidationError,
        common::{EXPIRY_DISABLED, MODIFIABLE_FLAGS},
        testing::empty_v7_pczt,
    };

    proptest! {
        /// Whatever flags a signing callback writes, signing a V7 PCZT either fails on
        /// invalid flags or leaves every modification bit cleared.
        #[test]
        fn v7_signing_freezes_modification_flags(written in any::<u8>()) {
            let expiry_height = BlockHeight::from_u32(EXPIRY_DISABLED);
            let pczt = empty_v7_pczt(expiry_height);
            let result = Signer::new(pczt)
                .unwrap()
                .sign_transparent_with::<Infallible, _>(|_, _, flags| {
                    *flags = written;
                    Ok(())
                });
            match result {
                Ok(signer) => {
                    prop_assert_eq!(written & !MODIFIABLE_FLAGS, 0);
                    prop_assert_eq!(signer.finish().global.tx_modifiable, 0);
                }
                Err(Error::InvalidPczt(ValidationError::InvalidFlags)) => {
                    prop_assert_ne!(written & !MODIFIABLE_FLAGS, 0);
                }
                Err(error) => prop_assert!(false, "unexpected error: {error:?}"),
            }
        }
    }
}
