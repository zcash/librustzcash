//! A low-level variant of the Signer role, for dependency-constrained environments.
//!
//! Transaction-wide invariants and stored V7 accounting are checked before signing.
//! Signing callbacks remain responsible for validating signature digests and the
//! correspondence between private note data, commitments, and displayed recipients
//! other than the PQ output addresses checked here.
//! For V7, a callback that requests user confirmation must display a nonzero
//! `Global::zip233_amount()` as an amount removed from circulation, separately
//! from the outputs and `Global::fee()`. The library does not implement a UI.

use crate::Pczt;

#[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
use {
    zcash_keys::address::UnifiedAddress,
    zcash_protocol::{
        consensus::{
            BlockHeight, MAIN_NETWORK, NetworkType, NetworkUpgrade, Parameters, TEST_NETWORK,
        },
        constants::{mainnet, testnet},
    },
};

// Coin type 1 is shared by Testnet and Regtest. Only the network type is used
// when decoding a Unified Address; activation heights are not consulted.
#[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
#[derive(Clone)]
struct RegtestAddressNetwork;

#[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
impl Parameters for RegtestAddressNetwork {
    fn network_type(&self) -> NetworkType {
        NetworkType::Regtest
    }

    fn activation_height(&self, _: NetworkUpgrade) -> Option<BlockHeight> {
        None
    }
}

pub struct Signer {
    pczt: Pczt,
}

impl Signer {
    /// Instantiates the low-level Signer role with the given PCZT.
    ///
    /// Rejects invalid modification flags, repeated outpoints, and dummy spend secret
    /// keys. V7 also requires a supported version group and branch, a valid expiry
    /// height, representable signature indices, and shielded deltas within the
    /// V7 pool-specific ranges; with `unstable-pczt-v3`, the stored fee and ZIP 233
    /// amount must balance.
    pub fn new(pczt: Pczt) -> Result<Self, crate::ValidationError> {
        pczt.validate_for_signer()?;
        Ok(Self { pczt })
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
    #[cfg(feature = "orchard")]
    pub fn sign_ironwood_with<E, F>(self, f: F) -> Result<Self, Error<E>>
    where
        F: FnOnce(&Pczt, &mut orchard::pczt::Bundle, &mut u8) -> Result<(), E>,
    {
        let mut pczt = self.pczt;
        #[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
        validate_pq_output_addresses(&pczt).map_err(Error::InvalidPqAddress)?;

        let mut tx_modifiable = pczt.global.tx_modifiable;
        let anchor_requirement =
            crate::common::AnchorRequirement::for_pre_authorization(pczt.global.tx_version);

        let fvk_snapshot = snapshot_spend_fvks(&pczt.ironwood);
        let mut parsed = pczt
            .ironwood
            .clone()
            .into_ironwood_parsed_preverified_for_signing(anchor_requirement)
            .map_err(|e| Error::OrchardParse(OrchardParseError::Parse(e)))?;

        f(&pczt, &mut parsed.bundle, &mut tx_modifiable).map_err(Error::Custom)?;

        pczt.global.tx_modifiable = tx_modifiable;
        pczt.ironwood = parsed.reserialize();
        restore_spend_fvks(&mut pczt.ironwood, &fvk_snapshot).map_err(Error::OrchardParse)?;
        validate_and_freeze(&mut pczt).map_err(Error::InvalidPczt)?;

        Ok(Self { pczt })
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
    #[cfg(feature = "orchard")]
    pub fn sign_orchard_with<E, F>(self, f: F) -> Result<Self, Error<E>>
    where
        F: FnOnce(&Pczt, &mut orchard::pczt::Bundle, &mut u8) -> Result<(), E>,
    {
        let mut pczt = self.pczt;
        #[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
        validate_pq_output_addresses(&pczt).map_err(Error::InvalidPqAddress)?;

        let mut tx_modifiable = pczt.global.tx_modifiable;
        let anchor_requirement =
            crate::common::AnchorRequirement::for_pre_authorization(pczt.global.tx_version);

        let bundle_version = crate::orchard::orchard_bundle_version(&pczt.global).ok_or(
            Error::OrchardParse(OrchardParseError::UnsupportedConsensusBranchId),
        )?;
        let fvk_snapshot = snapshot_spend_fvks(&pczt.orchard);
        let mut parsed = pczt
            .orchard
            .clone()
            .into_parsed_with_version_preverified_for_signing(bundle_version, anchor_requirement)
            .map_err(|e| Error::OrchardParse(OrchardParseError::Parse(e)))?;

        f(&pczt, &mut parsed.bundle, &mut tx_modifiable).map_err(Error::Custom)?;

        pczt.global.tx_modifiable = tx_modifiable;
        pczt.orchard = parsed.reserialize();
        restore_spend_fvks(&mut pczt.orchard, &fvk_snapshot).map_err(Error::OrchardParse)?;
        validate_and_freeze(&mut pczt).map_err(Error::InvalidPczt)?;

        Ok(Self { pczt })
    }

    /// Exposes the capability to sign the Sapling spends.
    #[cfg(feature = "sapling")]
    pub fn sign_sapling_with<E, F>(self, f: F) -> Result<Self, Error<E>>
    where
        F: FnOnce(&Pczt, &mut sapling::pczt::Bundle, &mut u8) -> Result<(), E>,
    {
        let mut pczt = self.pczt;
        #[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
        validate_pq_output_addresses(&pczt).map_err(Error::InvalidPqAddress)?;

        let mut tx_modifiable = pczt.global.tx_modifiable;
        let anchor_requirement =
            crate::common::AnchorRequirement::for_pre_authorization(pczt.global.tx_version);

        let mut parsed = pczt
            .sapling
            .clone()
            .into_parsed(anchor_requirement)
            .map_err(Error::SaplingParse)?;

        f(&pczt, &mut parsed.bundle, &mut tx_modifiable).map_err(Error::Custom)?;

        pczt.global.tx_modifiable = tx_modifiable;
        pczt.sapling = parsed.reserialize();
        validate_and_freeze(&mut pczt).map_err(Error::InvalidPczt)?;

        Ok(Self { pczt })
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
        let mut pczt = self.pczt;
        #[cfg(feature = "unstable-pczt-v3")]
        validate_pq_output_addresses(&pczt).map_err(Error::InvalidPqAddress)?;

        let mut tx_modifiable = pczt.global.tx_modifiable;

        let mut bundle = pczt
            .transparent
            .clone()
            .into_parsed()
            .map_err(Error::TransparentParse)?;

        #[cfg(feature = "unstable-pczt-v3")]
        validate_pq_bodies(&bundle).map_err(Error::InvalidPqBody)?;
        f(&pczt, &mut bundle, &mut tx_modifiable).map_err(Error::Custom)?;
        #[cfg(feature = "unstable-pczt-v3")]
        validate_pq_bodies(&bundle).map_err(Error::InvalidPqBody)?;
        pczt.global.tx_modifiable = tx_modifiable;
        pczt.transparent = crate::transparent::Bundle::serialize_from(bundle);
        #[cfg(feature = "unstable-pczt-v3")]
        validate_pq_output_addresses(&pczt).map_err(Error::InvalidPqAddress)?;
        validate_and_freeze(&mut pczt).map_err(Error::InvalidPczt)?;

        Ok(Self { pczt })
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
    /// A PQ body supplied for signing does not match its spent coin.
    #[cfg(all(feature = "transparent", feature = "unstable-pczt-v3"))]
    InvalidPqBody(transparent::pczt::VerifyError),
    /// A PQ output's user-facing address is invalid or names another receiver.
    #[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
    InvalidPqAddress(PqAddressError),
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
            #[cfg(all(feature = "transparent", feature = "unstable-pczt-v3"))]
            Self::InvalidPqBody(error) => write!(f, "invalid PQ body for signing: {error:?}"),
            #[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
            Self::InvalidPqAddress(error) => write!(f, "invalid PQ output address: {error}"),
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
            #[cfg(all(feature = "transparent", feature = "unstable-pczt-v3"))]
            Self::InvalidPqBody(_) => None,
            #[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
            Self::InvalidPqAddress(error) => Some(error),
            #[cfg(feature = "sapling")]
            Self::SaplingParse(error) => Some(error),
            #[cfg(feature = "orchard")]
            Self::OrchardParse(error) => Some(error),
            Self::Custom(error) => Some(error),
        }
    }
}

#[cfg(all(feature = "transparent", feature = "unstable-pczt-v3"))]
fn validate_pq_bodies(
    bundle: &transparent::pczt::Bundle<zcash_protocol::value::Zatoshis>,
) -> Result<(), transparent::pczt::VerifyError> {
    for input in bundle.pq_inputs() {
        if input.body().is_some() {
            input.verify_body()?;
        }
    }
    for output in bundle.pq_outputs() {
        if output.body().is_some() {
            output.verify_body()?;
        }
    }
    Ok(())
}

/// A PQ output's displayed address cannot be checked against the output.
#[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqAddressError {
    /// The PCZT's coin type is not a recognized Zcash network.
    UnsupportedCoinType,
    /// The address is malformed, is not a Unified Address, or belongs to another network.
    InvalidAddress(usize),
    /// The PQ receiver does not match the output's scheme and commitment.
    WrongReceiver(usize),
}

#[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
impl core::fmt::Display for PqAddressError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsupportedCoinType => f.write_str("unsupported PQ output network"),
            Self::InvalidAddress(index) => write!(f, "PQ output {index} has an invalid address"),
            Self::WrongReceiver(index) => write!(f, "PQ output {index} has a mismatched receiver"),
        }
    }
}

#[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
impl core::error::Error for PqAddressError {}

/// Checks every present PQ output address against the encoded receiver and the
/// PCZT's network, before a signer can see or sign transaction effects.
#[cfg(all(feature = "unstable-pczt-v3", feature = "transparent"))]
pub(crate) fn validate_pq_output_addresses(pczt: &Pczt) -> Result<(), PqAddressError> {
    for (index, output) in pczt.transparent.pq_outputs.iter().enumerate() {
        let Some(address) = &output.user_address else {
            continue;
        };
        let parsed = match pczt.global.coin_type {
            mainnet::COIN_TYPE => UnifiedAddress::decode(&MAIN_NETWORK, address),
            testnet::COIN_TYPE => UnifiedAddress::decode(&TEST_NETWORK, address)
                .or_else(|_| UnifiedAddress::decode(&RegtestAddressNetwork, address)),
            _ => return Err(PqAddressError::UnsupportedCoinType),
        }
        .map_err(|_| PqAddressError::InvalidAddress(index))?;
        let receiver = parsed
            .pq_p2sh()
            .ok_or(PqAddressError::WrongReceiver(index))?;
        if receiver.scheme().to_u8() != output.scheme || receiver.commitment() != &output.commitment
        {
            return Err(PqAddressError::WrongReceiver(index));
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "transparent", feature = "unstable-pczt-v3"))]
mod pq_address_tests {
    use core::convert::Infallible;

    use zcash_protocol::consensus::{BlockHeight, BranchId, MAIN_NETWORK, NetworkType};

    use super::{PqAddressError, Signer, validate_pq_output_addresses};
    use crate::{
        roles::creator::Creator,
        transparent::{PqInput, PqOutput},
    };
    use alloc::{collections::BTreeMap, string::ToString, vec};

    // A Revision 0 Unified Address with an Orchard and a Bonsai PQ receiver.
    // The receiver commitment is [0x5a; 32].
    const PQ_ADDRESS: &str = "u136t3z6j7492mxnffjkzs5wsrqwdzkjks4luu7nnzlfc70ztp9lzzuc3e9xvlzas62vrymdnnch3hnghquxwmfvsdu4f4jdkadve57c25kjrg38549nmq7ks30tapnp8ldm480ad0lqkkt3fw8sg95p66lqschwxk";

    fn pczt() -> crate::Pczt {
        let mut pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), 133)
            .unwrap()
            .build()
            .unwrap();
        pczt.transparent.pq_outputs.push(PqOutput {
            value: 0,
            format: 0,
            scheme: 1,
            commitment: [0x5a; 32],
            body: None,
            key_origins: BTreeMap::new(),
            user_address: Some(PQ_ADDRESS.to_string()),
            proprietary: BTreeMap::new(),
        });
        pczt
    }

    #[test]
    fn every_supplied_pq_address_must_match_before_callback() {
        let valid = pczt();
        assert!(validate_pq_output_addresses(&valid).is_ok());
        for (address, scheme, commitment, expected) in [
            (
                "not-an-address",
                1,
                [0x5a; 32],
                PqAddressError::InvalidAddress(0),
            ),
            (PQ_ADDRESS, 2, [0x5a; 32], PqAddressError::WrongReceiver(0)),
            (PQ_ADDRESS, 1, [0x5b; 32], PqAddressError::WrongReceiver(0)),
        ] {
            let mut pczt = valid.clone();
            pczt.transparent.pq_outputs[0].user_address = Some(address.to_string());
            pczt.transparent.pq_outputs[0].scheme = scheme;
            pczt.transparent.pq_outputs[0].commitment = commitment;
            assert_eq!(validate_pq_output_addresses(&pczt), Err(expected));
            #[cfg(feature = "signer")]
            assert!(matches!(
                crate::roles::signer::Signer::new(pczt.clone()),
                Err(crate::roles::signer::Error::InvalidPqAddress(e)) if e == expected
            ));
            if scheme != 1 {
                assert!(matches!(
                    Signer::new(pczt),
                    Err(crate::ValidationError::UnsupportedPqProtocol)
                ));
                continue;
            }
            let result = Signer::new(pczt)
                .unwrap()
                .sign_transparent_with::<Infallible, _>(|_, _, _| panic!("callback must not run"));
            assert!(matches!(result, Err(super::Error::InvalidPqAddress(e)) if e == expected));
        }
        let mut wrong_network = valid;
        wrong_network.global.coin_type = 1;
        assert_eq!(
            validate_pq_output_addresses(&wrong_network),
            Err(PqAddressError::InvalidAddress(0))
        );
        let regtest_address =
            zcash_keys::address::UnifiedAddress::decode(&MAIN_NETWORK, PQ_ADDRESS)
                .unwrap()
                .to_zcash_address(NetworkType::Regtest)
                .to_string();
        wrong_network.transparent.pq_outputs[0].user_address = Some(regtest_address);
        assert!(validate_pq_output_addresses(&wrong_network).is_ok());
        let mut later_invalid = pczt();
        let second_output = later_invalid.transparent.pq_outputs[0].clone();
        later_invalid.transparent.pq_outputs.push(second_output);
        later_invalid.transparent.pq_outputs[1].user_address = Some("invalid".to_string());
        assert_eq!(
            validate_pq_output_addresses(&later_invalid),
            Err(PqAddressError::InvalidAddress(1))
        );
    }

    #[test]
    fn unrelated_transparent_callback_accepts_non_single_key_body_but_not_wrong_hash() {
        let mut pczt = pczt();
        pczt.transparent.pq_outputs[0].user_address = None;
        let body = vec![0x51]; // This body matches its commitment but is not single-key.
        let commitment = *::transparent::bundle::pq::Commitment::from_body(&body).as_bytes();
        pczt.transparent.pq_inputs.push(PqInput {
            prevout_txid: [1; 32],
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 0,
            format: 0,
            scheme: 1,
            commitment,
            body: Some(body),
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        });
        Signer::new(pczt.clone())
            .unwrap()
            .sign_transparent_with::<Infallible, _>(|_, _, _| Ok(()))
            .unwrap();

        pczt.transparent.pq_inputs[0].commitment = [0; 32];
        assert!(matches!(
            Signer::new(pczt),
            Err(crate::ValidationError::InvalidPqInputBody(0))
        ));
    }
}

#[cfg(any(feature = "orchard", feature = "sapling", feature = "transparent"))]
fn validate_and_freeze(pczt: &mut Pczt) -> Result<(), crate::ValidationError> {
    pczt.validate_for_signer()?;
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
        crate::{common::EXPIRY_DISABLED, roles::creator::Creator},
        core::num::ParseIntError,
        zcash_protocol::{
            consensus::{BlockHeight, BranchId},
            constants::mainnet,
        },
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
        let pczt = Creator::new_v7(
            BranchId::Nu8,
            BlockHeight::from_u32(EXPIRY_DISABLED),
            mainnet::COIN_TYPE,
        )
        .unwrap()
        .build()
        .unwrap();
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

#[cfg(all(test, feature = "transparent", feature = "unstable-pczt-v3"))]
mod v7_flag_tests {
    use core::convert::Infallible;

    use proptest::prelude::*;
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        constants::mainnet,
    };

    use super::{Error, Signer};
    use crate::{
        ValidationError,
        common::{EXPIRY_DISABLED, MODIFIABLE_FLAGS},
        roles::creator::Creator,
    };

    proptest! {
        /// Whatever flags a signing callback writes, signing a V7 PCZT either fails on
        /// invalid flags or leaves every modification bit cleared.
        #[test]
        fn v7_signing_freezes_modification_flags(written in any::<u8>()) {
            let consensus_branch_id = BranchId::Nu8;
            let expiry_height = BlockHeight::from_u32(EXPIRY_DISABLED);
            let coin_type = mainnet::COIN_TYPE;
            let pczt = Creator::new_v7(consensus_branch_id, expiry_height, coin_type).unwrap().build().unwrap();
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

#[cfg(all(test, not(feature = "unstable-pczt-v3")))]
mod v7_without_explicit_amounts_tests {
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        constants::mainnet,
    };

    use super::Signer;
    use crate::{ValidationError, common::EXPIRY_DISABLED, roles::creator::Creator};

    /// Without `unstable-pczt-v3` a V7 PCZT stores no fee; the low-level Signer
    /// accepts it, as the high-level Signer does, and still checks the rules that
    /// need no stored fee.
    #[test]
    fn v7_without_explicit_amounts_is_signable() {
        let consensus_branch_id = BranchId::Nu8;
        let expiry_height = BlockHeight::from_u32(EXPIRY_DISABLED);
        let coin_type = mainnet::COIN_TYPE;
        let pczt = Creator::new_v7(consensus_branch_id, expiry_height, coin_type)
            .unwrap()
            .build()
            .unwrap();
        assert!(Signer::new(pczt.clone()).is_ok());

        let mut nonzero_empty = pczt;
        nonzero_empty.sapling.value_sum = 1;
        assert!(matches!(
            Signer::new(nonzero_empty),
            Err(ValidationError::NonzeroEmptyBundle(_))
        ));
    }
}
