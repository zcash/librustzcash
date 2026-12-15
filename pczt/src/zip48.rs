//! The [ZIP 48] multisig policy, carried in a PCZT's proprietary fields.
//!
//! A PCZT may carry the policy its P2SH inputs spend under, so that a signer holding only
//! a seed can check it:
//!
//! - [`PROPRIETARY_DESCRIPTOR`], globally, is the account's BIP 389 multipath descriptor.
//! - [`PROPRIETARY_PATH`], on each transparent input and each change output, is the
//!   `(scope, index)` within it.
//!
//! Neither field is authoritative. [`verify_zip48`] re-derives each script from the
//! descriptor at the claimed path and checks it against the PCZT, so a path that points
//! elsewhere fails rather than relabelling the transaction.
//!
//! The descriptor holds the account-level extended public key of each participant. Anyone
//! who reads a PCZT that carries it can derive every address of the account, and so can
//! find all of its transactions and its balance. Before a PCZT goes to a party that does not
//! already hold the descriptor, such as a relay, remove the field with
//! [`Redactor`](crate::roles::redactor::Redactor).
//!
//! Neither field has a version. Their keys identify their formats: a change to the format
//! of a field must use a new key, and must not change the value under an existing key.
//!
//! [ZIP 48]: https://zips.z.cash/zip-0048

use alloc::vec::Vec;

use getset::Getters;
use transparent::{address::TransparentAddress, sighash::SighashType};
use zcash_keys::keys::transparent::{NonHardenedChildIndex, zip48::FullViewingKey};
use zcash_protocol::{
    consensus::{NetworkConstants, Parameters},
    constants::{V5_TX_VERSION, V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID},
    value::Zatoshis,
};
use zcash_script::script::Evaluable;

use crate::{Pczt, common::Global, roles::updater::Updater};

#[cfg(zcash_unstable = "nutachyon")]
use zcash_protocol::constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID};

#[cfg(feature = "unstable-pczt-v3")]
pub mod pq;

/// The global proprietary field holding the account's BIP 389 multipath descriptor.
///
/// The value is UTF-8, in the form `zcash_keys::keys::transparent::zip48::FullViewingKey::multipath_descriptor`
/// emits: no BIP 380 checksum, and no whitespace.
///
/// The value reveals every address of the account. See the [module documentation](self)
/// for when to remove it.
pub const PROPRIETARY_DESCRIPTOR: &str = "zip48:descriptor";

/// The per-input and per-change-output proprietary field holding a [`Zip48Path`], encoded
/// as [`Zip48Path::to_bytes`].
///
/// The value has no version byte. The key identifies the format, so a different encoding
/// must use a new key.
pub const PROPRIETARY_PATH: &str = "zip48:path";

/// The encoded length of a [`PROPRIETARY_PATH`] value.
pub const PATH_ENCODING_LEN: usize = 5;

/// The [`PROPRIETARY_PATH`] scope byte denoting the `/0` branch.
const SCOPE_EXTERNAL: u8 = 0;

/// The [`PROPRIETARY_PATH`] scope byte denoting the `/1` branch.
const SCOPE_INTERNAL: u8 = 1;

/// A position within a [ZIP 48] account: a branch of the `/<0;1>/*` multipath derivation,
/// and an index along it.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zip48Path {
    scope: zip32::Scope,
    address_index: NonHardenedChildIndex,
}

impl Zip48Path {
    /// Constructs a path at the given scope and index.
    pub fn new(scope: zip32::Scope, address_index: NonHardenedChildIndex) -> Self {
        Self {
            scope,
            address_index,
        }
    }

    /// Returns the branch: [`zip32::Scope::External`] is `/0`, [`zip32::Scope::Internal`]
    /// is `/1`.
    pub fn scope(&self) -> zip32::Scope {
        self.scope
    }

    /// Returns the index along the branch.
    pub fn address_index(&self) -> NonHardenedChildIndex {
        self.address_index
    }

    /// Encodes this path as a [`PROPRIETARY_PATH`] value: the scope byte, then the address
    /// index as a little-endian `u32`.
    pub fn to_bytes(&self) -> [u8; PATH_ENCODING_LEN] {
        let scope = match self.scope {
            zip32::Scope::External => SCOPE_EXTERNAL,
            zip32::Scope::Internal => SCOPE_INTERNAL,
        };
        let index = self.address_index.index().to_le_bytes();
        [scope, index[0], index[1], index[2], index[3]]
    }

    /// Decodes a [`PROPRIETARY_PATH`] value.
    ///
    /// Returns an error if `bytes` is not [`PATH_ENCODING_LEN`] long
    /// ([`PathError::WrongLength`]), if the scope byte denotes neither the `/0` nor the `/1`
    /// branch ([`PathError::UnknownScope`]), or if the index has the hardened
    /// bit set ([`PathError::HardenedIndex`]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PathError> {
        let bytes: [u8; PATH_ENCODING_LEN] = bytes
            .try_into()
            .map_err(|_| PathError::WrongLength(bytes.len()))?;

        let scope = match bytes[0] {
            SCOPE_EXTERNAL => zip32::Scope::External,
            SCOPE_INTERNAL => zip32::Scope::Internal,
            byte => return Err(PathError::UnknownScope(byte)),
        };

        let index = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let address_index =
            NonHardenedChildIndex::from_index(index).ok_or(PathError::HardenedIndex(index))?;

        Ok(Self {
            scope,
            address_index,
        })
    }
}

/// What a transparent output of a verified PCZT is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zip48Output {
    /// The output pays the account's internal address at this path.
    Change(Zip48Path),
    /// The output is a payment, including to an external address of the account itself.
    External,
}

/// What [`verify_zip48`] established about a PCZT.
#[derive(Clone, Debug, Getters)]
#[getset(get = "pub")]
pub struct Zip48Verification {
    /// The account that [`PROPRIETARY_DESCRIPTOR`] describes.
    fvk: FullViewingKey,

    /// The path each transparent input spends from, in bundle order.
    inputs: Vec<Zip48Path>,

    /// How many signatures each transparent input already carries, in bundle order.
    ///
    /// Reported here because verification has already established that every input
    /// spends under this policy, so a caller counting progress towards
    /// [`FullViewingKey::threshold`] needs no second pass over the bundle.
    signature_counts: Vec<usize>,

    /// What each transparent output is, in bundle order.
    outputs: Vec<Zip48Output>,
}

/// Attaches the [ZIP 48] policy of `fvk` to `pczt` at the given paths.
///
/// `input_paths` holds the path of every transparent input, in bundle order.
/// `output_paths` holds one entry per transparent output: `Some` for an output `fvk`
/// derives, `None` for a payment elsewhere, which is left without the field.
///
/// Nothing is written unless every input spends the address `fvk` derives at its path and
/// carries that address's redeem script, and every `Some` output pays the address `fvk`
/// derives at its path.
///
/// The descriptor that this function writes holds the account-level extended public key of
/// each participant, so it reveals every address of the account to anyone who reads the
/// PCZT. Remove [`PROPRIETARY_DESCRIPTOR`] with
/// [`Redactor`](crate::roles::redactor::Redactor) before the PCZT goes to a party that does
/// not already hold the descriptor.
///
/// Returns an error if the transparent bundle cannot be parsed ([`AttachError::Parser`])
/// or updated ([`AttachError::Updater`]), if either slice's length does not match the
/// bundle ([`AttachError::InputCount`], [`AttachError::OutputCount`]), if an input does
/// not spend a P2SH address ([`AttachError::InputNotP2sh`]) or has no redeem script
/// ([`AttachError::InputMissingRedeemScript`]), or if an input or output is not the one
/// `fvk` derives at its path ([`AttachError::InputMismatch`],
/// [`AttachError::OutputMismatch`]).
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
pub fn attach_zip48_descriptor<P: Parameters>(
    pczt: Pczt,
    params: &P,
    fvk: &FullViewingKey,
    input_paths: &[Zip48Path],
    output_paths: &[Option<Zip48Path>],
) -> Result<Pczt, AttachError> {
    // Checked in full before anything is written, so a refusal cannot leave a PCZT
    // asserting a policy it only half implements. The Updater below parses the bundle
    // again; two parses is the price of not having to retract a write.
    {
        let bundle = pczt
            .transparent
            .clone()
            .into_parsed()
            .map_err(AttachError::Parser)?;

        if bundle.inputs().len() != input_paths.len() {
            return Err(AttachError::InputCount {
                bundle: bundle.inputs().len(),
                paths: input_paths.len(),
            });
        }
        if bundle.outputs().len() != output_paths.len() {
            return Err(AttachError::OutputCount {
                bundle: bundle.outputs().len(),
                paths: output_paths.len(),
            });
        }

        for (index, (input, path)) in bundle.inputs().iter().zip(input_paths).enumerate() {
            let address = TransparentAddress::from_script_from_chain(input.script_pubkey());
            if !matches!(address, Some(TransparentAddress::ScriptHash(_))) {
                return Err(AttachError::InputNotP2sh { index });
            }

            let redeem_script = input
                .redeem_script()
                .as_ref()
                .ok_or(AttachError::InputMissingRedeemScript { index })?;

            let (expected_address, expected_redeem_script) =
                fvk.derive_address(path.scope(), path.address_index());
            if address != Some(expected_address)
                || redeem_script.to_bytes() != expected_redeem_script.to_bytes()
            {
                return Err(AttachError::InputMismatch { index });
            }
        }

        for (index, (output, path)) in bundle.outputs().iter().zip(output_paths).enumerate() {
            let Some(path) = path else { continue };
            let (expected_address, _) = fvk.derive_address(path.scope(), path.address_index());

            if TransparentAddress::from_script_pubkey(output.script_pubkey())
                != Some(expected_address)
            {
                return Err(AttachError::OutputMismatch { index });
            }
        }
    }

    let descriptor = fvk.multipath_descriptor(params);

    Ok(Updater::new(pczt)
        .expect("PCZT invariants checked on creation")
        .update_global_with(|mut updater| {
            updater.set_proprietary(PROPRIETARY_DESCRIPTOR.into(), descriptor.into_bytes());
        })
        .update_transparent_with(|mut updater| {
            for (index, path) in input_paths.iter().enumerate() {
                updater.update_input_with(index, |mut input_updater| {
                    input_updater.set_proprietary(PROPRIETARY_PATH.into(), path.to_bytes().into());
                    Ok(())
                })?;
            }
            for (index, path) in output_paths.iter().enumerate() {
                let Some(path) = path else { continue };
                updater.update_output_with(index, |mut output_updater| {
                    output_updater.set_proprietary(PROPRIETARY_PATH.into(), path.to_bytes().into());
                    Ok(())
                })?;
            }
            Ok(())
        })
        .map_err(AttachError::Updater)?
        .finish())
}

/// Verifies the [ZIP 48] policy `pczt` carries, and reports what its outputs are.
///
/// Equivalent to [`verify_zip48_bundle`] on `pczt`'s global and transparent bundle; see it
/// for what is checked. This parses a copy of the bundle, so a caller that already holds a
/// parsed one should call that instead.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
pub fn verify_zip48<P: Parameters>(
    pczt: &Pczt,
    params: &P,
) -> Result<Zip48Verification, VerifyError> {
    let bundle = pczt
        .transparent
        .clone()
        .into_parsed()
        .map_err(VerifyError::Parser)?;

    verify_zip48_bundle(pczt.global(), &bundle, params)
}

/// Verifies the [ZIP 48] policy carried by `global` and `bundle`, and reports what the
/// bundle's outputs are.
///
/// On success, every transparent input spends an address that the descriptor in
/// [`PROPRIETARY_DESCRIPTOR`] derives, under a signature digest that commits to those
/// addresses. Each input must sign with `SIGHASH_ALL`, spend a P2SH address, carry the
/// redeem script that address hashes to, and have that redeem script be the one the
/// descriptor derives at the input's [`PROPRIETARY_PATH`]; `global` must name a
/// transaction format no older than v5, whose ZIP 244 digest commits to every input's
/// `script_pubkey`. Those are premises of the guarantee rather than separate policy, which
/// is why they are not the caller's to waive.
///
/// An output is [`Zip48Output::Change`] only if it carries a `PROPRIETARY_PATH` on the
/// internal branch whose derived address it pays. An output with no path is
/// [`Zip48Output::External`]; one with a malformed path is an error, so that a corrupt
/// field cannot pass change off as a payment.
///
/// Returns an error if the transaction format is older than v5 or unrecognized
/// ([`VerifyError::UnsupportedTxVersion`]); if the descriptor is absent
/// ([`VerifyError::MissingDescriptor`]), not UTF-8 ([`VerifyError::DescriptorNotUtf8`]),
/// not a standard ZIP 48 multipath descriptor ([`VerifyError::InvalidDescriptor`]), or for
/// a different network than `global` ([`VerifyError::WrongCoinType`]); if there are no
/// transparent inputs ([`VerifyError::NoTransparentInputs`]); if an input fails any of the
/// checks above ([`VerifyError::InputSighashNotAll`], [`VerifyError::InputNotP2sh`],
/// [`VerifyError::InputInconsistent`], [`VerifyError::InputMissingRedeemScript`],
/// [`VerifyError::InputMissingPath`], [`VerifyError::InputMalformedPath`],
/// [`VerifyError::InputNotDerived`]); or if an output's path is malformed
/// ([`VerifyError::OutputMalformedPath`]) or does not derive the address it pays
/// ([`VerifyError::OutputNotDerived`]).
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
pub fn verify_zip48_bundle<P: Parameters>(
    global: &Global,
    bundle: &transparent::pczt::Bundle<Zatoshis>,
    params: &P,
) -> Result<Zip48Verification, VerifyError> {
    // Accepts the formats a PCZT can represent, rather than testing for v5 itself: a
    // later format is one whose digest still commits to the inputs, and should not have
    // to come back here to say so.
    match (global.tx_version(), global.version_group_id()) {
        (&V5_TX_VERSION, &V5_VERSION_GROUP_ID) | (&V6_TX_VERSION, &V6_VERSION_GROUP_ID) => (),
        #[cfg(zcash_unstable = "nutachyon")]
        (&V7_TX_VERSION, &V7_VERSION_GROUP_ID) => (),
        (&version, &version_group_id) => {
            return Err(VerifyError::UnsupportedTxVersion {
                version,
                version_group_id,
            });
        }
    }

    let descriptor = global
        .proprietary()
        .get(PROPRIETARY_DESCRIPTOR)
        .ok_or(VerifyError::MissingDescriptor)?;
    let descriptor =
        core::str::from_utf8(descriptor).map_err(|_| VerifyError::DescriptorNotUtf8)?;
    let fvk = FullViewingKey::parse_multipath_descriptor(descriptor, params)
        .map_err(VerifyError::InvalidDescriptor)?;

    // Parsing has already held every key origin to `params.coin_type()`, so this is what
    // catches a descriptor parsed for one network against a PCZT built for another.
    if global.coin_type() != &params.coin_type() {
        return Err(VerifyError::WrongCoinType {
            global: *global.coin_type(),
            params: params.coin_type(),
        });
    }

    if bundle.inputs().is_empty() {
        return Err(VerifyError::NoTransparentInputs);
    }

    let mut inputs = Vec::with_capacity(bundle.inputs().len());
    let mut signature_counts = Vec::with_capacity(bundle.inputs().len());
    for (index, input) in bundle.inputs().iter().enumerate() {
        if input.sighash_type() != &SighashType::ALL {
            return Err(VerifyError::InputSighashNotAll { index });
        }

        if !matches!(
            TransparentAddress::from_script_from_chain(input.script_pubkey()),
            Some(TransparentAddress::ScriptHash(_))
        ) {
            return Err(VerifyError::InputNotP2sh { index });
        }

        // Ties the redeem script to the `script_pubkey`'s script hash, which is what
        // makes the comparison below say anything about what is being spent.
        input
            .verify()
            .map_err(|error| VerifyError::InputInconsistent { index, error })?;

        let redeem_script = input
            .redeem_script()
            .as_ref()
            .ok_or(VerifyError::InputMissingRedeemScript { index })?;

        let path = input
            .proprietary()
            .get(PROPRIETARY_PATH)
            .ok_or(VerifyError::InputMissingPath { index })?;
        let path = Zip48Path::from_bytes(path)
            .map_err(|error| VerifyError::InputMalformedPath { index, error })?;

        let (_, expected_redeem_script) = fvk.derive_address(path.scope(), path.address_index());
        if redeem_script.to_bytes() != expected_redeem_script.to_bytes() {
            return Err(VerifyError::InputNotDerived { index });
        }

        inputs.push(path);
        signature_counts.push(input.partial_signatures().len());
    }

    let mut outputs = Vec::with_capacity(bundle.outputs().len());
    for (index, output) in bundle.outputs().iter().enumerate() {
        let Some(path) = output.proprietary().get(PROPRIETARY_PATH) else {
            outputs.push(Zip48Output::External);
            continue;
        };
        let path = Zip48Path::from_bytes(path)
            .map_err(|error| VerifyError::OutputMalformedPath { index, error })?;

        // A `/0` output is a payment to the account's own receive address, which a wallet
        // may legitimately make; it is simply not change.
        if path.scope() != zip32::Scope::Internal {
            outputs.push(Zip48Output::External);
            continue;
        }

        let (expected_address, _) = fvk.derive_address(path.scope(), path.address_index());
        if TransparentAddress::from_script_pubkey(output.script_pubkey()) != Some(expected_address)
        {
            return Err(VerifyError::OutputNotDerived { index });
        }

        outputs.push(Zip48Output::Change(path));
    }

    Ok(Zip48Verification {
        fvk,
        inputs,
        signature_counts,
        outputs,
    })
}

/// Errors that can occur while decoding a [`PROPRIETARY_PATH`] value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathError {
    /// The value was not [`PATH_ENCODING_LEN`] bytes long.
    WrongLength(usize),
    /// The scope byte denoted neither the `/0` nor the `/1` branch.
    UnknownScope(u8),
    /// The address index had the hardened bit set.
    HardenedIndex(u32),
}

impl core::fmt::Display for PathError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PathError::WrongLength(len) => write!(
                f,
                "a ZIP 48 path is {PATH_ENCODING_LEN} bytes, and this one is {len}"
            ),
            PathError::UnknownScope(byte) => write!(f, "{byte} is not a ZIP 48 scope"),
            PathError::HardenedIndex(index) => write!(f, "address index {index} is hardened"),
        }
    }
}

/// Errors that can occur while attaching a [ZIP 48] descriptor to a PCZT.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[derive(Debug)]
#[non_exhaustive]
pub enum AttachError {
    /// The transparent bundle could not be parsed.
    Parser(transparent::pczt::ParseError),
    /// The PCZT could not be updated.
    Updater(crate::roles::updater::TransparentError),
    /// `input_paths` did not have one entry per transparent input.
    InputCount { bundle: usize, paths: usize },
    /// `output_paths` did not have one entry per transparent output.
    OutputCount { bundle: usize, paths: usize },
    /// The input does not spend a P2SH address.
    InputNotP2sh { index: usize },
    /// The input has no redeem script.
    InputMissingRedeemScript { index: usize },
    /// The input does not spend the address the descriptor derives at its path.
    InputMismatch { index: usize },
    /// The output does not pay the address the descriptor derives at its path.
    OutputMismatch { index: usize },
}

impl core::fmt::Display for AttachError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AttachError::Parser(e) => write!(f, "failed to parse the transparent bundle: {e:?}"),
            AttachError::Updater(e) => write!(f, "failed to update the PCZT: {e:?}"),
            AttachError::InputCount { bundle, paths } => write!(
                f,
                "the PCZT has {bundle} transparent inputs, and {paths} paths were given"
            ),
            AttachError::OutputCount { bundle, paths } => write!(
                f,
                "the PCZT has {bundle} transparent outputs, and {paths} paths were given"
            ),
            AttachError::InputNotP2sh { index } => {
                write!(f, "transparent input {index} does not spend a P2SH address")
            }
            AttachError::InputMissingRedeemScript { index } => {
                write!(f, "transparent input {index} has no redeem script")
            }
            AttachError::InputMismatch { index } => write!(
                f,
                "transparent input {index} does not spend the address the descriptor derives \
                 at its path"
            ),
            AttachError::OutputMismatch { index } => write!(
                f,
                "transparent output {index} does not pay the address the descriptor derives \
                 at its path"
            ),
        }
    }
}

/// Errors that can occur while verifying the [ZIP 48] policy a PCZT carries.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[derive(Debug)]
#[non_exhaustive]
pub enum VerifyError {
    /// The transparent bundle could not be parsed.
    Parser(transparent::pczt::ParseError),
    /// The transaction format is older than v5, or is unrecognized, so its signature
    /// digest does not commit to the inputs being spent.
    UnsupportedTxVersion { version: u32, version_group_id: u32 },
    /// The PCZT carries no [`PROPRIETARY_DESCRIPTOR`].
    MissingDescriptor,
    /// The [`PROPRIETARY_DESCRIPTOR`] value is not UTF-8.
    DescriptorNotUtf8,
    /// The [`PROPRIETARY_DESCRIPTOR`] value is not a standard ZIP 48 multipath descriptor
    /// for this network.
    InvalidDescriptor(zcash_keys::keys::transparent::zip48::MultipathDescriptorError),
    /// The descriptor's network and the PCZT's disagree.
    WrongCoinType { global: u32, params: u32 },
    /// The PCZT has no transparent inputs, so no spent coin pins the policy.
    NoTransparentInputs,
    /// The input does not sign with `SIGHASH_ALL`.
    InputSighashNotAll { index: usize },
    /// The input does not spend a P2SH address.
    InputNotP2sh { index: usize },
    /// The input's redeem script is not the preimage of its `script_pubkey`.
    InputInconsistent {
        index: usize,
        error: transparent::pczt::VerifyError,
    },
    /// The input has no redeem script.
    InputMissingRedeemScript { index: usize },
    /// The input has no [`PROPRIETARY_PATH`].
    InputMissingPath { index: usize },
    /// The input's [`PROPRIETARY_PATH`] could not be decoded.
    InputMalformedPath { index: usize, error: PathError },
    /// The input's redeem script is not the one the descriptor derives at its path.
    InputNotDerived { index: usize },
    /// The output's [`PROPRIETARY_PATH`] could not be decoded.
    OutputMalformedPath { index: usize, error: PathError },
    /// The output claims to be change, but does not pay the address the descriptor
    /// derives at its path.
    OutputNotDerived { index: usize },
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            VerifyError::Parser(e) => write!(f, "failed to parse the transparent bundle: {e:?}"),
            VerifyError::UnsupportedTxVersion {
                version,
                version_group_id,
            } => write!(
                f,
                "transaction version {version} (version group {version_group_id:#x}) does not \
                 have a signature digest that commits to the inputs being spent"
            ),
            VerifyError::MissingDescriptor => {
                write!(f, "the PCZT carries no {PROPRIETARY_DESCRIPTOR} field")
            }
            VerifyError::DescriptorNotUtf8 => {
                write!(f, "the {PROPRIETARY_DESCRIPTOR} field is not UTF-8")
            }
            VerifyError::InvalidDescriptor(e) => write!(
                f,
                "the {PROPRIETARY_DESCRIPTOR} field is not a ZIP 48 multipath descriptor: {e:?}"
            ),
            VerifyError::WrongCoinType { global, params } => write!(
                f,
                "the PCZT is for coin type {global}, and the descriptor was parsed for {params}"
            ),
            VerifyError::NoTransparentInputs => write!(f, "the PCZT has no transparent inputs"),
            VerifyError::InputSighashNotAll { index } => {
                write!(
                    f,
                    "transparent input {index} does not sign with SIGHASH_ALL"
                )
            }
            VerifyError::InputNotP2sh { index } => {
                write!(f, "transparent input {index} does not spend a P2SH address")
            }
            VerifyError::InputInconsistent { index, error } => write!(
                f,
                "transparent input {index} is inconsistent with its script_pubkey: {error:?}"
            ),
            VerifyError::InputMissingRedeemScript { index } => {
                write!(f, "transparent input {index} has no redeem script")
            }
            VerifyError::InputMissingPath { index } => write!(
                f,
                "transparent input {index} carries no {PROPRIETARY_PATH} field"
            ),
            VerifyError::InputMalformedPath { index, error } => write!(
                f,
                "the {PROPRIETARY_PATH} field of transparent input {index} is malformed: {error}"
            ),
            VerifyError::InputNotDerived { index } => write!(
                f,
                "transparent input {index} does not spend the address the descriptor derives \
                 at its path"
            ),
            VerifyError::OutputMalformedPath { index, error } => write!(
                f,
                "the {PROPRIETARY_PATH} field of transparent output {index} is malformed: {error}"
            ),
            VerifyError::OutputNotDerived { index } => write!(
                f,
                "transparent output {index} claims to be change, but does not pay the address \
                 the descriptor derives at its path"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::ToString;
    use alloc::vec;
    use core::num::NonZeroU8;

    use zcash_keys::keys::transparent::zip48::AccountPrivKey;
    use zcash_protocol::consensus::{BranchId, MAIN_NETWORK, TEST_NETWORK};
    use zip32::AccountId;

    use super::*;
    use crate::roles::{combiner::Combiner, creator::Creator};

    /// Distinct seeds for the three participants of the test account. The values matter
    /// only in being different from each other.
    const SEEDS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];

    /// The test account is 2-of-3: enough for a threshold to appear in the descriptor,
    /// and few enough keys to read.
    const THRESHOLD: u8 = 2;

    /// An expiry height for the fixtures. Nothing here depends on its value.
    const EXPIRY_HEIGHT: u32 = 10_000_000;

    /// The anchor the Creator takes for a shielded bundle these fixtures never populate.
    const EMPTY_ANCHOR: [u8; 32] = [0; 32];

    /// The value of each fixture input and output, in zatoshis. Nothing here checks that
    /// the transaction balances.
    const FIXTURE_VALUE: u64 = 100_000;

    /// The prevout every fixture input spends. Nothing here looks it up.
    const FIXTURE_PREVOUT_TXID: [u8; 32] = [0; 32];

    /// A public key hash outside the account, for an output that is a payment.
    const FOREIGN_PUBKEY_HASH: [u8; 20] = [9; 20];

    /// The mainnet address of [`FOREIGN_PUBKEY_HASH`], declared on the payment output as
    /// a wallet building a real PCZT would, so that a signer can show where funds go.
    const FOREIGN_USER_ADDRESS: &str = "t1JhNuqypTPZu5vdcjsvGHzbTCrTd9Xwtru";

    /// The mainnet address of the test account's `/1/0`, declared on the change output.
    /// Change carries its address too: a reviewer is shown every output, not only the
    /// ones leaving the wallet.
    const CHANGE_USER_ADDRESS: &str = "t3Jh5KcozpJrfmPm6RsbYN9RtxciXGDxfew";

    /// The length of a DER-encoded signature plus its sighash byte, which is what a
    /// Signer leaves in `partial_signatures`.
    const SIGNATURE_LEN: usize = 72;

    /// The v4 transaction format, which has no ZIP 244 signature digest.
    const V4_TX_VERSION: u32 = 4;

    /// The version group ID of the v4 transaction format, under Sapling.
    const V4_VERSION_GROUP_ID: u32 = 0x892F_2085;

    /// The 2-of-3 mainnet account the fixtures spend from.
    fn test_fvk() -> FullViewingKey {
        let key_info = SEEDS
            .iter()
            .map(|seed| {
                AccountPrivKey::from_seed(&MAIN_NETWORK, seed, AccountId::ZERO)
                    .expect("the seeds are a valid length")
                    .to_account_pubkey()
            })
            .collect();

        FullViewingKey::standard(
            NonZeroU8::new(THRESHOLD).expect("the threshold is nonzero"),
            key_info,
        )
        .expect("a 2-of-3 over distinct keys is a standard account")
    }

    fn path(scope: zip32::Scope, index: u32) -> Zip48Path {
        Zip48Path::new(
            scope,
            NonHardenedChildIndex::from_index(index).expect("the index is not hardened"),
        )
    }

    /// An input spending the account's address at `scripts_at`, claiming `claimed` as its
    /// [`PROPRIETARY_PATH`]. The two differ only in the tests that check what happens
    /// when a path points somewhere other than what is being spent.
    fn p2sh_input(
        fvk: &FullViewingKey,
        scripts_at: Zip48Path,
        claimed: Option<Zip48Path>,
    ) -> crate::transparent::Input {
        let (address, redeem_script) =
            fvk.derive_address(scripts_at.scope(), scripts_at.address_index());

        crate::transparent::Input {
            prevout_txid: FIXTURE_PREVOUT_TXID,
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            script_sig: None,
            value: FIXTURE_VALUE,
            script_pubkey: address.script().to_bytes(),
            redeem_script: Some(redeem_script.to_bytes()),
            partial_signatures: BTreeMap::new(),
            sighash_type: SighashType::ALL.encode(),
            bip32_derivation: BTreeMap::new(),
            ripemd160_preimages: BTreeMap::new(),
            sha256_preimages: BTreeMap::new(),
            hash160_preimages: BTreeMap::new(),
            hash256_preimages: BTreeMap::new(),
            proprietary: claimed
                .map(|path| (PROPRIETARY_PATH.to_string(), path.to_bytes().to_vec()))
                .into_iter()
                .collect(),
        }
    }

    /// An output paying the account's address at `pays`, claiming `claimed` as its
    /// [`PROPRIETARY_PATH`].
    fn p2sh_output(
        fvk: &FullViewingKey,
        pays: Zip48Path,
        claimed: Option<Zip48Path>,
        user_address: Option<&str>,
    ) -> crate::transparent::Output {
        let (address, _) = fvk.derive_address(pays.scope(), pays.address_index());
        let mut output = output_paying(address.script().to_bytes(), claimed);
        output.user_address = user_address.map(ToString::to_string);
        output
    }

    /// An output paying a P2PKH address outside the account.
    fn foreign_output() -> crate::transparent::Output {
        let mut output = output_paying(
            TransparentAddress::PublicKeyHash(FOREIGN_PUBKEY_HASH)
                .script()
                .to_bytes(),
            None,
        );
        output.user_address = Some(FOREIGN_USER_ADDRESS.to_string());
        output
    }

    fn output_paying(
        script_pubkey: Vec<u8>,
        claimed: Option<Zip48Path>,
    ) -> crate::transparent::Output {
        crate::transparent::Output {
            value: FIXTURE_VALUE,
            script_pubkey,
            redeem_script: None,
            bip32_derivation: BTreeMap::new(),
            user_address: None,
            proprietary: claimed
                .map(|path| (PROPRIETARY_PATH.to_string(), path.to_bytes().to_vec()))
                .into_iter()
                .collect(),
        }
    }

    fn pczt_with(
        branch_id: BranchId,
        coin_type: u32,
        inputs: Vec<crate::transparent::Input>,
        outputs: Vec<crate::transparent::Output>,
    ) -> Pczt {
        let mut pczt = Creator::new(
            branch_id.into(),
            EXPIRY_HEIGHT,
            coin_type,
            Some(EMPTY_ANCHOR),
            Some(EMPTY_ANCHOR),
        )
        .expect("the branch is one a PCZT can represent")
        .build()
        .expect("the creator builds");

        pczt.transparent = crate::transparent::Bundle {
            inputs,
            outputs,
            pq_inputs: Vec::new(),
            pq_outputs: Vec::new(),
        };
        pczt
    }

    /// A v5 mainnet PCZT spending `/0/0` to a payment and `/1/0` change, with the
    /// descriptor and paths already attached.
    fn attached_fixture() -> (FullViewingKey, Pczt) {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);
        let change = path(zip32::Scope::Internal, 0);

        let pczt = pczt_with(
            BranchId::Nu6,
            MAIN_NETWORK.coin_type(),
            vec![p2sh_input(&fvk, spend, None)],
            vec![
                foreign_output(),
                p2sh_output(&fvk, change, None, Some(CHANGE_USER_ADDRESS)),
            ],
        );

        let pczt =
            attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[spend], &[None, Some(change)])
                .expect("the fixture's scripts are the ones the descriptor derives");

        (fvk, pczt)
    }

    #[test]
    fn attach_then_verify_round_trips() {
        let (fvk, pczt) = attached_fixture();

        assert_eq!(
            pczt.global().proprietary().get(PROPRIETARY_DESCRIPTOR),
            Some(&fvk.multipath_descriptor(&MAIN_NETWORK).into_bytes()),
        );

        let verified = verify_zip48(&pczt, &MAIN_NETWORK).expect("the fixture verifies");

        assert!(verified.fvk().is_equivalent(&fvk));
        assert_eq!(verified.inputs(), &[path(zip32::Scope::External, 0)]);
        assert_eq!(verified.signature_counts(), &[0]);
        assert_eq!(
            verified.outputs(),
            &[
                Zip48Output::External,
                Zip48Output::Change(path(zip32::Scope::Internal, 0)),
            ],
        );
    }

    /// The signature count is what a review screen counts towards the threshold, so it
    /// has to be the input's own tally rather than a placeholder.
    #[test]
    fn verify_reports_each_input_s_signature_count() {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);
        let other = path(zip32::Scope::External, 1);

        let mut unsigned = p2sh_input(&fvk, spend, None);
        let mut signed = p2sh_input(&fvk, other, None);
        signed.prevout_index = 1;
        // One cosigner's signature, as a Signer would have left it. The bytes are not a
        // real signature; nothing on this path verifies one.
        signed
            .partial_signatures
            .insert([2; 33], vec![7; SIGNATURE_LEN]);

        let pczt = pczt_with(
            BranchId::Nu6,
            MAIN_NETWORK.coin_type(),
            vec![unsigned.clone(), signed],
            vec![],
        );
        unsigned.partial_signatures.clear();

        let pczt = attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[spend, other], &[])
            .expect("the fixture's scripts are the ones the descriptor derives");

        let verified = verify_zip48(&pczt, &MAIN_NETWORK).expect("the fixture verifies");
        assert_eq!(verified.signature_counts(), &[0, 1]);
    }

    #[test]
    fn attach_refuses_an_input_it_does_not_derive() {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);
        let elsewhere = path(zip32::Scope::External, 1);

        let pczt = pczt_with(
            BranchId::Nu6,
            MAIN_NETWORK.coin_type(),
            vec![p2sh_input(&fvk, spend, None)],
            vec![],
        );

        assert!(matches!(
            attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[elsewhere], &[]),
            Err(AttachError::InputMismatch { index: 0 }),
        ));
    }

    #[test]
    fn attach_refuses_an_output_it_does_not_derive() {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);
        let change = path(zip32::Scope::Internal, 0);

        let pczt = pczt_with(
            BranchId::Nu6,
            MAIN_NETWORK.coin_type(),
            vec![p2sh_input(&fvk, spend, None)],
            vec![foreign_output()],
        );

        assert!(matches!(
            attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[spend], &[Some(change)]),
            Err(AttachError::OutputMismatch { index: 0 }),
        ));
    }

    #[test]
    fn attach_refuses_a_path_count_that_does_not_match() {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);

        let pczt = pczt_with(
            BranchId::Nu6,
            MAIN_NETWORK.coin_type(),
            vec![p2sh_input(&fvk, spend, None)],
            vec![],
        );

        assert!(matches!(
            attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[], &[]),
            Err(AttachError::InputCount {
                bundle: 1,
                paths: 0
            }),
        ));
    }

    #[test]
    fn verify_refuses_a_transaction_format_without_a_committing_digest() {
        let (_, mut pczt) = attached_fixture();
        pczt.global.tx_version = V4_TX_VERSION;
        pczt.global.version_group_id = V4_VERSION_GROUP_ID;

        assert!(matches!(
            verify_zip48(&pczt, &MAIN_NETWORK),
            Err(VerifyError::UnsupportedTxVersion {
                version: V4_TX_VERSION,
                version_group_id: V4_VERSION_GROUP_ID,
            }),
        ));
    }

    /// "No older than v5" must not be read as "exactly v5": a v6 PCZT has a digest that
    /// commits to its inputs just as a v5 one does, and must not have to come back here
    /// to say so.
    #[test]
    fn verify_accepts_both_v5_and_v6() {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);

        for branch_id in [BranchId::Nu6, BranchId::Nu6_3] {
            let pczt = pczt_with(
                branch_id,
                MAIN_NETWORK.coin_type(),
                vec![p2sh_input(&fvk, spend, None)],
                vec![],
            );
            let pczt = attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[spend], &[])
                .expect("the fixture's scripts are the ones the descriptor derives");

            assert!(
                verify_zip48(&pczt, &MAIN_NETWORK).is_ok(),
                "{branch_id:?} should verify",
            );
        }
    }

    #[test]
    fn verify_refuses_a_missing_or_unusable_descriptor() {
        let (_, pczt) = attached_fixture();

        let mut missing = pczt.clone();
        missing.global.proprietary.remove(PROPRIETARY_DESCRIPTOR);
        assert!(matches!(
            verify_zip48(&missing, &MAIN_NETWORK),
            Err(VerifyError::MissingDescriptor),
        ));

        let mut not_utf8 = pczt.clone();
        not_utf8
            .global
            .proprietary
            .insert(PROPRIETARY_DESCRIPTOR.to_string(), vec![0xff]);
        assert!(matches!(
            verify_zip48(&not_utf8, &MAIN_NETWORK),
            Err(VerifyError::DescriptorNotUtf8),
        ));

        let mut not_a_descriptor = pczt;
        not_a_descriptor.global.proprietary.insert(
            PROPRIETARY_DESCRIPTOR.to_string(),
            b"sh(sortedmulti(2))".to_vec(),
        );
        assert!(matches!(
            verify_zip48(&not_a_descriptor, &MAIN_NETWORK),
            Err(VerifyError::InvalidDescriptor(_)),
        ));
    }

    /// A mainnet descriptor parses only under mainnet parameters, so the way the two can
    /// disagree is for the PCZT to name a different network than the one the descriptor
    /// was parsed for.
    #[test]
    fn verify_refuses_a_descriptor_for_another_network() {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);

        let pczt = pczt_with(
            BranchId::Nu6,
            TEST_NETWORK.coin_type(),
            vec![p2sh_input(&fvk, spend, None)],
            vec![],
        );
        let pczt = attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[spend], &[])
            .expect("the fixture's scripts are the ones the descriptor derives");

        assert!(matches!(
            verify_zip48(&pczt, &MAIN_NETWORK),
            Err(VerifyError::WrongCoinType { .. }),
        ));
    }

    #[test]
    fn verify_refuses_a_pczt_with_no_transparent_inputs() {
        let fvk = test_fvk();

        let pczt = pczt_with(BranchId::Nu6, MAIN_NETWORK.coin_type(), vec![], vec![]);
        let pczt = attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[], &[])
            .expect("there is nothing to check");

        assert!(matches!(
            verify_zip48(&pczt, &MAIN_NETWORK),
            Err(VerifyError::NoTransparentInputs),
        ));
    }

    #[test]
    fn verify_refuses_an_input_that_is_not_sighash_all() {
        let (_, mut pczt) = attached_fixture();
        pczt.transparent.inputs[0].sighash_type = SighashType::ALL_ANYONECANPAY.encode();

        assert!(matches!(
            verify_zip48(&pczt, &MAIN_NETWORK),
            Err(VerifyError::InputSighashNotAll { index: 0 }),
        ));
    }

    #[test]
    fn verify_refuses_an_input_that_is_not_p2sh() {
        let (_, mut pczt) = attached_fixture();
        pczt.transparent.inputs[0].script_pubkey =
            TransparentAddress::PublicKeyHash(FOREIGN_PUBKEY_HASH)
                .script()
                .to_bytes();
        pczt.transparent.inputs[0].redeem_script = None;

        assert!(matches!(
            verify_zip48(&pczt, &MAIN_NETWORK),
            Err(VerifyError::InputNotP2sh { index: 0 }),
        ));
    }

    /// A redeem script that is not the preimage of the `script_pubkey`'s hash says
    /// nothing about what is being spent, whether or not the descriptor derives it.
    #[test]
    fn verify_refuses_an_input_whose_redeem_script_is_not_its_preimage() {
        let fvk = test_fvk();
        let (_, mut pczt) = attached_fixture();

        let (_, elsewhere) = fvk.derive_address(
            zip32::Scope::External,
            NonHardenedChildIndex::from_index(1).expect("the index is not hardened"),
        );
        pczt.transparent.inputs[0].redeem_script = Some(elsewhere.to_bytes());

        assert!(matches!(
            verify_zip48(&pczt, &MAIN_NETWORK),
            Err(VerifyError::InputInconsistent { index: 0, .. }),
        ));
    }

    /// The input is internally consistent and the descriptor does derive what it spends,
    /// but not at the path the field claims. This is the check that stops a path from
    /// relabelling a spend.
    #[test]
    fn verify_refuses_an_input_derived_at_another_path() {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);
        let claimed = path(zip32::Scope::External, 1);

        let pczt = pczt_with(
            BranchId::Nu6,
            MAIN_NETWORK.coin_type(),
            vec![p2sh_input(&fvk, spend, Some(claimed))],
            vec![],
        );
        let mut pczt = attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[spend], &[])
            .expect("the fixture's scripts are the ones the descriptor derives");

        // The writer would not produce this, so the claim is put back after it ran.
        pczt.transparent.inputs[0]
            .proprietary
            .insert(PROPRIETARY_PATH.to_string(), claimed.to_bytes().to_vec());

        assert!(matches!(
            verify_zip48(&pczt, &MAIN_NETWORK),
            Err(VerifyError::InputNotDerived { index: 0 }),
        ));
    }

    #[test]
    fn verify_refuses_an_input_with_a_missing_or_malformed_path() {
        let (_, pczt) = attached_fixture();

        let mut missing = pczt.clone();
        missing.transparent.inputs[0]
            .proprietary
            .remove(PROPRIETARY_PATH);
        assert!(matches!(
            verify_zip48(&missing, &MAIN_NETWORK),
            Err(VerifyError::InputMissingPath { index: 0 }),
        ));

        let mut malformed = pczt;
        malformed.transparent.inputs[0]
            .proprietary
            .insert(PROPRIETARY_PATH.to_string(), vec![SCOPE_EXTERNAL]);
        assert!(matches!(
            verify_zip48(&malformed, &MAIN_NETWORK),
            Err(VerifyError::InputMalformedPath {
                index: 0,
                error: PathError::WrongLength(1),
            }),
        ));
    }

    /// An output paying the account's own receive address is a payment, not change: the
    /// funds leave the spend's change and have to be rediscovered by syncing.
    #[test]
    fn verify_reports_an_external_address_of_the_account_as_a_payment() {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);
        let receive = path(zip32::Scope::External, 1);

        let pczt = pczt_with(
            BranchId::Nu6,
            MAIN_NETWORK.coin_type(),
            vec![p2sh_input(&fvk, spend, None)],
            vec![p2sh_output(&fvk, receive, None, None)],
        );
        let pczt = attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[spend], &[Some(receive)])
            .expect("the fixture's scripts are the ones the descriptor derives");

        let verified = verify_zip48(&pczt, &MAIN_NETWORK).expect("the fixture verifies");
        assert_eq!(verified.outputs(), &[Zip48Output::External]);
    }

    #[test]
    fn verify_refuses_an_output_claiming_change_it_does_not_pay() {
        let fvk = test_fvk();
        let spend = path(zip32::Scope::External, 0);
        let change = path(zip32::Scope::Internal, 0);
        let elsewhere = path(zip32::Scope::Internal, 1);

        let pczt = pczt_with(
            BranchId::Nu6,
            MAIN_NETWORK.coin_type(),
            vec![p2sh_input(&fvk, spend, None)],
            vec![p2sh_output(&fvk, change, Some(elsewhere), None)],
        );
        let pczt = attach_zip48_descriptor(pczt, &MAIN_NETWORK, &fvk, &[spend], &[None])
            .expect("the fixture's scripts are the ones the descriptor derives");

        assert!(matches!(
            verify_zip48(&pczt, &MAIN_NETWORK),
            Err(VerifyError::OutputNotDerived { index: 0 }),
        ));
    }

    /// A corrupt path on an output is an error rather than a payment, so that it cannot
    /// pass change off as one.
    #[test]
    fn verify_refuses_an_output_with_a_malformed_path() {
        let (_, mut pczt) = attached_fixture();
        pczt.transparent.outputs[1]
            .proprietary
            .insert(PROPRIETARY_PATH.to_string(), vec![0xff; PATH_ENCODING_LEN]);

        assert!(matches!(
            verify_zip48(&pczt, &MAIN_NETWORK),
            Err(VerifyError::OutputMalformedPath {
                index: 1,
                error: PathError::UnknownScope(0xff),
            }),
        ));
    }

    #[test]
    fn path_encoding_round_trips() {
        for scope in [zip32::Scope::External, zip32::Scope::Internal] {
            for index in [
                0,
                1,
                u32::from(u16::MAX),
                NonHardenedChildIndex::MAX.index(),
            ] {
                let path = path(scope, index);
                assert_eq!(Zip48Path::from_bytes(&path.to_bytes()), Ok(path));
            }
        }
    }

    #[test]
    fn path_decoding_refuses_malformed_values() {
        assert_eq!(
            Zip48Path::from_bytes(&[SCOPE_EXTERNAL; PATH_ENCODING_LEN - 1]),
            Err(PathError::WrongLength(PATH_ENCODING_LEN - 1)),
        );
        assert_eq!(
            Zip48Path::from_bytes(&[SCOPE_EXTERNAL; PATH_ENCODING_LEN + 1]),
            Err(PathError::WrongLength(PATH_ENCODING_LEN + 1)),
        );

        let unknown_scope = SCOPE_INTERNAL + 1;
        assert_eq!(
            Zip48Path::from_bytes(&[unknown_scope, 0, 0, 0, 0]),
            Err(PathError::UnknownScope(unknown_scope)),
        );

        let hardened = NonHardenedChildIndex::MAX.index() + 1;
        let mut bytes = [SCOPE_EXTERNAL; PATH_ENCODING_LEN];
        bytes[1..].copy_from_slice(&hardened.to_le_bytes());
        assert_eq!(
            Zip48Path::from_bytes(&bytes),
            Err(PathError::HardenedIndex(hardened)),
        );
    }

    /// The fields have to survive the hop between cosigners, which is a serialize, a
    /// parse, and a combine of the copies that come back.
    #[test]
    fn the_fields_survive_serialization_and_combining() {
        let (_, pczt) = attached_fixture();

        let bytes = pczt.clone().serialize().expect("the fixture serializes");
        let parsed = Pczt::parse(&bytes).expect("what we serialized parses");
        verify_zip48(&parsed, &MAIN_NETWORK).expect("the fields survive a round trip");

        let combined = Combiner::new(vec![pczt.clone(), pczt])
            .combine()
            .expect("two copies of one PCZT combine");
        verify_zip48(&combined, &MAIN_NETWORK).expect("the fields survive combining");
    }
}
