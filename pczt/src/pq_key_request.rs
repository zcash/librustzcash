//! Private wallet-to-signer exchange of post-quantum public keys through global PCZT
//! proprietary fields.
//!
//! This extension is not part of any PCZT version or a public interchange
//! specification. Its keys and byte values are an internal contract between
//! cooperating wallets and signers:
//! - A request is one field for each requested origin. The name of the field is
//!   `zcash.pq-keys.request.1.` followed by the lowercase hex encoding of the
//!   origin bytes. The value of the field is empty.
//! - Each origin is the seed fingerprint (32 bytes), the ZIP number (a
//!   little-endian u32), the number of path elements (one byte), the path elements
//!   (little-endian u32s), then scheme and mode (one byte each). An origin with `n`
//!   path elements is `39 + 4n` bytes: 55 bytes for ZIP 333, and 59 bytes for
//!   ZIP 48.
//! - An answer is the field `zcash.pq-keys.response.1.` followed by the same hex
//!   encoding. Its value is exactly 40 bytes of Bonsai public key.
//!
//! The canonical order of origins is the order of their encoded bytes. The Combiner
//! merges two PCZTs that request different origins, and the result requests both.
//!
//! Only the origins of Bonsai keys in the external scope of a [`PqKeyTree`] are accepted.
//! The coin type of an origin is 133 (Mainnet) or 1 (Testnet and Regtest), and it must be
//! the coin type of the PCZT. `zcash_keys` specifies the ZIP number and the path of each
//! key tree:
//! - ZIP 333 external keys: ZIP number 333, path `[coin_type, account, 0, key_index]`.
//! - Keys of post-quantum threshold wallets of the draft Revision 1 of ZIP 48:
//!   ZIP number 48, path `[coin_type, account, 133273, 0, key_index]`.
//!
//! An encoder and a decoder refuse every other ZIP number and every other path.
//!
//! A wallet MUST authenticate the direct signer-to-wallet channel carrying the answered
//! PCZT before trusting any returned key. These fields are not signed or MACed by this
//! crate: anyone able to modify the PCZT can substitute a well-formed answer.
//! [`answered_keys_for`] checks the encoding of each answer, and that each answer names
//! an origin in the wallet's own copy of the request. It does **not** check which party
//! wrote an answer. Do not accept answers through an unauthenticated Combiner or
//! third-party relay.
//!
//! A signer answers only an origin whose seed fingerprint is the fingerprint of its own
//! seed. The Signer roles take that fingerprint, and they give the signer's callback only
//! the requested origins that name it. An origin that names another seed gets no answer.
//!
//! Each response field names its own origin, so the answers stay readable after
//! a Redactor removes the request.
//!
//! Only a Signer writes answers. With the `pq-key-request` feature, each Signer role
//! removes every answer that a PCZT holds when the role takes the PCZT, so the PCZT
//! that the role returns holds only its own answers. A signer that is built without
//! the feature returns the answers that it received. A wallet MUST therefore accept
//! answers only from a signer that it knows to be built with the feature. A wallet
//! that runs a Signer role of its own reads the answers first.

use alloc::{collections::BTreeSet, string::String, vec::Vec};
use core::fmt::{self, Write};

use transparent::{
    bundle::pq::{PqKeyIndex, Scheme, bonsai},
    pczt::{MAX_PQ_KEY_PATH_ELEMENTS, MIN_PQ_KEY_PATH_ELEMENTS},
};
use zcash_keys::keys::transparent::pq::{self, PqKeyTree};
use zcash_protocol::{
    consensus::NetworkType,
    constants::{mainnet, testnet},
};
use zip32::{AccountId, Scope, fingerprint::SeedFingerprint};

use crate::{Pczt, transparent::PqKeyOrigin};

/// The prefix of the name of a request field. The `1` is the version of the encoding.
const REQUEST_PREFIX: &str = "zcash.pq-keys.request.1.";
/// The prefix of the name of a response field. The `1` is the version of the encoding.
const RESPONSE_PREFIX: &str = "zcash.pq-keys.response.1.";
/// The size of a ZIP 32 seed fingerprint.
const FINGERPRINT_BYTES: usize = 32;
/// The size of the ZIP number in an encoded origin.
const ZIP_NUMBER_BYTES: usize = size_of::<u32>();
/// The size of the number of path elements in an encoded origin.
const PATH_LEN_BYTES: usize = 1;
/// The size of one path element in an encoded origin.
const PATH_ELEMENT_BYTES: usize = size_of::<u32>();
/// The size of the tag of an origin: the scheme byte and the mode byte.
const TAG_BYTES: usize = 2;
/// The size of an encoded origin without its path elements.
const ORIGIN_FIXED_BYTES: usize = FINGERPRINT_BYTES + ZIP_NUMBER_BYTES + PATH_LEN_BYTES + TAG_BYTES;
/// The most origins that one PCZT can request. The bound limits the work of a party
/// that reads a request.
const MAX_REQUESTED_KEYS: usize = 1024;

/// A key origin, with its seed fingerprint, that this extension supports: the origin of a
/// Bonsai key in the external scope of a [`PqKeyTree`], with the coin type of Mainnet or
/// the coin type of Testnet and Regtest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestedPqKey {
    origin: PqKeyOrigin,
}

impl RequestedPqKey {
    /// Constructs the origin of a key in the external scope of a key tree.
    ///
    /// For [`PqKeyTree::Zip333`], the wallet remains responsible for its one-key window.
    ///
    /// - Preconditions: none.
    /// - Inputs: `tree` is the key tree. `network` is the network of the key: its coin
    ///   type is the first path element of the origin. Testnet and Regtest share a coin
    ///   type, so they give the same origin. `seed_fingerprint` is the ZIP 32 fingerprint
    ///   of the seed that derives the key. `account` is the ZIP 32 account. `index` is the
    ///   key index. `mode` is the Bonsai key mode.
    /// - Outputs: the origin. Every combination of inputs gives a supported origin.
    /// - Side effects: none.
    pub fn external_key(
        tree: PqKeyTree,
        network: NetworkType,
        seed_fingerprint: SeedFingerprint,
        account: AccountId,
        index: PqKeyIndex,
        mode: bonsai::KeyMode,
    ) -> Self {
        let key_origin = match tree {
            PqKeyTree::Zip333 => pq::PqKeyOrigin::zip333(
                network,
                account,
                Scope::External,
                index,
                Scheme::BONSAI,
                mode,
            ),
            PqKeyTree::Zip48Threshold => {
                pq::PqKeyOrigin::zip48_threshold(network, account, index, Scheme::BONSAI, mode)
            }
        };
        Self {
            origin: PqKeyOrigin {
                seed_fingerprint: seed_fingerprint.to_bytes(),
                zip_number: u32::from(tree.zip_number()),
                path: key_origin.registered_path(),
                scheme: key_origin.scheme().to_byte(),
                mode: key_origin.mode().to_byte(),
            },
        }
    }

    /// Checks that this extension supports a key origin of a PCZT.
    ///
    /// - Preconditions: none.
    /// - Inputs: `origin` is a key origin in the form that a PCZT holds.
    /// - Outputs: the origin, or [`Error::InvalidOrigin`] unless all of these hold:
    ///   - the first path element is the coin type of Mainnet, or the coin type of
    ///     Testnet and Regtest;
    ///   - the ZIP number and the path are the registered path of a key of a
    ///     [`PqKeyTree`] on the network of that coin type, which
    ///     [`zcash_keys::keys::transparent::pq::PqKeyOrigin::from_registered_path`]
    ///     parses;
    ///   - the scope of the key is external;
    ///   - the scheme is Bonsai, and the mode is a Bonsai key mode.
    /// - Side effects: none.
    pub fn new(origin: PqKeyOrigin) -> Result<Self, Error> {
        let mode = bonsai::KeyMode::from_byte(origin.mode).ok_or(Error::InvalidOrigin)?;
        // Testnet and Regtest share a coin type, and so they share key origins.
        let network = match origin.path.first() {
            Some(&mainnet::COIN_TYPE) => NetworkType::Main,
            Some(&testnet::COIN_TYPE) => NetworkType::Test,
            _ => return Err(Error::InvalidOrigin),
        };
        let key_origin = pq::PqKeyOrigin::from_registered_path(
            network,
            origin.zip_number,
            &origin.path,
            Scheme::from_byte(origin.scheme),
            mode,
        )
        .map_err(|_| Error::InvalidOrigin)?;
        if key_origin.scope() == Scope::External && key_origin.scheme() == Scheme::BONSAI {
            Ok(Self { origin })
        } else {
            Err(Error::InvalidOrigin)
        }
    }

    /// Returns the seed fingerprint and registered derivation origin.
    pub fn origin(&self) -> &PqKeyOrigin {
        &self.origin
    }

    /// Returns `true` if the coin type of this origin is `coin_type`.
    fn has_coin_type(&self, coin_type: u32) -> bool {
        self.origin.path.first() == Some(&coin_type)
    }
}

/// Invalid private PQ key exchange data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An origin is not supported, or its coin type is not the coin type of the PCZT. A
    /// supported origin is the origin of a Bonsai key in the external scope of a
    /// [`PqKeyTree`], with the coin type of Mainnet or the coin type of Testnet and Regtest.
    InvalidOrigin,
    /// A request field has a malformed name, a value that is not empty, or an
    /// unsupported origin.
    MalformedRequest,
    /// A response key or its public-key bytes are malformed.
    MalformedResponse,
    /// A response names an origin that was not requested.
    UnrequestedResponse,
    /// A request names more origins than this module supports.
    TooManyOrigins,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidOrigin => "unsupported PQ key origin",
            Self::MalformedRequest => "malformed PQ key request",
            Self::MalformedResponse => "malformed PQ key response",
            Self::UnrequestedResponse => "PQ key response was not requested",
            Self::TooManyOrigins => "too many PQ key origins",
        })
    }
}

impl core::error::Error for Error {}

/// Returns the encoding of an origin.
fn origin_bytes(key: &RequestedPqKey) -> Vec<u8> {
    let origin = &key.origin;
    let path_len = u8::try_from(origin.path.len())
        .expect("`RequestedPqKey` holds only paths whose length fits in a byte");
    let mut bytes = Vec::with_capacity(ORIGIN_FIXED_BYTES + PATH_ELEMENT_BYTES * origin.path.len());
    bytes.extend_from_slice(&origin.seed_fingerprint);
    bytes.extend_from_slice(&origin.zip_number.to_le_bytes());
    bytes.push(path_len);
    for element in &origin.path {
        bytes.extend_from_slice(&element.to_le_bytes());
    }
    bytes.extend_from_slice(&[origin.scheme, origin.mode]);
    bytes
}

/// Removes the first `N` bytes of `input` and returns them. Returns
/// [`Error::InvalidOrigin`] if `input` holds fewer bytes.
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (taken, rest) = input.split_first_chunk().ok_or(Error::InvalidOrigin)?;
    *input = rest;
    Ok(*taken)
}

/// Decodes an origin, and returns [`Error::InvalidOrigin`] if the encoding is
/// malformed or this extension does not support the origin.
fn decode_origin(mut input: &[u8]) -> Result<RequestedPqKey, Error> {
    let seed_fingerprint = take::<FINGERPRINT_BYTES>(&mut input)?;
    let zip_number = u32::from_le_bytes(take::<ZIP_NUMBER_BYTES>(&mut input)?);
    let [path_len] = take::<PATH_LEN_BYTES>(&mut input)?;
    let path = (0..path_len)
        .map(|_| take::<PATH_ELEMENT_BYTES>(&mut input).map(u32::from_le_bytes))
        .collect::<Result<Vec<_>, _>>()?;
    let [scheme, mode] = take::<TAG_BYTES>(&mut input)?;
    if !input.is_empty() {
        return Err(Error::InvalidOrigin);
    }
    RequestedPqKey::new(PqKeyOrigin {
        seed_fingerprint,
        zip_number,
        path,
        scheme,
        mode,
    })
}

/// Returns the name of the field that has the given prefix and names the given
/// encoded origin: the prefix, then the lowercase hex encoding of the origin.
fn field_name(prefix: &str, origin: &[u8]) -> String {
    let mut name = String::with_capacity(prefix.len() + 2 * origin.len());
    name.push_str(prefix);
    for byte in origin {
        write!(name, "{byte:02x}").expect("writing into a String cannot fail");
    }
    name
}

/// Returns the length of the hex encoding of an origin that has `path_elements` path
/// elements.
const fn origin_hex_len(path_elements: usize) -> usize {
    2 * (ORIGIN_FIXED_BYTES + PATH_ELEMENT_BYTES * path_elements)
}

/// Decodes the part of a field name that follows its prefix. Returns `None` unless that
/// part is the lowercase hex encoding of a supported origin.
fn decode_field_suffix(suffix: &str) -> Option<(Vec<u8>, RequestedPqKey)> {
    // A key origin of a PCZT has from `MIN_PQ_KEY_PATH_ELEMENTS` to
    // `MAX_PQ_KEY_PATH_ELEMENTS` path elements, so the length of its encoding has bounds.
    // A suffix outside the bounds is refused before the function reads it or allocates
    // for it.
    let supported_len =
        origin_hex_len(MIN_PQ_KEY_PATH_ELEMENTS)..=origin_hex_len(MAX_PQ_KEY_PATH_ELEMENTS);
    if !supported_len.contains(&suffix.len()) {
        return None;
    }
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let digit = |b: u8| {
        if b.is_ascii_digit() {
            b - b'0'
        } else {
            b - b'a' + 10
        }
    };
    let (pairs, unpaired) = suffix.as_bytes().as_chunks();
    if !unpaired.is_empty() {
        return None;
    }
    let bytes = pairs
        .iter()
        .map(|[high, low]| (digit(*high) << 4) | digit(*low))
        .collect::<Vec<_>>();
    let origin = decode_origin(&bytes).ok()?;
    Some((bytes, origin))
}

/// Returns the origins that the PCZT requests, in canonical order, each with its
/// encoding.
fn request(global: &crate::common::Global) -> Result<Vec<(Vec<u8>, RequestedPqKey)>, Error> {
    let mut requested = Vec::new();
    for (name, value) in &global.proprietary {
        let Some(suffix) = name.strip_prefix(REQUEST_PREFIX) else {
            continue;
        };
        if !value.is_empty() {
            return Err(Error::MalformedRequest);
        }
        let (bytes, origin) = decode_field_suffix(suffix).ok_or(Error::MalformedRequest)?;
        if !origin.has_coin_type(global.coin_type) {
            return Err(Error::InvalidOrigin);
        }
        if requested.len() == MAX_REQUESTED_KEYS {
            return Err(Error::TooManyOrigins);
        }
        requested.push((bytes, origin));
    }
    Ok(requested)
}

/// Returns the origins that the PCZT requests.
///
/// - Preconditions: none.
/// - Inputs: `pczt` is a PCZT that can hold a request.
/// - Outputs: the requested origins in canonical order; none if the PCZT holds no
///   request. The errors are:
///   - [`Error::InvalidOrigin`] if the coin type of a requested origin is not the coin
///     type of the PCZT;
///   - [`Error::MalformedRequest`] if a request field is malformed;
///   - [`Error::TooManyOrigins`] if the PCZT requests more origins than this module
///     supports.
/// - Side effects: none.
pub fn requested_keys(pczt: &Pczt) -> Result<Vec<RequestedPqKey>, Error> {
    Ok(request(&pczt.global)?
        .into_iter()
        .map(|(_, origin)| origin)
        .collect())
}

/// Returns the answers that the PCZT holds.
///
/// This function checks structure only. A wallet reads the answers of its signer with
/// [`answered_keys_for`], which compares them with the request that the wallet retained.
///
/// - Preconditions: none.
/// - Inputs: `pczt` is a PCZT that can hold a request, answers, or both.
/// - Outputs: each answered origin with its public key, in canonical order. Unanswered
///   origins are omitted. The errors are:
///   - [`Error::InvalidOrigin`] if the coin type of a requested or answered origin is
///     not the coin type of the PCZT;
///   - [`Error::MalformedRequest`] or [`Error::TooManyOrigins`] if the PCZT holds a
///     request that [`requested_keys`] rejects;
///   - [`Error::MalformedResponse`] if an answer is malformed.
/// - Side effects: none.
pub fn answered_keys(pczt: &Pczt) -> Result<Vec<(RequestedPqKey, bonsai::PublicKey)>, Error> {
    // A request that the PCZT still holds must be well formed.
    request(&pczt.global)?;
    check_answers(&pczt.global, |_| true)
}

/// Decodes every answer that the PCZT holds, and fails on an answer whose encoded
/// origin `is_requested` rejects.
fn check_answers(
    global: &crate::common::Global,
    is_requested: impl Fn(&[u8]) -> bool,
) -> Result<Vec<(RequestedPqKey, bonsai::PublicKey)>, Error> {
    let mut answers = Vec::new();
    for (name, value) in &global.proprietary {
        let Some(suffix) = name.strip_prefix(RESPONSE_PREFIX) else {
            continue;
        };
        let (bytes, origin) = decode_field_suffix(suffix).ok_or(Error::MalformedResponse)?;
        if !origin.has_coin_type(global.coin_type) {
            return Err(Error::InvalidOrigin);
        }
        if !is_requested(&bytes) {
            return Err(Error::UnrequestedResponse);
        }
        let public_key =
            bonsai::PublicKey::from_bytes(value).map_err(|_| Error::MalformedResponse)?;
        answers.push((origin, public_key));
    }
    Ok(answers)
}

/// Returns the answers that the PCZT holds, after checking that the wallet requested
/// each answered origin.
///
/// This check does not authenticate the answers, and it does not detect a substituted
/// valid public key. The wallet MUST authenticate the direct signer-to-wallet channel.
///
/// - Preconditions: the wallet retained `expected` independently of `pczt`.
/// - Inputs: `pczt` is the PCZT that the signer returned. It can still hold the
///   request, or a Redactor can have removed it. `expected` holds the origins that the
///   wallet requested, in any order; a repeated origin has no effect.
/// - Outputs: each answered origin with its public key, in canonical order. Unanswered
///   origins are omitted. The errors are:
///   - [`Error::InvalidOrigin`] if the coin type of a requested or answered origin is
///     not the coin type of the PCZT;
///   - [`Error::MalformedRequest`] or [`Error::TooManyOrigins`] if the PCZT holds a
///     request that [`requested_keys`] rejects;
///   - [`Error::MalformedResponse`] if an answer is malformed;
///   - [`Error::UnrequestedResponse`] if an answer names an origin that is not in
///     `expected`.
/// - Side effects: none.
pub fn answered_keys_for(
    pczt: &Pczt,
    expected: &[RequestedPqKey],
) -> Result<Vec<(RequestedPqKey, bonsai::PublicKey)>, Error> {
    // A request that the PCZT still holds must be well formed.
    request(&pczt.global)?;
    let expected = expected.iter().map(origin_bytes).collect::<BTreeSet<_>>();
    check_answers(&pczt.global, |origin| expected.contains(origin))
}

pub(crate) fn add_requests(
    global: &mut crate::common::Global,
    origins: impl IntoIterator<Item = RequestedPqKey>,
) -> Result<(), Error> {
    let mut requested: BTreeSet<_> = request(global)?
        .into_iter()
        .map(|(bytes, _)| bytes)
        .collect();
    let mut added = Vec::new();
    for origin in origins {
        if !origin.has_coin_type(global.coin_type) {
            return Err(Error::InvalidOrigin);
        }
        let bytes = origin_bytes(&origin);
        if requested.insert(bytes.clone()) {
            if requested.len() > MAX_REQUESTED_KEYS {
                return Err(Error::TooManyOrigins);
            }
            added.push(bytes);
        }
    }
    for bytes in added {
        global
            .proprietary
            .insert(field_name(REQUEST_PREFIX, &bytes), Vec::new());
    }
    Ok(())
}

pub(crate) fn answer_requests(
    global: &mut crate::common::Global,
    seed_fingerprint: &SeedFingerprint,
    mut answer: impl FnMut(&RequestedPqKey) -> Option<bonsai::PublicKey>,
) -> Result<(), Error> {
    let requested = request(global)?;
    // An answer that the PCZT already holds did not come from this signer.
    redact_responses(global);
    let own_seed = seed_fingerprint.to_bytes();
    for (bytes, origin) in requested {
        // An origin that names another seed belongs to another signer. This signer must
        // not answer it: its key for that path is not a key of the seed that the origin
        // names.
        if origin.origin.seed_fingerprint != own_seed {
            continue;
        }
        if let Some(key) = answer(&origin) {
            global
                .proprietary
                .insert(field_name(RESPONSE_PREFIX, &bytes), key.as_bytes().to_vec());
        }
    }
    Ok(())
}

pub(crate) fn redact_request(global: &mut crate::common::Global) {
    global
        .proprietary
        .retain(|name, _| !name.starts_with(REQUEST_PREFIX));
}

pub(crate) fn redact_responses(global: &mut crate::common::Global) {
    global
        .proprietary
        .retain(|name, _| !name.starts_with(RESPONSE_PREFIX));
}

#[cfg(all(test, feature = "signer"))]
mod tests {
    use alloc::{format, string::String, vec, vec::Vec};

    use proptest::{collection, prelude::*, sample::select};
    use transparent::bundle::pq::{
        Commitment, PqKeyIndex,
        bonsai::{KeyMode, PublicKey},
    };
    use zcash_keys::keys::transparent::pq::PqKeyTree;
    use zcash_protocol::{
        consensus::{BranchId, NetworkType},
        constants::{mainnet, testnet},
    };
    use zip32::{AccountId, fingerprint::SeedFingerprint};

    use super::{
        Error, MAX_REQUESTED_KEYS, REQUEST_PREFIX, RESPONSE_PREFIX, RequestedPqKey, TAG_BYTES,
        answered_keys, answered_keys_for, field_name, origin_bytes, requested_keys,
    };
    use crate::{
        Pczt,
        roles::{
            combiner::Combiner, creator::Creator, low_level_signer::Signer as LowLevelSigner,
            redactor::Redactor, signer::Signer, updater::Updater,
        },
        transparent::PqKeyOrigin,
    };

    use zcash_protocol::consensus::BlockHeight;

    /// The first hardened ZIP 32 child number. An account and a key index are below it.
    const HARDENED: u32 = 1 << 31;

    /// The fingerprint of the seed of the signer in these tests. The origins of the tests
    /// name this seed, unless a test says otherwise.
    fn fingerprint() -> SeedFingerprint {
        SeedFingerprint::from_bytes([9; 32])
    }

    /// The origin of the Testnet ZIP 333 key at `index` of account 0. A lower index sorts
    /// first in the canonical order.
    fn origin(index: u32) -> RequestedPqKey {
        RequestedPqKey::external_key(
            PqKeyTree::Zip333,
            NetworkType::Test,
            SeedFingerprint::from_bytes([9; 32]),
            AccountId::ZERO,
            PqKeyIndex::from_u32(index).unwrap(),
            KeyMode::Regular,
        )
    }

    fn request_field(origin: &RequestedPqKey) -> String {
        field_name(REQUEST_PREFIX, &origin_bytes(origin))
    }

    fn response_field(origin: &RequestedPqKey) -> String {
        field_name(RESPONSE_PREFIX, &origin_bytes(origin))
    }

    fn pczt(branch: BranchId) -> Pczt {
        pczt_with_coin_type(branch, testnet::COIN_TYPE)
    }

    fn pczt_with_coin_type(branch: BranchId, coin_type: u32) -> Pczt {
        Creator::new(branch.into(), 100, coin_type, Some([0; 32]), Some([0; 32]))
            .unwrap()
            .build()
            .unwrap()
    }

    fn requested(pczt: Pczt, keys: impl IntoIterator<Item = RequestedPqKey>) -> Pczt {
        Updater::new(pczt)
            .unwrap()
            .request_pq_keys(keys)
            .unwrap()
            .finish()
    }

    fn signed(network: NetworkType, pczt: Pczt, key: PublicKey) -> Pczt {
        let mut signer = Signer::new(pczt, network).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |_| Some(key))
            .unwrap();
        signer.finish()
    }

    #[test]
    fn a_request_is_one_empty_field_per_origin_in_canonical_order() {
        let first = origin(0);
        let second = origin(1);
        assert!(origin_bytes(&first) < origin_bytes(&second));
        let pczt = requested(
            pczt(BranchId::Nu5),
            [second.clone(), first.clone(), first.clone()],
        );
        assert_eq!(
            requested_keys(&pczt).unwrap(),
            vec![first.clone(), second.clone()]
        );
        assert_eq!(pczt.global.proprietary.len(), 2);
        for origin in [&first, &second] {
            assert_eq!(
                pczt.global.proprietary.get(&request_field(origin)),
                Some(&vec![])
            );
        }

        // The constructor gives an origin that the check of a PCZT origin accepts.
        let valid = first.origin().clone();
        assert_eq!(RequestedPqKey::new(valid.clone()), Ok(first.clone()));
        // The path of a supported origin is `[coin_type, account, scope, key_index]`.
        for change in [
            (|origin: &mut PqKeyOrigin| origin.path[2] = 1) as fn(&mut PqKeyOrigin),
            |origin| origin.path[0] = 2,
            |origin| origin.path[3] = HARDENED,
            |origin| origin.path[1] = HARDENED,
            |origin| {
                origin.path.pop();
            },
            |origin| origin.path.push(0),
            |origin| origin.zip_number = 334,
            |origin| origin.zip_number = 48,
            |origin| origin.scheme = 2,
            |origin| origin.mode = 2,
        ] {
            let mut invalid = valid.clone();
            change(&mut invalid);
            assert_eq!(RequestedPqKey::new(invalid), Err(Error::InvalidOrigin));
        }
        let mut other_index = valid.clone();
        other_index.path[3] = 1;
        assert!(RequestedPqKey::new(other_index).is_ok());
        // The Mainnet coin type is accepted, and the Mainnet constructor gives it.
        let mut mainnet_origin = valid;
        mainnet_origin.path[0] = mainnet::COIN_TYPE;
        let mainnet_key = RequestedPqKey::external_key(
            PqKeyTree::Zip333,
            NetworkType::Main,
            SeedFingerprint::from_bytes([9; 32]),
            AccountId::ZERO,
            PqKeyIndex::from_u32(0).unwrap(),
            KeyMode::Regular,
        );
        assert_eq!(mainnet_key.origin(), &mainnet_origin);
        assert_eq!(RequestedPqKey::new(mainnet_origin), Ok(mainnet_key));
    }

    #[test]
    fn threshold_wallet_origins_are_requested_and_answered() {
        let threshold = RequestedPqKey::external_key(
            PqKeyTree::Zip48Threshold,
            NetworkType::Test,
            SeedFingerprint::from_bytes([9; 32]),
            AccountId::const_from_u32(2),
            PqKeyIndex::from_u32(4).unwrap(),
            KeyMode::Regular,
        );
        assert_eq!(threshold.origin().zip_number, 48);
        assert_eq!(threshold.origin().path, [1, 2, 133_273, 0, 4]);
        assert_eq!(
            RequestedPqKey::new(threshold.origin().clone()),
            Ok(threshold.clone())
        );
        // Other script types, change levels and path lengths of ZIP 48 are refused, and so
        // is every other ZIP number.
        for change in [
            (|origin: &mut PqKeyOrigin| origin.path[2] = 133_272) as fn(&mut PqKeyOrigin),
            |origin| origin.path[3] = 1,
            |origin| origin.path[0] = 2,
            |origin| origin.path[1] = HARDENED,
            |origin| origin.path[4] = HARDENED,
            |origin| {
                origin.path.pop();
            },
            |origin| origin.zip_number = 49,
            |origin| origin.zip_number = 333,
            |origin| origin.scheme = 2,
            |origin| origin.mode = 2,
        ] {
            let mut other = threshold.origin().clone();
            change(&mut other);
            assert_eq!(RequestedPqKey::new(other), Err(Error::InvalidOrigin));
        }
        // The Mainnet coin type is accepted, and the Mainnet constructor gives it.
        let mainnet_threshold = RequestedPqKey::external_key(
            PqKeyTree::Zip48Threshold,
            NetworkType::Main,
            SeedFingerprint::from_bytes([9; 32]),
            AccountId::const_from_u32(2),
            PqKeyIndex::from_u32(4).unwrap(),
            KeyMode::Regular,
        );
        assert_eq!(
            mainnet_threshold.origin().path,
            [mainnet::COIN_TYPE, 2, 133_273, 0, 4]
        );
        assert_eq!(
            RequestedPqKey::new(mainnet_threshold.origin().clone()),
            Ok(mainnet_threshold)
        );

        // The ZIP number 48 sorts before 333 in the canonical order.
        let external = origin(4);
        let pczt = requested(pczt(BranchId::Nu5), [external.clone(), threshold.clone()]);
        assert_eq!(
            requested_keys(&pczt).unwrap(),
            vec![threshold.clone(), external]
        );
        let key = PublicKey::from_array([4; 40]);
        let mut signer = Signer::new(pczt, NetworkType::Test).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |requested| {
                (*requested == threshold).then_some(key)
            })
            .unwrap();
        let pczt = signer.finish();
        assert_eq!(answered_keys(&pczt).unwrap(), vec![(threshold, key)]);
        let (_, serialized) = pczt.clone().serialize_with_version().unwrap();
        assert_eq!(
            answered_keys(&Pczt::parse(&serialized).unwrap()).unwrap(),
            answered_keys(&pczt).unwrap()
        );
    }

    /// Returns `true` if `origin` is one of the origins that the extension supports, as the
    /// module documentation lists them: Bonsai, the coin type 133 or 1, and either ZIP
    /// number 333 with the path `[coin_type, account, 0, key_index]`, or ZIP number 48 with
    /// the path `[coin_type, account, 133273, 0, key_index]`, where the account and the key
    /// index are below 2^31.
    fn is_supported(origin: &PqKeyOrigin) -> bool {
        let unhardened = |value: &u32| *value < HARDENED;
        let supported_path = match origin.zip_number {
            333 => matches!(
                origin.path.as_slice(),
                [133 | 1, account, 0, index] if unhardened(account) && unhardened(index)
            ),
            48 => matches!(
                origin.path.as_slice(),
                [133 | 1, account, 133_273, 0, index]
                    if unhardened(account) && unhardened(index)
            ),
            _ => false,
        };
        supported_path && origin.scheme == 1 && matches!(origin.mode, 0 | 1)
    }

    /// Origins whose fields take values near the boundaries of the supported origins.
    fn arb_boundary_origin() -> impl Strategy<Value = PqKeyOrigin> {
        let element = select(vec![
            0,
            1,
            2,
            132,
            133,
            134,
            133_272,
            133_273,
            133_274,
            HARDENED - 1,
            HARDENED,
            u32::MAX,
        ]);
        (
            select(vec![0u32, 47, 48, 49, 332, 333, 334, u32::MAX]),
            collection::vec(element, 0..=6),
            0u8..=2,
            0u8..=2,
        )
            .prop_map(|(zip_number, path, scheme, mode)| PqKeyOrigin {
                seed_fingerprint: [9; 32],
                zip_number,
                path,
                scheme,
                mode,
            })
    }

    /// Origins that the extension supports, with every network, account, key index and
    /// mode.
    fn arb_supported_origin() -> impl Strategy<Value = PqKeyOrigin> {
        (
            any::<bool>(),
            select(vec![
                NetworkType::Main,
                NetworkType::Test,
                NetworkType::Regtest,
            ]),
            0..HARDENED,
            0..HARDENED,
            select(vec![KeyMode::Regular, KeyMode::HighVolume]),
        )
            .prop_map(|(threshold, network, account, index, mode)| {
                RequestedPqKey::external_key(
                    if threshold {
                        PqKeyTree::Zip48Threshold
                    } else {
                        PqKeyTree::Zip333
                    },
                    network,
                    SeedFingerprint::from_bytes([9; 32]),
                    AccountId::try_from(account).unwrap(),
                    PqKeyIndex::from_u32(index).unwrap(),
                    mode,
                )
                .origin()
                .clone()
            })
    }

    proptest! {
        #[test]
        fn new_accepts_exactly_the_supported_origins(
            origin in prop_oneof![arb_boundary_origin(), arb_supported_origin()],
        ) {
            prop_assert_eq!(RequestedPqKey::new(origin.clone()).is_ok(), is_supported(&origin));
        }

        #[test]
        fn every_constructed_origin_is_supported(origin in arb_supported_origin()) {
            prop_assert!(is_supported(&origin));
            prop_assert_eq!(
                RequestedPqKey::new(origin.clone()).map(|key| key.origin().clone()),
                Ok(origin)
            );
        }
    }

    #[test]
    fn a_pczt_without_a_request_has_no_pq_keys() {
        let mainnet = pczt_with_coin_type(BranchId::Nu5, mainnet::COIN_TYPE);
        assert!(requested_keys(&mainnet).unwrap().is_empty());
        assert!(answered_keys(&mainnet).unwrap().is_empty());
        let mut signer = Signer::new(mainnet, NetworkType::Main).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |_| {
                panic!("no request reached signer callback")
            })
            .unwrap();
        assert!(answered_keys(&signer.finish()).unwrap().is_empty());
    }

    #[test]
    fn a_mainnet_pczt_requests_and_answers_mainnet_origins() {
        let mainnet_origin = RequestedPqKey::external_key(
            PqKeyTree::Zip333,
            NetworkType::Main,
            SeedFingerprint::from_bytes([9; 32]),
            AccountId::ZERO,
            PqKeyIndex::from_u32(0).unwrap(),
            KeyMode::Regular,
        );
        let pczt = requested(
            pczt_with_coin_type(BranchId::Nu5, mainnet::COIN_TYPE),
            [mainnet_origin.clone()],
        );
        let retained = requested_keys(&pczt).unwrap();
        assert_eq!(retained, vec![mainnet_origin.clone()]);
        let key = PublicKey::from_array([5; 40]);
        assert_eq!(
            answered_keys_for(&signed(NetworkType::Main, pczt, key), &retained).unwrap(),
            vec![(mainnet_origin, key)]
        );
    }

    #[test]
    fn an_origin_of_another_coin_type_than_the_pczt_is_refused() {
        // A Testnet origin in a Mainnet PCZT.
        let updater = Updater::new(pczt_with_coin_type(BranchId::Nu5, mainnet::COIN_TYPE))
            .unwrap()
            .request_pq_keys([origin(0)]);
        assert_eq!(updater.err(), Some(Error::InvalidOrigin));
        let mut mainnet = pczt_with_coin_type(BranchId::Nu5, mainnet::COIN_TYPE);
        mainnet
            .global
            .proprietary
            .insert(request_field(&origin(0)), vec![]);
        assert_eq!(requested_keys(&mainnet), Err(Error::InvalidOrigin));
        let mut signer = Signer::new(mainnet, NetworkType::Main).unwrap();
        assert_eq!(
            signer.answer_pq_key_requests(&fingerprint(), |_| panic!(
                "a refused request reached the callback"
            )),
            Err(Error::InvalidOrigin)
        );
        let mut answered = pczt_with_coin_type(BranchId::Nu5, mainnet::COIN_TYPE);
        answered
            .global
            .proprietary
            .insert(response_field(&origin(0)), vec![5; 40]);
        assert_eq!(answered_keys(&answered), Err(Error::InvalidOrigin));

        // A Mainnet origin in a Testnet PCZT.
        let mainnet_origin = RequestedPqKey::external_key(
            PqKeyTree::Zip48Threshold,
            NetworkType::Main,
            SeedFingerprint::from_bytes([9; 32]),
            AccountId::ZERO,
            PqKeyIndex::from_u32(0).unwrap(),
            KeyMode::Regular,
        );
        let updater = Updater::new(pczt(BranchId::Nu5))
            .unwrap()
            .request_pq_keys([mainnet_origin]);
        assert_eq!(updater.err(), Some(Error::InvalidOrigin));
    }

    #[test]
    fn signer_answers_partially_and_wallet_checks_retained_request() {
        let first = origin(0);
        let second = origin(1);
        let pczt = requested(pczt(BranchId::Nu5), [first.clone(), second.clone()]);
        let retained = requested_keys(&pczt).unwrap();
        let key = PublicKey::from_array([3; 40]);
        let mut signer = Signer::new(pczt, NetworkType::Test).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |origin| (*origin == first).then_some(key))
            .unwrap();
        let pczt = signer.finish();
        assert_eq!(
            answered_keys_for(&pczt, &retained).unwrap(),
            vec![(first, key)]
        );
        // The wallet did not request the answered origin.
        assert_eq!(
            answered_keys_for(&pczt, &[second]),
            Err(Error::UnrequestedResponse)
        );
        let receiver_commitment = Commitment::from_body(&key.single_key_body());
        assert_eq!(
            receiver_commitment.as_bytes(),
            Commitment::from_body(&answered_keys(&pczt).unwrap()[0].1.single_key_body()).as_bytes()
        );
        #[cfg(feature = "internal-tests")]
        {
            let receiver = zcash_keys::keys::transparent::pq::pq_receiver(&key);
            assert_eq!(receiver.commitment(), receiver_commitment.as_bytes());
        }
    }

    #[test]
    fn answers_stay_readable_after_the_request_is_redacted() {
        let first = origin(0);
        let second = origin(1);
        let key = PublicKey::from_array([5; 40]);
        let pczt = signed(
            NetworkType::Test,
            requested(pczt(BranchId::Nu5), [first.clone(), second.clone()]),
            key,
        );
        let redacted = Redactor::new(pczt)
            .unwrap()
            .redact_pq_key_request()
            .finish();
        assert!(requested_keys(&redacted).unwrap().is_empty());

        // Each response names its own origin.
        let answers = vec![(first.clone(), key), (second.clone(), key)];
        assert_eq!(answered_keys(&redacted).unwrap(), answers);
        // The wallet's own copy of the request can be in any order, with repeats.
        assert_eq!(
            answered_keys_for(&redacted, &[second.clone(), first.clone(), second]).unwrap(),
            answers
        );
        assert_eq!(
            answered_keys_for(&redacted, &[first]),
            Err(Error::UnrequestedResponse)
        );

        // The PCZT holds no request, so a Signer answers nothing. It still removes the
        // answers that it did not write.
        let mut signer = Signer::new(redacted, NetworkType::Test).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |_| {
                panic!("no request reached signer callback")
            })
            .unwrap();
        assert!(answered_keys(&signer.finish()).unwrap().is_empty());
    }

    #[test]
    fn malformed_requests_fail_and_unrequested_answers_are_removed() {
        let first = origin(0);
        let mut pczt = requested(pczt(BranchId::Nu5), [first.clone()]);

        // A request field with a value, and a request field whose name encodes no origin.
        let mut with_value = pczt.clone();
        with_value
            .global
            .proprietary
            .insert(request_field(&first), vec![0]);
        let mut without_origin = pczt.clone();
        without_origin
            .global
            .proprietary
            .insert(format!("{REQUEST_PREFIX}aa"), vec![]);
        for malformed in [with_value, without_origin] {
            assert_eq!(requested_keys(&malformed), Err(Error::MalformedRequest));
            assert_eq!(answered_keys(&malformed), Err(Error::MalformedRequest));
            let mut signer = Signer::new(malformed, NetworkType::Test).unwrap();
            assert_eq!(
                signer.answer_pq_key_requests(&fingerprint(), |_| panic!(
                    "malformed input reached signer"
                )),
                Err(Error::MalformedRequest)
            );
        }

        // An answer for an origin that the PCZT does not request.
        let unknown = origin(1);
        let stray_key = PublicKey::from_array([2; 40]);
        pczt.global
            .proprietary
            .insert(response_field(&unknown), stray_key.as_bytes().to_vec());
        assert_eq!(answered_keys(&pczt).unwrap(), vec![(unknown, stray_key)]);
        assert_eq!(
            answered_keys_for(&pczt, core::slice::from_ref(&first)),
            Err(Error::UnrequestedResponse)
        );
        // A Signer removes the answer that it did not write.
        let mut signer = Signer::new(pczt.clone(), NetworkType::Test).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |_| None)
            .unwrap();
        assert!(answered_keys(&signer.finish()).unwrap().is_empty());

        pczt.global.proprietary.clear();
        pczt.global
            .proprietary
            .insert(response_field(&first).to_uppercase(), vec![2; 40]);
        // A differently cased namespace is unrelated to the reserved extension.
        assert!(answered_keys(&pczt).unwrap().is_empty());
        pczt.global.proprietary.clear();
        pczt.global
            .proprietary
            .insert(format!("{RESPONSE_PREFIX}aa"), vec![2; 40]);
        assert_eq!(answered_keys(&pczt), Err(Error::MalformedResponse));
    }

    #[test]
    fn a_field_name_of_an_impossible_length_is_malformed() {
        let hex_len = |path_elements: usize| 2 * (39 + 4 * path_elements);
        // One hex digit pair more than the longest origin, one pair less than the
        // shortest origin, and a name that is far longer than every origin.
        for len in [hex_len(8) + 2, hex_len(2) - 2, 1 << 20] {
            let suffix = "0".repeat(len);
            assert_eq!(super::decode_field_suffix(&suffix), None);
            let mut pczt = pczt(BranchId::Nu5);
            pczt.global
                .proprietary
                .insert(format!("{REQUEST_PREFIX}{suffix}"), vec![]);
            assert_eq!(requested_keys(&pczt), Err(Error::MalformedRequest));
            pczt.global.proprietary.clear();
            pczt.global
                .proprietary
                .insert(format!("{RESPONSE_PREFIX}{suffix}"), vec![2; 40]);
            assert_eq!(answered_keys(&pczt), Err(Error::MalformedResponse));
        }
        // The lengths of the two supported origins are inside the bounds.
        let threshold = RequestedPqKey::external_key(
            PqKeyTree::Zip48Threshold,
            NetworkType::Test,
            SeedFingerprint::from_bytes([9; 32]),
            AccountId::ZERO,
            PqKeyIndex::from_u32(0).unwrap(),
            KeyMode::Regular,
        );
        for origin in [origin(0), threshold] {
            let suffix = &request_field(&origin)[REQUEST_PREFIX.len()..];
            assert!([hex_len(4), hex_len(5)].contains(&suffix.len()));
            assert_eq!(
                super::decode_field_suffix(suffix).map(|(_, decoded)| decoded),
                Some(origin)
            );
        }
    }

    #[test]
    fn a_signer_answers_only_the_origins_of_its_own_seed() {
        let own = origin(0);
        // The same key path in the wallet of another seed.
        let other_seed = RequestedPqKey::external_key(
            PqKeyTree::Zip333,
            NetworkType::Test,
            SeedFingerprint::from_bytes([8; 32]),
            AccountId::ZERO,
            PqKeyIndex::from_u32(0).unwrap(),
            KeyMode::Regular,
        );
        let key = PublicKey::from_array([2; 40]);
        let request = requested(pczt(BranchId::Nu5), [own.clone(), other_seed.clone()]);
        assert_eq!(requested_keys(&request).unwrap().len(), 2);

        // The callback gets the origin of the signer's seed, and no other origin.
        let mut seen = vec![];
        let mut signer = Signer::new(request.clone(), NetworkType::Test).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |origin| {
                seen.push(origin.clone());
                Some(key)
            })
            .unwrap();
        assert_eq!(seen.as_slice(), core::slice::from_ref(&own));
        // The origin of the other seed has no answer, and its request stays.
        let answered = signer.finish();
        assert_eq!(
            answered_keys_for(&answered, &[own.clone(), other_seed.clone()]).unwrap(),
            [(own.clone(), key)]
        );
        assert_eq!(requested_keys(&answered).unwrap().len(), 2);

        // The low-level Signer makes the same selection.
        let answered = LowLevelSigner::new(request.clone())
            .unwrap()
            .answer_pq_key_requests(&fingerprint(), |origin| {
                assert_eq!(*origin, own);
                Some(key)
            })
            .unwrap()
            .finish();
        assert_eq!(answered_keys(&answered).unwrap(), [(own, key)]);

        // A signer whose seed no origin names answers nothing.
        let mut signer = Signer::new(request, NetworkType::Test).unwrap();
        signer
            .answer_pq_key_requests(&SeedFingerprint::from_bytes([7; 32]), |_| {
                panic!("an origin of another seed reached the callback")
            })
            .unwrap();
        assert!(answered_keys(&signer.finish()).unwrap().is_empty());
    }

    #[test]
    fn unsupported_origin_in_a_request_fails_before_callback() {
        let mut bytes = origin_bytes(&origin(0));
        // The key index is the last path element, and the tag follows it.
        let index_offset = bytes.len() - TAG_BYTES - size_of::<u32>();
        bytes[index_offset..][..size_of::<u32>()].copy_from_slice(&HARDENED.to_le_bytes());
        let mut pczt = pczt(BranchId::Nu5);
        pczt.global
            .proprietary
            .insert(field_name(REQUEST_PREFIX, &bytes), vec![]);
        assert_eq!(requested_keys(&pczt), Err(Error::MalformedRequest));
        let mut signer = Signer::new(pczt, NetworkType::Test).unwrap();
        assert_eq!(
            signer.answer_pq_key_requests(&fingerprint(), |_| panic!(
                "invalid origin reached callback"
            )),
            Err(Error::MalformedRequest)
        );
    }

    #[test]
    fn too_many_requested_origins_are_rejected() {
        let origins = (0..=u32::try_from(MAX_REQUESTED_KEYS).unwrap())
            .map(origin)
            .collect::<Vec<_>>();
        let (last, most) = origins.split_last().unwrap();
        let full = requested(pczt(BranchId::Nu5), most.iter().cloned());
        assert_eq!(requested_keys(&full).unwrap().len(), MAX_REQUESTED_KEYS);

        // An origin that is already requested adds nothing.
        let again = requested(full.clone(), [most[0].clone()]);
        assert_eq!(again.global.proprietary, full.global.proprietary);
        // One more origin is refused.
        assert_eq!(
            Updater::new(full.clone())
                .unwrap()
                .request_pq_keys([last.clone()])
                .err(),
            Some(Error::TooManyOrigins)
        );

        // A PCZT that holds too many request fields is rejected.
        let mut oversized = full;
        oversized
            .global
            .proprietary
            .insert(request_field(last), vec![]);
        assert_eq!(requested_keys(&oversized), Err(Error::TooManyOrigins));
    }

    #[test]
    fn signer_replaces_the_answers_already_in_the_pczt() {
        let key = origin(0);
        let mut pczt = requested(pczt(BranchId::Nu5), [key.clone()]);
        let field = response_field(&key);

        // A malformed answer makes the accessors fail, and a Signer removes it.
        pczt.global.proprietary.insert(field.clone(), vec![1; 39]);
        assert_eq!(answered_keys(&pczt), Err(Error::MalformedResponse));
        let mut signer = Signer::new(pczt, NetworkType::Test).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |_| None)
            .unwrap();
        let mut pczt = signer.finish();
        assert!(answered_keys(&pczt).unwrap().is_empty());

        // A Signer's own answer replaces a different answer for the same origin.
        pczt.global.proprietary.insert(field, vec![1; 40]);
        let own = PublicKey::from_array([2; 40]);
        let mut signer = Signer::new(pczt, NetworkType::Test).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |_| Some(own))
            .unwrap();
        assert_eq!(answered_keys(&signer.finish()).unwrap(), vec![(key, own)]);
    }

    #[test]
    fn well_formed_substitution_requires_channel_authentication() {
        let origin = origin(0);
        let pczt = signed(
            NetworkType::Test,
            requested(pczt(BranchId::Nu5), [origin.clone()]),
            PublicKey::from_array([1; 40]),
        );
        let retained = requested_keys(&pczt).unwrap();
        let mut substituted = pczt.clone();
        substituted
            .global
            .proprietary
            .insert(response_field(&origin), vec![2; 40]);
        // Structural checks alone cannot authenticate a changed valid key.
        assert_eq!(
            answered_keys_for(&substituted, &retained).unwrap(),
            vec![(origin, PublicKey::from_array([2; 40]))]
        );
    }

    #[test]
    fn low_level_signer_answers_a_request() {
        let first = origin(0);
        let second = origin(1);
        let key = PublicKey::from_array([6; 40]);
        let pczt = requested(pczt(BranchId::Nu5), [first.clone(), second.clone()]);
        let answered = LowLevelSigner::new(pczt.clone())
            .unwrap()
            .answer_pq_key_requests(&fingerprint(), |origin| (*origin == second).then_some(key))
            .unwrap()
            .finish();
        assert_eq!(
            answered_keys_for(&answered, &[first, second.clone()]).unwrap(),
            vec![(second, key)]
        );

        // A malformed request is an error.
        let mut malformed = pczt;
        malformed
            .global
            .proprietary
            .insert(format!("{REQUEST_PREFIX}aa"), vec![]);
        assert_eq!(
            LowLevelSigner::new(malformed)
                .unwrap()
                .answer_pq_key_requests(&fingerprint(), |_| panic!(
                    "malformed input reached signer"
                ))
                .err(),
            Some(Error::MalformedRequest)
        );
    }

    #[test]
    fn a_signer_that_does_not_answer_returns_no_answers() {
        let pczt = signed(
            NetworkType::Test,
            requested(pczt(BranchId::Nu5), [origin(0)]),
            PublicKey::from_array([8; 40]),
        );
        assert_eq!(answered_keys(&pczt).unwrap().len(), 1);
        // Neither Signer role calls `answer_pq_key_requests` here.
        let from_signer = Signer::new(pczt.clone(), NetworkType::Test)
            .unwrap()
            .finish();
        assert!(answered_keys(&from_signer).unwrap().is_empty());
        let from_low_level_signer = LowLevelSigner::new(pczt).unwrap().finish();
        assert!(answered_keys(&from_low_level_signer).unwrap().is_empty());
    }

    #[test]
    fn signer_does_not_relay_an_answer_already_in_the_pczt() {
        let pczt = signed(
            NetworkType::Test,
            requested(pczt(BranchId::Nu5), [origin(0)]),
            PublicKey::from_array([8; 40]),
        );
        let mut signer = Signer::new(pczt, NetworkType::Test).unwrap();
        signer
            .answer_pq_key_requests(&fingerprint(), |_| None)
            .unwrap();
        assert!(answered_keys(&signer.finish()).unwrap().is_empty());
    }

    #[test]
    fn combiner_merges_requests_and_disjoint_answers_but_rejects_conflicts() {
        let first = origin(0);
        let second = origin(1);

        // Two copies that request different origins combine, and the result requests
        // both origins.
        let base = Combiner::new(vec![
            requested(pczt(BranchId::Nu5), [first.clone()]),
            requested(pczt(BranchId::Nu5), [second.clone()]),
        ])
        .combine()
        .unwrap();
        assert_eq!(
            requested_keys(&base).unwrap(),
            vec![first.clone(), second.clone()]
        );

        let mut first_signer = Signer::new(base.clone(), NetworkType::Test).unwrap();
        first_signer
            .answer_pq_key_requests(&fingerprint(), |origin| {
                (*origin == first).then_some(PublicKey::from_array([1; 40]))
            })
            .unwrap();
        let first_answer = first_signer.finish();
        let mut second_signer = Signer::new(base.clone(), NetworkType::Test).unwrap();
        second_signer
            .answer_pq_key_requests(&fingerprint(), |origin| {
                (*origin == second).then_some(PublicKey::from_array([2; 40]))
            })
            .unwrap();
        let combined = Combiner::new(vec![first_answer.clone(), second_signer.finish()])
            .combine()
            .unwrap();
        assert_eq!(answered_keys(&combined).unwrap().len(), 2);
        assert!(
            Combiner::new(vec![
                first_answer,
                signed(NetworkType::Test, base, PublicKey::from_array([3; 40]))
            ])
            .combine()
            .is_err()
        );
    }

    #[test]
    fn redaction_and_version_roundtrips() {
        for branch in [BranchId::Nu5, BranchId::Nu6_3] {
            let pczt = signed(
                NetworkType::Test,
                requested(pczt(branch), [origin(0)]),
                PublicKey::from_array([5; 40]),
            );
            let (version, serialized) = pczt.clone().serialize_with_version().unwrap();
            let decoded = Pczt::parse(&serialized).unwrap();
            assert_eq!(
                requested_keys(&decoded).unwrap(),
                requested_keys(&pczt).unwrap()
            );
            assert_eq!(
                answered_keys(&decoded).unwrap(),
                answered_keys(&pczt).unwrap()
            );
            match branch {
                BranchId::Nu5 => assert_eq!(version, crate::EncodingVersion::V1),
                BranchId::Nu6_3 => assert_eq!(version, crate::EncodingVersion::V2),
                _ => unreachable!(),
            }
            let without_answers = Redactor::new(decoded)
                .unwrap()
                .redact_pq_key_responses()
                .finish();
            assert!(answered_keys(&without_answers).unwrap().is_empty());
            let without_request = Redactor::new(pczt)
                .unwrap()
                .redact_pq_key_request()
                .finish();
            assert!(requested_keys(&without_request).unwrap().is_empty());
        }
    }

    #[test]
    fn v3_roundtrip_without_pq_transaction_data() {
        let pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(100), 1)
            .unwrap()
            .build()
            .unwrap();
        let pczt = signed(
            NetworkType::Test,
            requested(pczt, [origin(0)]),
            PublicKey::from_array([5; 40]),
        );
        let bytes = pczt.clone().serialize().unwrap();
        assert_eq!(
            requested_keys(&Pczt::parse(&bytes).unwrap()),
            requested_keys(&pczt)
        );
        assert_eq!(
            answered_keys(&Pczt::parse(&bytes).unwrap()),
            answered_keys(&pczt)
        );
    }
}
