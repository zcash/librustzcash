//! Private wallet-to-signer ZIP 333 key exchange through global PCZT proprietary fields.
//!
//! This extension is not part of any PCZT version or a public interchange
//! specification. Its keys and byte values are an internal contract between
//! cooperating wallets and signers:
//! - `zcash.pq-keys.request.1` holds a u32 little-endian count followed by
//!   exactly that many 55-byte origins in strictly ascending byte order.
//! - Each origin is network (1 = Testnet, 2 = Regtest), fingerprint (32 bytes),
//!   then ZIP number, coin type,
//!   account, branch, and index (five little-endian u32s), then scheme and
//!   mode (one byte each).
//! - `zcash.pq-keys.response.1.` followed by the lowercase hex encoding of
//!   the 55 origin bytes holds exactly 40 bytes of Bonsai public key.
//!
//! Only ZIP 333 external Bonsai origins on Testnet/Regtest are accepted while
//! the derivation context is provisional. A wallet MUST authenticate the direct
//! signer-to-wallet channel carrying the answered PCZT before trusting any
//! returned key. These fields are not signed or MACed by this crate: anyone
//! able to modify the PCZT can substitute a well-formed answer. The accessor
//! checks encoding and request membership, **not signer identity**. Do not
//! accept answers through an unauthenticated Combiner or third-party relay.

use alloc::{collections::BTreeSet, vec::Vec};
use core::fmt;

#[cfg(feature = "signer")]
use alloc::string::String;

use transparent::bundle::pq::bonsai;
use zcash_protocol::consensus::NetworkType;

use crate::{Pczt, transparent::PqKeyOrigin};

const REQUEST: &str = "zcash.pq-keys.request.1";
const RESPONSE_PREFIX: &str = "zcash.pq-keys.response.1.";
const ORIGIN_BYTES: usize = 55;
const COUNT_BYTES: usize = 4;
const FINGERPRINT_BYTES: usize = 32;
const MAX_REQUESTED_KEYS: usize = 1024;
const RESPONSE_KEY_CHARS: usize = ORIGIN_BYTES * 2;
const ZIP333: u32 = 333;
const TESTNET_COIN_TYPE: u32 = 1;
const EXTERNAL_BRANCH: u32 = 0;
const BONSAI_SCHEME: u8 = 1;
const HARDENED: u32 = 1 << 31;

/// A network-specific ZIP 333 origin with its seed fingerprint.
///
/// The embedded PCZT origin's coin type alone cannot distinguish Testnet
/// from Regtest; the network here is part of the request and response identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestedPqKey {
    network: NetworkType,
    origin: PqKeyOrigin,
}

impl RequestedPqKey {
    /// Constructs a ZIP 333 external origin from the wallet's seed fingerprint,
    /// unhardened account and key index, and Bonsai key mode.
    ///
    /// Only Testnet and Regtest are accepted while the derivation context is
    /// provisional. The wallet remains responsible for its one-key window.
    pub fn zip333_external(
        network: NetworkType,
        seed_fingerprint: [u8; FINGERPRINT_BYTES],
        account: u32,
        index: u32,
        mode: bonsai::KeyMode,
    ) -> Result<Self, Error> {
        Self::new(
            network,
            PqKeyOrigin {
                seed_fingerprint,
                zip_number: ZIP333,
                coin_type: TESTNET_COIN_TYPE,
                account,
                branch: EXTERNAL_BRANCH,
                index,
                scheme: BONSAI_SCHEME,
                mode: mode.to_byte(),
            },
        )
    }

    /// Constructs an external ZIP 333 Bonsai origin on Testnet or Regtest.
    ///
    /// Mainnet, internal scope, and hardened indices are unavailable under
    /// the provisional ZIP 333 rules. The wallet enforces its one-key window
    /// relative to its independently retained settlement state.
    pub fn new(network: NetworkType, origin: PqKeyOrigin) -> Result<Self, Error> {
        let key = Self { network, origin };
        origin_bytes(&key)?;
        Ok(key)
    }

    /// Returns the network, distinct even when its coin type is shared.
    pub fn network(&self) -> NetworkType {
        self.network
    }

    /// Returns the seed fingerprint and registered derivation origin.
    pub fn origin(&self) -> &PqKeyOrigin {
        &self.origin
    }
}

/// Invalid private PQ key exchange data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An origin violates the currently supported ZIP 333 domain.
    InvalidOrigin,
    /// A request is truncated, unsorted, duplicated, or has a noncanonical length.
    MalformedRequest,
    /// A response key or its public-key bytes are malformed.
    MalformedResponse,
    /// A response names an origin that was not requested.
    UnrequestedResponse,
    /// The returned PCZT's request differs from the wallet's retained request.
    RequestMismatch,
    /// A different public key is already stored for this origin.
    ConflictingResponse,
    /// Too many origins to encode in the request count.
    TooManyOrigins,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidOrigin => "invalid ZIP 333 key origin",
            Self::MalformedRequest => "malformed PQ key request",
            Self::MalformedResponse => "malformed PQ key response",
            Self::UnrequestedResponse => "PQ key response was not requested",
            Self::RequestMismatch => "PQ key request differs from the retained request",
            Self::ConflictingResponse => "conflicting PQ public key response",
            Self::TooManyOrigins => "too many PQ key origins",
        })
    }
}

impl core::error::Error for Error {}

fn origin_bytes(key: &RequestedPqKey) -> Result<[u8; ORIGIN_BYTES], Error> {
    let origin = &key.origin;
    let network = match key.network {
        NetworkType::Test => 1,
        NetworkType::Regtest => 2,
        NetworkType::Main => return Err(Error::InvalidOrigin),
    };
    if origin.zip_number != ZIP333
        || origin.coin_type != TESTNET_COIN_TYPE
        || origin.branch != EXTERNAL_BRANCH
        || origin.account >= HARDENED
        || origin.index >= HARDENED
        || origin.scheme != BONSAI_SCHEME
        || origin.mode > 1
    {
        return Err(Error::InvalidOrigin);
    }
    let mut bytes = [0; ORIGIN_BYTES];
    bytes[0] = network;
    bytes[1..1 + FINGERPRINT_BYTES].copy_from_slice(&origin.seed_fingerprint);
    for (chunk, value) in bytes[1 + FINGERPRINT_BYTES..ORIGIN_BYTES - 2]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([
            origin.zip_number,
            origin.coin_type,
            origin.account,
            origin.branch,
            origin.index,
        ])
    {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    bytes[ORIGIN_BYTES - 2] = origin.scheme;
    bytes[ORIGIN_BYTES - 1] = origin.mode;
    Ok(bytes)
}

fn decode_origin(bytes: &[u8]) -> Result<RequestedPqKey, Error> {
    if bytes.len() != ORIGIN_BYTES {
        return Err(Error::InvalidOrigin);
    }
    let network = match bytes[0] {
        1 => NetworkType::Test,
        2 => NetworkType::Regtest,
        _ => return Err(Error::InvalidOrigin),
    };
    let field = |offset: usize| {
        u32::from_le_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .expect("fixed origin field"),
        )
    };
    let origin = PqKeyOrigin {
        seed_fingerprint: bytes[1..1 + FINGERPRINT_BYTES]
            .try_into()
            .expect("fixed fingerprint"),
        zip_number: field(33),
        coin_type: field(37),
        account: field(41),
        branch: field(45),
        index: field(49),
        scheme: bytes[53],
        mode: bytes[54],
    };
    RequestedPqKey::new(network, origin)
}

fn request(
    global: &crate::common::Global,
) -> Result<Vec<([u8; ORIGIN_BYTES], RequestedPqKey)>, Error> {
    let Some(value) = global.proprietary.get(REQUEST) else {
        return Ok(Vec::new());
    };
    if global.coin_type != TESTNET_COIN_TYPE {
        return Err(Error::InvalidOrigin);
    }
    let Some(count_bytes) = value.get(..COUNT_BYTES) else {
        return Err(Error::MalformedRequest);
    };
    let count = u32::from_le_bytes(count_bytes.try_into().expect("fixed count")) as usize;
    if count > MAX_REQUESTED_KEYS {
        return Err(Error::MalformedRequest);
    }
    if count
        .checked_mul(ORIGIN_BYTES)
        .and_then(|n| n.checked_add(COUNT_BYTES))
        != Some(value.len())
    {
        return Err(Error::MalformedRequest);
    }
    let mut result = Vec::with_capacity(count);
    for bytes in value[COUNT_BYTES..].as_chunks::<ORIGIN_BYTES>().0 {
        let origin = decode_origin(bytes).map_err(|_| Error::MalformedRequest)?;
        let encoded = origin_bytes(&origin).expect("decoded origin is valid");
        if result.last().is_some_and(|(last, _)| last >= &encoded) {
            return Err(Error::MalformedRequest);
        }
        result.push((encoded, origin));
    }
    Ok(result)
}

#[cfg(feature = "signer")]
fn response_key(bytes: &[u8; ORIGIN_BYTES]) -> String {
    use core::fmt::Write;
    let mut key = String::from(RESPONSE_PREFIX);
    for byte in bytes {
        write!(key, "{byte:02x}").expect("writing into a String cannot fail");
    }
    key
}

/// Returns the requested origins in their canonical order.
pub fn requested_keys(pczt: &Pczt) -> Result<Vec<RequestedPqKey>, Error> {
    Ok(request(&pczt.global)?
        .into_iter()
        .map(|(_, origin)| origin)
        .collect())
}

/// Returns answers for requested origins, omitting unanswered origins.
///
/// Rejects any malformed or unrequested response. This checks structure, not
/// authenticity: the caller MUST authenticate the direct signer-to-wallet
/// transport before using the public keys or deriving receivers from them.
pub fn answered_keys(pczt: &Pczt) -> Result<Vec<(RequestedPqKey, bonsai::PublicKey)>, Error> {
    let requested = request(&pczt.global)?;
    check_answers(&pczt.global, &requested)
}

fn check_answers(
    global: &crate::common::Global,
    requested: &[([u8; ORIGIN_BYTES], RequestedPqKey)],
) -> Result<Vec<(RequestedPqKey, bonsai::PublicKey)>, Error> {
    let mut answers = Vec::new();
    for (key, value) in &global.proprietary {
        let Some(suffix) = key.strip_prefix(RESPONSE_PREFIX) else {
            continue;
        };
        if suffix.len() != RESPONSE_KEY_CHARS
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(Error::MalformedResponse);
        }
        let mut bytes = [0; ORIGIN_BYTES];
        for (i, chunk) in suffix.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let digit = |b: u8| {
                if b.is_ascii_digit() {
                    b - b'0'
                } else {
                    b - b'a' + 10
                }
            };
            bytes[i] = (digit(chunk[0]) << 4) | digit(chunk[1]);
        }
        let origin = decode_origin(&bytes).map_err(|_| Error::MalformedResponse)?;
        if requested
            .binary_search_by_key(&bytes, |(bytes, _)| *bytes)
            .is_err()
        {
            return Err(Error::UnrequestedResponse);
        }
        let public_key =
            bonsai::PublicKey::from_bytes(value).map_err(|_| Error::MalformedResponse)?;
        answers.push((origin, public_key));
    }
    Ok(answers)
}

/// Reads answers after comparing the PCZT request with a wallet-retained copy.
///
/// The wallet MUST retain `expected` independently of the returned PCZT and
/// authenticate the direct signer-to-wallet channel. Matching the request
/// does not authenticate the answers or detect a substituted valid public key.
pub fn answered_keys_for(
    pczt: &Pczt,
    expected: &[RequestedPqKey],
) -> Result<Vec<(RequestedPqKey, bonsai::PublicKey)>, Error> {
    if requested_keys(pczt)? != expected {
        return Err(Error::RequestMismatch);
    }
    answered_keys(pczt)
}

pub(crate) fn add_requests(
    global: &mut crate::common::Global,
    origins: impl IntoIterator<Item = RequestedPqKey>,
) -> Result<(), Error> {
    if global.coin_type != TESTNET_COIN_TYPE {
        return Err(Error::InvalidOrigin);
    }
    let mut requested: BTreeSet<_> = request(global)?
        .into_iter()
        .map(|(bytes, _)| bytes)
        .collect();
    for origin in origins {
        requested.insert(origin_bytes(&origin)?);
        if requested.len() > MAX_REQUESTED_KEYS {
            return Err(Error::TooManyOrigins);
        }
    }
    let count = u32::try_from(requested.len()).map_err(|_| Error::TooManyOrigins)?;
    let mut value = Vec::with_capacity(COUNT_BYTES + requested.len() * ORIGIN_BYTES);
    value.extend_from_slice(&count.to_le_bytes());
    for bytes in requested {
        value.extend_from_slice(&bytes);
    }
    global.proprietary.insert(REQUEST.into(), value);
    Ok(())
}

/// A signer's decision for a requested origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The signer does not hold or will not disclose this key.
    Refused,
}

#[cfg(feature = "signer")]
pub(crate) fn answer_requests(
    global: &mut crate::common::Global,
    mut answer: impl FnMut(&RequestedPqKey) -> Result<bonsai::PublicKey, Refusal>,
) -> Result<(), Error> {
    let requested = request(global)?;
    // Reject malformed, ambiguous, or unrequested entries before invoking the callback.
    check_answers(global, &requested)?;
    let mut pending = Vec::new();
    for (bytes, origin) in requested {
        let field = response_key(&bytes);
        match answer(&origin) {
            Ok(key) => {
                if global
                    .proprietary
                    .get(&field)
                    .is_some_and(|old| old != key.as_bytes())
                {
                    return Err(Error::ConflictingResponse);
                }
                pending.push((field, Some(key)));
            }
            Err(Refusal::Refused) => pending.push((field, None)),
        }
    }
    for (field, key) in pending {
        match key {
            Some(key) => {
                global.proprietary.insert(field, key.as_bytes().to_vec());
            }
            None => {
                global.proprietary.remove(&field);
            }
        }
    }
    Ok(())
}

pub(crate) fn redact_request(global: &mut crate::common::Global) {
    global.proprietary.remove(REQUEST);
}

pub(crate) fn redact_responses(global: &mut crate::common::Global) {
    global
        .proprietary
        .retain(|key, _| !key.starts_with(RESPONSE_PREFIX));
}

#[cfg(all(test, feature = "signer"))]
mod tests {
    use alloc::vec;

    use transparent::bundle::pq::{
        Commitment,
        bonsai::{KeyMode, PublicKey},
    };
    #[cfg(feature = "unstable-pczt-v3")]
    use zcash_protocol::consensus::BlockHeight;
    use zcash_protocol::consensus::{BranchId, NetworkType};

    use super::{
        Error, Refusal, RequestedPqKey, answered_keys, answered_keys_for, origin_bytes, request,
        requested_keys, response_key,
    };
    use crate::{
        Pczt,
        roles::{
            combiner::Combiner, creator::Creator, redactor::Redactor, signer::Signer,
            updater::Updater,
        },
        transparent::PqKeyOrigin,
    };

    fn origin(network: NetworkType, index: u32) -> RequestedPqKey {
        RequestedPqKey::zip333_external(network, [9; 32], 0, index, KeyMode::Regular).unwrap()
    }

    fn pczt(branch: BranchId) -> Pczt {
        Creator::new(branch.into(), 100, 1, Some([0; 32]), Some([0; 32]))
            .unwrap()
            .build()
            .unwrap()
    }

    fn requested(pczt: Pczt, keys: impl IntoIterator<Item = RequestedPqKey>) -> Pczt {
        let mut updater = Updater::new(pczt).unwrap();
        updater.request_pq_keys(keys).unwrap();
        updater.finish()
    }

    fn signed(pczt: Pczt, key: PublicKey) -> Pczt {
        let mut signer = Signer::new(pczt).unwrap();
        signer.answer_pq_key_requests(|_| Ok(key)).unwrap();
        signer.finish()
    }

    #[test]
    fn requests_are_canonical_and_network_specific() {
        let test = origin(NetworkType::Test, 0);
        let regtest = origin(NetworkType::Regtest, 0);
        assert_ne!(origin_bytes(&test), origin_bytes(&regtest));
        let pczt = requested(
            pczt(BranchId::Nu5),
            [regtest.clone(), test.clone(), test.clone()],
        );
        assert_eq!(requested_keys(&pczt).unwrap(), vec![test, regtest]);
        assert_eq!(request(&pczt.global).unwrap().len(), 2);

        let mut invalid = origin(NetworkType::Test, 0).origin().clone();
        invalid.branch = 1;
        assert_eq!(
            RequestedPqKey::new(NetworkType::Test, invalid),
            Err(Error::InvalidOrigin)
        );
        assert_eq!(
            RequestedPqKey::new(
                NetworkType::Main,
                origin(NetworkType::Test, 0).origin().clone()
            ),
            Err(Error::InvalidOrigin)
        );
        assert!(
            RequestedPqKey::new(
                NetworkType::Test,
                PqKeyOrigin {
                    index: 1,
                    ..origin(NetworkType::Test, 0).origin().clone()
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn mainnet_without_a_request_has_no_pq_keys() {
        let mut mainnet =
            Creator::new(BranchId::Nu5.into(), 100, 133, Some([0; 32]), Some([0; 32]))
                .unwrap()
                .build()
                .unwrap();
        assert!(requested_keys(&mainnet).unwrap().is_empty());
        assert!(answered_keys(&mainnet).unwrap().is_empty());
        let mut signer = Signer::new(mainnet.clone()).unwrap();
        signer
            .answer_pq_key_requests(|_| panic!("no request reached signer callback"))
            .unwrap();
        assert!(answered_keys(&signer.finish()).unwrap().is_empty());

        mainnet
            .global
            .proprietary
            .insert(super::REQUEST.into(), 0u32.to_le_bytes().to_vec());
        assert_eq!(requested_keys(&mainnet), Err(Error::InvalidOrigin));
        let mut signer = Signer::new(mainnet).unwrap();
        assert_eq!(
            signer.answer_pq_key_requests(|_| panic!("mainnet request reached callback")),
            Err(Error::InvalidOrigin)
        );
    }

    #[test]
    fn signer_answers_partially_and_wallet_checks_retained_request() {
        let test = origin(NetworkType::Test, 0);
        let regtest = origin(NetworkType::Regtest, 0);
        let pczt = requested(pczt(BranchId::Nu5), [test.clone(), regtest.clone()]);
        let retained = requested_keys(&pczt).unwrap();
        let key = PublicKey::from_array([3; 40]);
        let mut signer = Signer::new(pczt).unwrap();
        signer
            .answer_pq_key_requests(|origin| {
                if origin.network() == NetworkType::Test {
                    Ok(key)
                } else {
                    Err(Refusal::Refused)
                }
            })
            .unwrap();
        let pczt = signer.finish();
        assert_eq!(
            answered_keys_for(&pczt, &retained).unwrap(),
            vec![(test, key)]
        );
        assert_eq!(
            answered_keys_for(&pczt, &[regtest]),
            Err(Error::RequestMismatch)
        );
        let receiver_commitment = Commitment::from_body(&key.single_key_body());
        assert_eq!(
            receiver_commitment.as_bytes(),
            Commitment::from_body(&answered_keys(&pczt).unwrap()[0].1.single_key_body()).as_bytes()
        );
        #[cfg(feature = "unstable-pczt-v3")]
        {
            let receiver = zcash_keys::keys::transparent::pq::pq_receiver(&key);
            assert_eq!(receiver.commitment(), receiver_commitment.as_bytes());
        }
    }

    #[test]
    fn malformed_and_unrequested_data_fail_before_callback() {
        let test = origin(NetworkType::Test, 0);
        let mut pczt = requested(pczt(BranchId::Nu5), [test.clone()]);
        let mut malformed = pczt.clone();
        malformed
            .global
            .proprietary
            .get_mut(super::REQUEST)
            .unwrap()
            .pop();
        assert_eq!(requested_keys(&malformed), Err(Error::MalformedRequest));
        let mut signer = Signer::new(malformed).unwrap();
        assert_eq!(
            signer.answer_pq_key_requests(|_| panic!("malformed input reached signer")),
            Err(Error::MalformedRequest)
        );

        let unknown = origin(NetworkType::Regtest, 0);
        pczt.global
            .proprietary
            .insert(response_key(&origin_bytes(&unknown).unwrap()), vec![2; 40]);
        assert_eq!(answered_keys(&pczt), Err(Error::UnrequestedResponse));
        let mut signer = Signer::new(pczt.clone()).unwrap();
        assert_eq!(
            signer.answer_pq_key_requests(|_| panic!("unrequested response reached signer")),
            Err(Error::UnrequestedResponse)
        );
        pczt.global.proprietary.clear();
        pczt.global.proprietary.insert(
            response_key(&origin_bytes(&test).unwrap()).to_uppercase(),
            vec![2; 40],
        );
        // A differently cased namespace is unrelated to the reserved extension.
        assert!(answered_keys(&pczt).unwrap().is_empty());
        pczt.global.proprietary.clear();
        pczt.global.proprietary.insert(
            alloc::format!("{}{}", super::RESPONSE_PREFIX, "aa"),
            vec![2; 40],
        );
        assert_eq!(answered_keys(&pczt), Err(Error::MalformedResponse));
    }

    #[test]
    fn invalid_serialized_origin_fails_before_callback() {
        let mut pczt = requested(pczt(BranchId::Nu5), [origin(NetworkType::Test, 0)]);
        let request = pczt.global.proprietary.get_mut(super::REQUEST).unwrap();
        // The key index begins at offset 49 within the origin.
        request[4 + 49..4 + 53].copy_from_slice(&super::HARDENED.to_le_bytes());
        assert_eq!(requested_keys(&pczt), Err(Error::MalformedRequest));
        let mut signer = Signer::new(pczt).unwrap();
        assert_eq!(
            signer.answer_pq_key_requests(|_| panic!("invalid origin reached callback")),
            Err(Error::MalformedRequest)
        );
    }

    #[test]
    fn duplicate_unsorted_and_oversized_requests_are_rejected() {
        let test = origin(NetworkType::Test, 0);
        let mut duplicate = requested(pczt(BranchId::Nu5), [test.clone()]);
        let encoded = origin_bytes(&test).unwrap();
        let request = duplicate
            .global
            .proprietary
            .get_mut(super::REQUEST)
            .unwrap();
        request[..4].copy_from_slice(&2u32.to_le_bytes());
        request.extend_from_slice(&encoded);
        assert_eq!(requested_keys(&duplicate), Err(Error::MalformedRequest));

        let mut unsorted = requested(pczt(BranchId::Nu5), [test, origin(NetworkType::Regtest, 0)]);
        let request = unsorted.global.proprietary.get_mut(super::REQUEST).unwrap();
        request[4..4 + super::ORIGIN_BYTES * 2].rotate_left(super::ORIGIN_BYTES);
        assert_eq!(requested_keys(&unsorted), Err(Error::MalformedRequest));
        let mut oversized = pczt(BranchId::Nu5);
        oversized
            .global
            .proprietary
            .insert(super::REQUEST.into(), u32::MAX.to_le_bytes().to_vec());
        assert_eq!(requested_keys(&oversized), Err(Error::MalformedRequest));
    }

    #[test]
    fn malformed_response_and_conflict_are_non_destructive() {
        let key = origin(NetworkType::Test, 0);
        let mut pczt = requested(pczt(BranchId::Nu5), [key.clone()]);
        let field = response_key(&origin_bytes(&key).unwrap());
        pczt.global.proprietary.insert(field.clone(), vec![1; 39]);
        assert_eq!(answered_keys(&pczt), Err(Error::MalformedResponse));
        let mut signer = Signer::new(pczt).unwrap();
        assert_eq!(
            signer.answer_pq_key_requests(|_| panic!("malformed response reached callback")),
            Err(Error::MalformedResponse)
        );
        let mut pczt = signer.finish();
        pczt.global.proprietary.insert(field.clone(), vec![1; 40]);
        let original = pczt.global.proprietary.clone();
        let mut signer = Signer::new(pczt).unwrap();
        assert_eq!(
            signer.answer_pq_key_requests(|_| Ok(PublicKey::from_array([2; 40]))),
            Err(Error::ConflictingResponse)
        );
        assert_eq!(signer.finish().global.proprietary, original);
    }

    #[test]
    fn well_formed_substitution_requires_channel_authentication() {
        let origin = origin(NetworkType::Test, 0);
        let pczt = signed(
            requested(pczt(BranchId::Nu5), [origin.clone()]),
            PublicKey::from_array([1; 40]),
        );
        let retained = requested_keys(&pczt).unwrap();
        let mut substituted = pczt.clone();
        substituted
            .global
            .proprietary
            .insert(response_key(&origin_bytes(&origin).unwrap()), vec![2; 40]);
        // Structural checks alone cannot authenticate a changed valid key.
        assert_eq!(
            answered_keys_for(&substituted, &retained).unwrap(),
            vec![(origin, PublicKey::from_array([2; 40]))]
        );
    }

    #[test]
    fn refusal_does_not_relay_a_preexisting_answer() {
        let pczt = signed(
            requested(pczt(BranchId::Nu5), [origin(NetworkType::Test, 0)]),
            PublicKey::from_array([8; 40]),
        );
        let mut signer = Signer::new(pczt).unwrap();
        signer
            .answer_pq_key_requests(|_| Err(Refusal::Refused))
            .unwrap();
        assert!(answered_keys(&signer.finish()).unwrap().is_empty());
    }

    #[test]
    fn combiner_merges_disjoint_answers_but_rejects_conflicts() {
        let base = requested(
            pczt(BranchId::Nu5),
            [
                origin(NetworkType::Test, 0),
                origin(NetworkType::Regtest, 0),
            ],
        );
        let mut first = Signer::new(base.clone()).unwrap();
        first
            .answer_pq_key_requests(|origin| match origin.network() {
                NetworkType::Test => Ok(PublicKey::from_array([1; 40])),
                _ => Err(Refusal::Refused),
            })
            .unwrap();
        let first = first.finish();
        let mut second = Signer::new(base.clone()).unwrap();
        second
            .answer_pq_key_requests(|origin| match origin.network() {
                NetworkType::Regtest => Ok(PublicKey::from_array([2; 40])),
                _ => Err(Refusal::Refused),
            })
            .unwrap();
        let combined = Combiner::new(vec![first.clone(), second.finish()])
            .combine()
            .unwrap();
        assert_eq!(answered_keys(&combined).unwrap().len(), 2);
        assert!(
            Combiner::new(vec![first, signed(base, PublicKey::from_array([3; 40]))])
                .combine()
                .is_err()
        );
    }

    #[test]
    fn redaction_and_version_roundtrips() {
        for branch in [BranchId::Nu5, BranchId::Nu6_3] {
            let pczt = signed(
                requested(pczt(branch), [origin(NetworkType::Test, 0)]),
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
            let mut redactor = Redactor::new(decoded).unwrap();
            redactor.redact_pq_key_responses();
            assert!(answered_keys(&redactor.finish()).unwrap().is_empty());
            let mut redactor = Redactor::new(pczt).unwrap();
            redactor.redact_pq_key_request();
            assert!(requested_keys(&redactor.finish()).unwrap().is_empty());
        }
    }

    #[cfg(feature = "unstable-pczt-v3")]
    #[test]
    fn v3_roundtrip_without_pq_transaction_data() {
        let pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(100), 1)
            .unwrap()
            .build()
            .unwrap();
        let pczt = signed(
            requested(pczt, [origin(NetworkType::Test, 0)]),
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
