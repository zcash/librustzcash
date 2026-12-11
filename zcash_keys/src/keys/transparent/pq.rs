//! Post-quantum transparent keys and receivers, as specified in [ZIP 333].
//!
//! The key indices, key origins, and receivers of post-quantum transparent keys are available
//! without the `pq-transparent` feature. That feature adds the derivation of keys from a
//! wallet seed and a signer for post-quantum transparent inputs.
//!
//! ZIP 333 is a draft. While its context string is provisional, no Mainnet key can be
//! derived ([ZIP 333], "Provisional constants").
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use transparent::bundle::pq::{
    Commitment, Scheme,
    bonsai::{KeyMode, PublicKey},
};
use zcash_address::unified::{PqP2shReceiver, PqScheme};
use zcash_protocol::consensus::NetworkType;
use zip32::{AccountId, DiversifierIndex, Scope};

use super::window::BoundedIndex;

#[cfg(feature = "pq-transparent")]
use {
    alloc::vec::Vec,
    core::fmt,
    secrecy::{ExposeSecret, SecretVec, zeroize::Zeroizing},
    transparent::{
        builder::{PqSigner, PqSigningOutcome, PqSigningRequest},
        bundle::pq::bonsai::{PUBLIC_SEED_BYTES, SECRET_BYTES, SigningKey, SigningSecret},
    },
    zcash_protocol::consensus::NetworkConstants,
    zip32::{
        ChildIndex,
        registered::{DerivationError, PathElement, cryptovalue_from_subpath},
    },
};

/// The context string of the ZIP 333 key tree. It is provisional in ZIP 333.
#[cfg(feature = "pq-transparent")]
const CONTEXT_STRING: &[u8] = b"Zcash PQ transparent keys";
/// The number of the ZIP that defines the key tree.
#[cfg(feature = "pq-transparent")]
const ZIP_NUMBER: u16 = 333;
/// The size of the cryptovalue that ZIP 32 registered key derivation gives.
#[cfg(feature = "pq-transparent")]
const CRYPTOVALUE_BYTES: usize = 64;
/// The shortest wallet seed that ZIP 32 allows.
#[cfg(feature = "pq-transparent")]
pub const MIN_SEED_BYTES: usize = 32;
/// The longest wallet seed that ZIP 32 allows.
#[cfg(feature = "pq-transparent")]
pub const MAX_SEED_BYTES: usize = 252;
/// The child index, before hardening, of the external scope in the ZIP 333 key tree.
#[cfg(feature = "pq-transparent")]
const EXTERNAL_SCOPE_INDEX: u32 = 0;
/// The child index, before hardening, of the internal scope in the ZIP 333 key tree.
#[cfg(feature = "pq-transparent")]
const INTERNAL_SCOPE_INDEX: u32 = 1;
/// The number of key indices in a scope: 2<sup>31</sup>, the number of hardened child
/// indices in ZIP 32.
const KEY_INDEX_COUNT: u32 = 1 << 31;

// The secret `K` and the public seed `S` are a prefix of the cryptovalue.
#[cfg(feature = "pq-transparent")]
const _: () = assert!(SECRET_BYTES + PUBLIC_SEED_BYTES <= CRYPTOVALUE_BYTES);

/// Returns the child index, before hardening, of `scope` in the key tree of [ZIP 333].
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
#[cfg(feature = "pq-transparent")]
const fn scope_index(scope: Scope) -> u32 {
    match scope {
        Scope::External => EXTERNAL_SCOPE_INDEX,
        Scope::Internal => INTERNAL_SCOPE_INDEX,
    }
}

/// The index of a post-quantum transparent key within its scope, as specified in
/// [ZIP 333]: below 2<sup>31</sup>. ZIP 333 derives the key at the hardened child of
/// this index, so it is a different quantity from a BIP 44 address index.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqKeyIndex(u32);

impl PqKeyIndex {
    /// The first key index.
    pub const ZERO: Self = Self(0);

    /// The last key index, 2<sup>31</sup> - 1.
    pub const MAX: Self = Self(KEY_INDEX_COUNT - 1);

    /// Returns the key index `index`, or `None` if it is 2<sup>31</sup> or more.
    pub const fn from_u32(index: u32) -> Option<Self> {
        if index < KEY_INDEX_COUNT {
            Some(Self(index))
        } else {
            None
        }
    }

    /// Returns the index as an integer.
    pub const fn to_u32(self) -> u32 {
        self.0
    }
}

impl BoundedIndex for PqKeyIndex {
    const MAX: Self = PqKeyIndex::MAX;

    fn from_index(i: u32) -> Option<Self> {
        PqKeyIndex::from_u32(i)
    }

    fn index(self) -> u32 {
        self.to_u32()
    }
}

/// The Unified Address at diversifier index `j` holds the receiver of the external key with
/// key index `j`, as specified in [ZIP 333].
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
impl From<PqKeyIndex> for DiversifierIndex {
    fn from(index: PqKeyIndex) -> Self {
        DiversifierIndex::from(index.to_u32())
    }
}

/// The origin of a post-quantum transparent key in the key tree of [ZIP 333].
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqKeyOrigin {
    network: NetworkType,
    account: AccountId,
    scope: Scope,
    index: PqKeyIndex,
    scheme: Scheme,
    mode: KeyMode,
}

impl PqKeyOrigin {
    /// Constructs a key origin from its fields.
    ///
    /// [ZIP 333] requires a wallet to use one mode for all keys of an account –
    /// [`KeyMode::default`], the regular mode, unless its user chooses the high-volume
    /// mode – and to record that mode. This type does not enforce it.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
    pub fn new(
        network: NetworkType,
        account: AccountId,
        scope: Scope,
        index: PqKeyIndex,
        scheme: Scheme,
        mode: KeyMode,
    ) -> Self {
        Self {
            network,
            account,
            scope,
            index,
            scheme,
            mode,
        }
    }

    /// Returns the network.
    pub fn network(&self) -> NetworkType {
        self.network
    }

    /// Returns the ZIP 32 account.
    pub fn account(&self) -> AccountId {
        self.account
    }

    /// Returns the scope.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// Returns the key index.
    pub fn index(&self) -> PqKeyIndex {
        self.index
    }

    /// Returns the signature scheme.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// Returns the key mode.
    pub fn mode(&self) -> KeyMode {
        self.mode
    }
}

/// An error deriving a post-quantum transparent key: a case in which [ZIP 333] requires a
/// signer to refuse.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-derivation
#[cfg(feature = "pq-transparent")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqDerivationError {
    /// The seed is not a ZIP 32 wallet seed: it is shorter than [`MIN_SEED_BYTES`] or
    /// longer than [`MAX_SEED_BYTES`].
    InvalidSeed,
    /// ZIP 333 defines no key for this signature scheme.
    UnsupportedScheme(Scheme),
    /// No Mainnet key may be derived while ZIP 333's context string is provisional.
    ProvisionalMainnet,
    /// No key of the internal scope may be derived under ZIP 333's initial restrictions.
    InternalScope,
}

#[cfg(feature = "pq-transparent")]
impl fmt::Display for PqDerivationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSeed => f.write_str("the seed is not a ZIP 32 wallet seed"),
            Self::UnsupportedScheme(scheme) => {
                write!(f, "ZIP 333 defines no key for scheme {}", scheme.to_byte())
            }
            Self::ProvisionalMainnet => {
                f.write_str("Mainnet keys cannot be derived while ZIP 333 is provisional")
            }
            Self::InternalScope => {
                f.write_str("internal-scope keys cannot be derived under ZIP 333's restrictions")
            }
        }
    }
}

#[cfg(feature = "pq-transparent")]
impl core::error::Error for PqDerivationError {}

/// Derives the Bonsai signing key of `origin` from `seed`, as specified in [ZIP 333].
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-derivation
#[cfg(feature = "pq-transparent")]
fn derive_signing_key(seed: &[u8], origin: &PqKeyOrigin) -> Result<SigningKey, PqDerivationError> {
    if origin.network == NetworkType::Main {
        Err(PqDerivationError::ProvisionalMainnet)
    } else if origin.scope != Scope::External {
        Err(PqDerivationError::InternalScope)
    } else if origin.scheme != Scheme::BONSAI {
        Err(PqDerivationError::UnsupportedScheme(origin.scheme))
    } else {
        let tag = [origin.scheme.to_byte(), origin.mode.to_byte()];
        let cryptovalue: Zeroizing<[u8; CRYPTOVALUE_BYTES]> = Zeroizing::new(
            cryptovalue_from_subpath(
                CONTEXT_STRING,
                seed,
                ZIP_NUMBER,
                &[
                    PathElement::new(ChildIndex::hardened(origin.network.coin_type()), &[]),
                    PathElement::new(ChildIndex::hardened(u32::from(origin.account)), &[]),
                    PathElement::new(ChildIndex::hardened(scope_index(origin.scope)), &[]),
                    PathElement::new(ChildIndex::hardened(origin.index.to_u32()), &tag),
                ],
            )
            .map_err(|e| match e {
                DerivationError::SeedInvalid => PqDerivationError::InvalidSeed,
                // The context string is a valid constant, and the subpath is not empty.
                DerivationError::ContextStringInvalid | DerivationError::SubpathEmpty => {
                    unreachable!("the context string and the subpath are valid")
                }
            })?,
        );
        // `K` is the first `SECRET_BYTES` bytes of the cryptovalue and `S` the next
        // `PUBLIC_SEED_BYTES`; the rest is discarded.
        let (secret, rest) = cryptovalue
            .split_first_chunk::<SECRET_BYTES>()
            .expect("the cryptovalue has at least `SECRET_BYTES + PUBLIC_SEED_BYTES` bytes");
        let (public_seed, _) = rest
            .split_first_chunk::<PUBLIC_SEED_BYTES>()
            .expect("the cryptovalue has at least `SECRET_BYTES + PUBLIC_SEED_BYTES` bytes");
        let secret = SigningSecret::from_bytes(*secret);
        Ok(SigningKey::from_seed(origin.mode, &secret, public_seed))
    }
}

/// Returns the post-quantum P2SH receiver of `public_key`, as specified in [ZIP 333]: the
/// Bonsai scheme and the format 0 commitment to the key's single-key body.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#receiver-derivation
pub fn pq_receiver(public_key: &PublicKey) -> PqP2shReceiver {
    PqP2shReceiver::from_parts(
        PqScheme::BONSAI,
        *Commitment::from_body(&public_key.single_key_body()).as_bytes(),
    )
}

/// An error of a [`SeedPqSigner`].
#[cfg(feature = "pq-transparent")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqSignError {
    /// The key of a registered origin could not be derived.
    Derivation(PqDerivationError),
    /// The key derived for a registered origin does not have the public key registered
    /// with it.
    KeyMismatch,
}

#[cfg(feature = "pq-transparent")]
impl fmt::Display for PqSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Derivation(e) => write!(f, "cannot derive the PQ key: {e}"),
            Self::KeyMismatch => {
                f.write_str("the derived PQ key does not match its registered public key")
            }
        }
    }
}

#[cfg(feature = "pq-transparent")]
impl core::error::Error for PqSignError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Derivation(e) => Some(e),
            Self::KeyMismatch => None,
        }
    }
}

/// A [`PqSigner`] that holds a wallet seed and derives post-quantum transparent keys
/// under [ZIP 333].
///
/// The signer signs for the public keys registered with [`Self::register`]. In each
/// [`PqSigner::sign`] call, it derives each key that the requests name once, and erases
/// every derived key before it returns. Its [`Debug`] output shows only how many keys are
/// registered.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
#[cfg(feature = "pq-transparent")]
pub struct SeedPqSigner {
    seed: SecretVec<u8>,
    keys: Vec<(PublicKey, PqKeyOrigin)>,
}

#[cfg(feature = "pq-transparent")]
impl SeedPqSigner {
    /// Constructs a signer for `seed`, with no keys registered.
    ///
    /// # Errors
    ///
    /// Returns [`PqDerivationError::InvalidSeed`] if `seed` is not a ZIP 32 wallet seed.
    pub fn new(seed: SecretVec<u8>) -> Result<Self, PqDerivationError> {
        if (MIN_SEED_BYTES..=MAX_SEED_BYTES).contains(&seed.expose_secret().len()) {
            Ok(Self {
                seed,
                keys: Vec::new(),
            })
        } else {
            Err(PqDerivationError::InvalidSeed)
        }
    }

    /// Derives the key of `origin`, and returns its public key.
    ///
    /// # Errors
    ///
    /// Returns a [`PqDerivationError`] in each case in which ZIP 333 requires a signer to
    /// refuse to derive the key.
    pub fn public_key(&self, origin: &PqKeyOrigin) -> Result<PublicKey, PqDerivationError> {
        derive_signing_key(self.seed.expose_secret(), origin).map(|key| key.public_key())
    }

    /// Registers `public_key` as the public key of the key of `origin`, replacing any
    /// origin registered for it before.
    ///
    /// The signer checks the pair when it signs, and refuses a pair whose derived key does
    /// not have `public_key`.
    pub fn register(&mut self, origin: PqKeyOrigin, public_key: PublicKey) {
        self.keys
            .retain(|(registered, _)| *registered != public_key);
        self.keys.push((public_key, origin));
    }
}

#[cfg(feature = "pq-transparent")]
impl fmt::Debug for SeedPqSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedPqSigner")
            .field("registered_keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// Derives the key of each origin in `registered`, once for each distinct public key.
///
/// Inputs: `registered` holds pairs of a public key and the origin registered for it. A
/// pair can occur more than once.
///
/// Outputs: the derived keys, in the order in which their public keys first occur in
/// `registered`.
///
/// # Errors
///
/// - [`PqSignError::Derivation`] if the key of an origin cannot be derived.
/// - [`PqSignError::KeyMismatch`] if the key derived for an origin does not have the
///   public key registered with it.
#[cfg(feature = "pq-transparent")]
fn derive_distinct_keys(
    seed: &[u8],
    registered: &[&(PublicKey, PqKeyOrigin)],
) -> Result<Vec<SigningKey>, PqSignError> {
    registered.iter().try_fold(
        Vec::new(),
        |mut keys: Vec<SigningKey>, (public_key, origin)| {
            if keys.iter().all(|key| key.public_key() != *public_key) {
                let key = derive_signing_key(seed, origin).map_err(PqSignError::Derivation)?;
                if key.public_key() == *public_key {
                    keys.push(key);
                } else {
                    return Err(PqSignError::KeyMismatch);
                }
            }
            Ok(keys)
        },
    )
}

#[cfg(feature = "pq-transparent")]
impl PqSigner for SeedPqSigner {
    type Error = PqSignError;

    /// Signs each request with the key registered for its public key.
    ///
    /// Outputs:
    /// - `Ok(PqSigningOutcome::Signed(signatures))`: one signature for each request, in the
    ///   order of the requests.
    /// - `Ok(PqSigningOutcome::MissingKey(i))`: no origin is registered for the public key
    ///   of `requests[i]`. The signer derived no key and made no signature.
    ///
    /// # Errors
    ///
    /// The signer makes no signature in either case:
    /// - [`PqSignError::Derivation`] if the key of a registered origin cannot be derived.
    /// - [`PqSignError::KeyMismatch`] if the key derived for a registered origin does not
    ///   have the public key registered with it.
    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, PqSignError> {
        let registered = requests
            .iter()
            .enumerate()
            .map(|(position, request)| {
                self.keys
                    .iter()
                    .find(|(public_key, _)| public_key == request.public_key())
                    .ok_or(position)
            })
            .collect::<Result<Vec<_>, _>>();
        match registered {
            Err(position) => Ok(PqSigningOutcome::MissingKey(position)),
            Ok(registered) => {
                let keys = derive_distinct_keys(self.seed.expose_secret(), &registered)?;
                Ok(PqSigningOutcome::Signed(
                    requests
                        .iter()
                        .map(|request| {
                            keys.iter()
                                .find(|key| key.public_key() == *request.public_key())
                                .expect("the signer derived the key of every request")
                                .sign(request.signature_digest())
                        })
                        .collect(),
                ))
            }
        }
    }
}

/// Proptest strategies for the types of this module.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::*;

    use super::PqKeyIndex;

    /// Returns a strategy that generates a [`PqKeyIndex`] below `bound`.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `bound`: the exclusive upper bound of the generated index, clipped to the key index
    ///   space. A `bound` of 0 acts as 1.
    ///
    /// Outputs: the strategy.
    ///
    /// Side effects: None.
    pub fn arb_pq_key_index(bound: u32) -> impl Strategy<Value = PqKeyIndex> {
        let bound = bound.clamp(1, PqKeyIndex::MAX.to_u32().saturating_add(1));
        (0..bound).prop_map(PqKeyIndex)
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use core::num::NonZeroU32;

    use proptest::{collection::btree_set, prelude::*};
    use transparent::bundle::pq::{Scheme, bonsai::PublicKey};
    use zip32::DiversifierIndex;

    use super::{PqKeyIndex, pq_receiver, testing::arb_pq_key_index};
    use crate::keys::transparent::{
        NonHardenedChildIndex,
        window::{Window, testing::check_bounded_index_laws},
    };

    /// The number of positions from which the tests draw a set of positions; small, so that
    /// windows overlap often.
    const POSITION_BOUND: u32 = 64;

    /// The largest small window size that the tests generate.
    const MAX_WINDOW_SIZE: u32 = 12;

    /// The first of the `POSITION_BOUND` positions at the end of the key index space.
    const END_POSITIONS_START: u32 = PqKeyIndex::MAX.to_u32() - (POSITION_BOUND - 1);

    /// Returns a strategy that generates a set of positions either at the start or at the end
    /// of the key index space.
    fn arb_positions() -> impl Strategy<Value = BTreeSet<u32>> {
        prop_oneof![
            btree_set(0..POSITION_BOUND, 0..24),
            btree_set(END_POSITIONS_START..=PqKeyIndex::MAX.to_u32(), 0..24),
        ]
    }

    /// Returns a strategy that generates a window size: either small, or large enough that a
    /// window starting near the start of the key index space reaches its end.
    fn arb_window_size() -> impl Strategy<Value = NonZeroU32> {
        prop_oneof![1..=MAX_WINDOW_SIZE, END_POSITIONS_START..=u32::MAX]
            .prop_map(|size| NonZeroU32::new(size).expect("each generated size is at least 1"))
    }

    #[test]
    fn receiver_of_the_zip_273_worked_example() {
        let public_key = PublicKey::from_bytes(
            &hex::decode(
                "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
            )
            .unwrap(),
        )
        .unwrap();
        let receiver = pq_receiver(&public_key);
        assert_eq!(receiver.scheme().to_u8(), Scheme::BONSAI.to_byte());
        assert_eq!(
            hex::encode(receiver.commitment()),
            "40ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303"
        );
    }

    #[test]
    fn key_indices_have_their_zip_333_range() {
        // ZIP 32 has 2^31 hardened child indices.
        const HARDENED_INDEX_COUNT: u32 = 1 << 31;
        assert_eq!(
            PqKeyIndex::from_u32(HARDENED_INDEX_COUNT - 1).map(PqKeyIndex::to_u32),
            Some(HARDENED_INDEX_COUNT - 1)
        );
        assert_eq!(PqKeyIndex::from_u32(HARDENED_INDEX_COUNT), None);
    }

    #[test]
    fn max_key_index_is_the_last_hardened_index() {
        // ZIP 32 has 2^31 hardened child indices.
        const HARDENED_INDEX_COUNT: u32 = 1 << 31;
        assert_eq!(PqKeyIndex::MAX.to_u32(), HARDENED_INDEX_COUNT - 1);
    }

    proptest! {
        #[test]
        fn pq_key_index_satisfies_bounded_index_laws(
            x in arb_pq_key_index(u32::MAX),
            n in any::<u32>(),
        ) {
            check_bounded_index_laws(x, n);
        }

        #[test]
        fn pq_key_index_converts_to_the_equal_diversifier_index(x in arb_pq_key_index(u32::MAX)) {
            prop_assert_eq!(u32::try_from(DiversifierIndex::from(x)), Ok(x.to_u32()));
        }

        #[test]
        fn diversifier_index_conversion_preserves_order(
            x in arb_pq_key_index(u32::MAX),
            y in arb_pq_key_index(u32::MAX),
        ) {
            prop_assert_eq!(
                DiversifierIndex::from(x).cmp(&DiversifierIndex::from(y)),
                x.cmp(&y)
            );
        }

        #[test]
        fn window_over_pq_key_index_equals_window_over_non_hardened_child_index(
            positions in arb_positions(),
            size in arb_window_size(),
        ) {
            let pq = positions
                .iter()
                .map(|p| PqKeyIndex::from_u32(*p).unwrap())
                .collect::<BTreeSet<_>>();
            let non_hardened = positions
                .iter()
                .map(|p| NonHardenedChildIndex::from_index(*p).unwrap())
                .collect::<BTreeSet<_>>();
            // Near the end of the index space, the window is clipped, or absent when the space
            // is exhausted; both index types must agree in each case.
            let pq_window = Window::compute(&pq, size)
                .map(|window| (window.start().to_u32(), window.last().to_u32()));
            let non_hardened_window = Window::compute(&non_hardened, size)
                .map(|window| (window.start().index(), window.last().index()));
            prop_assert_eq!(pq_window, non_hardened_window);
        }
    }
}

#[cfg(all(test, feature = "pq-transparent"))]
mod derivation_tests {
    use alloc::{vec, vec::Vec};

    use secrecy::SecretVec;
    use transparent::{
        builder::{
            Error, PqInputInfo, PqSigner, PqSigningOutcome, PqSigningRequest, TransparentBuilder,
            TransparentSigningSet,
        },
        bundle::{
            OutPoint,
            pq::{
                Commitment, Output, Scheme,
                bonsai::{KeyMode, PublicKey, SigningKey, SigningSecret},
                verification::BonsaiSignatureChecker,
            },
        },
        sighash::SignableTransparentInput,
    };
    use zcash_protocol::consensus::NetworkType;
    use zcash_script::script;
    use zip32::{AccountId, ChildIndex, Scope, registered::SecretKey};

    use super::{
        MAX_SEED_BYTES, MIN_SEED_BYTES, PqDerivationError, PqKeyIndex, PqKeyOrigin, PqSignError,
        SeedPqSigner, derive_distinct_keys, derive_signing_key, pq_receiver, scope_index,
    };

    /// A seed of the shortest length ZIP 32 allows.
    const SEED: [u8; 32] = [7; 32];
    /// The signature digest that the tests sign. Its value is arbitrary.
    const DIGEST: [u8; 32] = [0x5a; 32];

    fn origin(account: u32, index: u32, mode: KeyMode) -> PqKeyOrigin {
        PqKeyOrigin::new(
            NetworkType::Test,
            AccountId::try_from(account).unwrap(),
            Scope::External,
            PqKeyIndex::from_u32(index).unwrap(),
            Scheme::BONSAI,
            mode,
        )
    }

    fn public_key(origin: &PqKeyOrigin) -> PublicKey {
        derive_signing_key(&SEED, origin).unwrap().public_key()
    }

    // TODO(#3574): test key derivation and receiver derivation against the ZIP 333 test
    // vectors.

    #[test]
    fn derivation_follows_the_zip_333_path() {
        let origin = origin(3, 5, KeyMode::Regular);
        // m_pq / 333' / coin_type' / account' / scope' / (index', [scheme, mode]), with
        // ZIP 333's constants written out and each level derived separately: the Testnet
        // coin type 1, account 3, the external scope 0, key index 5, Bonsai (1) and the
        // regular mode (0).
        let cryptovalue = SecretKey::from_subpath(b"Zcash PQ transparent keys", &SEED, 333, &[])
            .unwrap()
            .derive_child(ChildIndex::hardened(1))
            .derive_child(ChildIndex::hardened(3))
            .derive_child(ChildIndex::hardened(0))
            .derive_child_cryptovalue(ChildIndex::hardened(5), &[1, 0]);
        // `K` is bytes 0 to 39 and `S` bytes 40 to 59.
        let expected = SigningKey::from_seed(
            KeyMode::Regular,
            &SigningSecret::from_bytes(cryptovalue[..40].try_into().unwrap()),
            cryptovalue[40..60].try_into().unwrap(),
        );
        assert_eq!(public_key(&origin), expected.public_key());
    }

    /// A known answer computed by this implementation, so that a change to the derivation
    /// cannot go unnoticed. It is not a ZIP 333 test vector.
    #[test]
    fn derivation_keeps_its_known_answer() {
        assert_eq!(
            hex::encode(public_key(&origin(0, 0, KeyMode::Regular)).as_bytes()),
            "ef3e3559baaf7d7f467a4d469b909641e26581520fd3c34698adb77e588eead54f7ebba53fcbe063"
        );
    }

    #[test]
    fn account_index_mode_and_seed_each_select_a_different_key() {
        let base = public_key(&origin(0, 0, KeyMode::Regular));
        assert_ne!(public_key(&origin(1, 0, KeyMode::Regular)), base);
        assert_ne!(public_key(&origin(0, 1, KeyMode::Regular)), base);
        assert_ne!(public_key(&origin(0, 0, KeyMode::HighVolume)), base);
        let other_seed = derive_signing_key(&[8; 32], &origin(0, 0, KeyMode::Regular)).unwrap();
        assert_ne!(other_seed.public_key(), base);
        // Testnet and Regtest share a SLIP 44 coin type, so they share keys. The scope and
        // the scheme have only one derivable value each under ZIP 333 today.
        let regtest = PqKeyOrigin::new(
            NetworkType::Regtest,
            AccountId::ZERO,
            Scope::External,
            PqKeyIndex::ZERO,
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        assert_eq!(public_key(&regtest), base);
    }

    #[test]
    fn derivation_refuses_what_zip_333_forbids() {
        let valid = origin(0, 0, KeyMode::Regular);
        let refuse = |seed: &[u8], origin: &PqKeyOrigin| derive_signing_key(seed, origin).err();
        assert_eq!(
            refuse(&[7; MIN_SEED_BYTES - 1], &valid),
            Some(PqDerivationError::InvalidSeed)
        );
        assert_eq!(
            refuse(&[7; MAX_SEED_BYTES + 1], &valid),
            Some(PqDerivationError::InvalidSeed)
        );
        let with = |network, scope, scheme| {
            PqKeyOrigin::new(
                network,
                valid.account(),
                scope,
                valid.index(),
                scheme,
                valid.mode(),
            )
        };
        assert_eq!(
            refuse(
                &SEED,
                &with(NetworkType::Main, Scope::External, Scheme::BONSAI)
            ),
            Some(PqDerivationError::ProvisionalMainnet)
        );
        assert_eq!(
            refuse(
                &SEED,
                &with(NetworkType::Test, Scope::Internal, Scheme::BONSAI)
            ),
            Some(PqDerivationError::InternalScope)
        );
        let unknown = Scheme::from_byte(u8::MAX);
        assert_eq!(
            refuse(&SEED, &with(NetworkType::Test, Scope::External, unknown)),
            Some(PqDerivationError::UnsupportedScheme(unknown))
        );
        // The longest seed ZIP 32 allows is accepted.
        assert!(derive_signing_key(&[7; MAX_SEED_BYTES], &valid).is_ok());
    }

    /// The error type of the signing calls in these tests.
    #[derive(Debug, PartialEq)]
    enum TestError {
        Builder(Error),
        Signer(PqSignError),
    }

    impl From<Error> for TestError {
        fn from(e: Error) -> Self {
            Self::Builder(e)
        }
    }

    impl From<PqSignError> for TestError {
        fn from(e: PqSignError) -> Self {
            Self::Signer(e)
        }
    }

    #[test]
    fn a_derived_key_spends_its_receiver() {
        let origin = origin(0, 0, KeyMode::Regular);
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&origin).unwrap();
        signer.register(origin, public_key);

        // The coin pays the receiver's scheme and commitment unchanged.
        let receiver = pq_receiver(&public_key);
        let coin = Output::new(
            1u64,
            Scheme::from_byte(receiver.scheme().to_u8()),
            Commitment::from_bytes(*receiver.commitment()),
        );
        let mut builder = TransparentBuilder::empty();
        builder.add_pq_input(
            PqInputInfo::from_parts(
                OutPoint::fake(),
                coin.clone(),
                script::Code(public_key.single_key_body().to_vec()),
            )
            .unwrap(),
        );
        let signed = builder
            .build()
            .unwrap()
            .try_apply_signatures(
                |_| Ok::<_, TestError>(DIGEST),
                &TransparentSigningSet::new(),
                &signer,
            )
            .unwrap();
        let input = &signed.pq_inputs()[0];
        assert_eq!(
            coin.verify_spend(
                input.script_sig(),
                &BonsaiSignatureChecker::new(DIGEST, 0, input.sequence()),
            ),
            Ok(())
        );
    }

    #[test]
    fn a_derived_key_spends_two_of_its_coins() {
        let origin = origin(0, 0, KeyMode::Regular);
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&origin).unwrap();
        signer.register(origin, public_key);

        let receiver = pq_receiver(&public_key);
        let coin = Output::new(
            1u64,
            Scheme::from_byte(receiver.scheme().to_u8()),
            Commitment::from_bytes(*receiver.commitment()),
        );
        let mut builder = TransparentBuilder::empty();
        for output_index in 0..2 {
            builder.add_pq_input(
                PqInputInfo::from_parts(
                    OutPoint::new([1; 32], output_index),
                    coin.clone(),
                    script::Code(public_key.single_key_body().to_vec()),
                )
                .unwrap(),
            );
        }
        // Each input signs a digest of its own.
        let digest = |index: usize| [0x60 + u8::try_from(index).unwrap(); 32];
        let signed = builder
            .build()
            .unwrap()
            .try_apply_signatures(
                |input| match input {
                    SignableTransparentInput::Pq(input) => {
                        Ok::<_, TestError>(digest(*input.index()))
                    }
                    SignableTransparentInput::Legacy(_) => {
                        panic!("the bundle has no legacy inputs")
                    }
                },
                &TransparentSigningSet::new(),
                &signer,
            )
            .unwrap();
        assert_eq!(signed.pq_inputs().len(), 2);
        for (index, input) in signed.pq_inputs().iter().enumerate() {
            assert_eq!(
                coin.verify_spend(
                    input.script_sig(),
                    &BonsaiSignatureChecker::new(digest(index), 0, input.sequence()),
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn the_signer_signs_only_for_registered_matching_keys() {
        let key_origin = origin(0, 0, KeyMode::Regular);
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&key_origin).unwrap();
        let request = PqSigningRequest::new(public_key, DIGEST);
        assert_eq!(signer.sign(&[request]), Ok(PqSigningOutcome::MissingKey(0)));

        // A pair whose public key belongs to another origin.
        let other = signer.public_key(&origin(0, 1, KeyMode::Regular)).unwrap();
        signer.register(key_origin, other);
        assert_eq!(
            signer.sign(&[PqSigningRequest::new(other, DIGEST)]),
            Err(PqSignError::KeyMismatch)
        );

        signer.register(key_origin, public_key);
        // The second request names a key that is not registered.
        let unregistered = signer.public_key(&origin(0, 2, KeyMode::Regular)).unwrap();
        assert_eq!(
            signer.sign(&[request, PqSigningRequest::new(unregistered, DIGEST)]),
            Ok(PqSigningOutcome::MissingKey(1))
        );
        match signer.sign(&[request]).unwrap() {
            PqSigningOutcome::Signed(signatures) => {
                assert_eq!(signatures.len(), 1);
                assert!(public_key.verify(&DIGEST, &signatures[0]));
            }
            PqSigningOutcome::MissingKey(_) => panic!("the key is registered"),
        }
    }

    #[test]
    fn the_signer_derives_each_distinct_key_once() {
        let pair = |index| {
            let origin = origin(0, index, KeyMode::Regular);
            (public_key(&origin), origin)
        };
        let (first, second) = (pair(0), pair(1));
        let keys = derive_distinct_keys(&SEED, &[&first, &second, &first, &second]).unwrap();
        assert_eq!(
            keys.iter().map(SigningKey::public_key).collect::<Vec<_>>(),
            [first.0, second.0]
        );
    }

    #[test]
    fn the_signer_reports_a_registered_origin_it_cannot_derive() {
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = public_key(&origin(0, 0, KeyMode::Regular));
        let mainnet = PqKeyOrigin::new(
            NetworkType::Main,
            AccountId::ZERO,
            Scope::External,
            PqKeyIndex::ZERO,
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        signer.register(mainnet, public_key);
        assert_eq!(
            signer.sign(&[PqSigningRequest::new(public_key, DIGEST)]),
            Err(PqSignError::Derivation(
                PqDerivationError::ProvisionalMainnet
            ))
        );
    }

    #[test]
    fn the_signer_requires_a_wallet_seed() {
        for len in [MIN_SEED_BYTES - 1, MAX_SEED_BYTES + 1] {
            assert_eq!(
                SeedPqSigner::new(SecretVec::new(vec![7; len])).err(),
                Some(PqDerivationError::InvalidSeed)
            );
        }
    }

    #[test]
    fn scopes_have_their_zip_333_child_indices() {
        assert_eq!(scope_index(Scope::External), 0);
        assert_eq!(scope_index(Scope::Internal), 1);
    }

    #[test]
    fn debug_hides_the_seed() {
        let signer = SeedPqSigner::new(SecretVec::new(vec![0xab; 32])).unwrap();
        assert_eq!(
            alloc::format!("{signer:?}"),
            "SeedPqSigner { registered_keys: 0, .. }"
        );
    }
}
