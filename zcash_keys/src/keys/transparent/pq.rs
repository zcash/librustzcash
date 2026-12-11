//! Post-quantum transparent keys and receivers, derived from a wallet seed as specified in
//! [ZIP 333].
//!
//! ZIP 333 is a draft. While its context string is provisional, no Mainnet key can be
//! derived ([ZIP 333], "Provisional constants").
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use alloc::vec::Vec;
use core::fmt;

use secrecy::{ExposeSecret, SecretVec, zeroize::Zeroizing};
use transparent::{
    builder::PqSigner,
    bundle::pq::{
        Commitment, Scheme,
        bonsai::{
            KeyMode, PUBLIC_SEED_BYTES, PublicKey, SECRET_BYTES, Signature, SigningKey,
            SigningSecret,
        },
    },
};
use zcash_address::unified::{PqP2shReceiver, PqScheme};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zip32::{
    AccountId, ChildIndex,
    registered::{DerivationError, PathElement, cryptovalue_from_subpath},
};

/// The context string of the ZIP 333 key tree. It is provisional in ZIP 333.
const CONTEXT_STRING: &[u8] = b"Zcash PQ transparent keys";
/// The number of the ZIP that defines the key tree.
const ZIP_NUMBER: u16 = 333;
/// The size of the cryptovalue that ZIP 32 registered key derivation gives.
const CRYPTOVALUE_BYTES: usize = 64;
/// The shortest wallet seed that ZIP 32 allows.
pub const MIN_SEED_BYTES: usize = 32;
/// The longest wallet seed that ZIP 32 allows.
pub const MAX_SEED_BYTES: usize = 252;

// The secret `K` and the public seed `S` are a prefix of the cryptovalue.
const _: () = assert!(SECRET_BYTES + PUBLIC_SEED_BYTES <= CRYPTOVALUE_BYTES);

/// The scope of a post-quantum transparent key, as specified in [ZIP 333].
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PqKeyScope {
    /// The external scope, encoded as 0, whose receivers a wallet gives out.
    External = 0,
    /// The internal scope, encoded as 1, whose receivers take change.
    Internal = 1,
}

impl PqKeyScope {
    /// Returns the scope that `byte` encodes in [ZIP 333], or `None` if ZIP 333 defines no
    /// scope with that encoding.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::External),
            1 => Some(Self::Internal),
            _ => None,
        }
    }

    /// Returns the encoding of this scope in [ZIP 333].
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
    pub const fn to_u8(self) -> u8 {
        self as u8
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

    /// Returns the key index `index`, or `None` if it is 2<sup>31</sup> or more.
    pub const fn from_u32(index: u32) -> Option<Self> {
        if index < (1 << 31) {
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

/// The origin of a post-quantum transparent key in the key tree of [ZIP 333].
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqKeyOrigin {
    network: NetworkType,
    account: AccountId,
    scope: PqKeyScope,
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
        scope: PqKeyScope,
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
    pub fn scope(&self) -> PqKeyScope {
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

impl core::error::Error for PqDerivationError {}

/// Derives the Bonsai signing key of `origin` from `seed`, as specified in [ZIP 333].
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-derivation
fn derive_signing_key(seed: &[u8], origin: &PqKeyOrigin) -> Result<SigningKey, PqDerivationError> {
    if origin.network == NetworkType::Main {
        Err(PqDerivationError::ProvisionalMainnet)
    } else if origin.scope != PqKeyScope::External {
        Err(PqDerivationError::InternalScope)
    } else if origin.scheme != Scheme::BONSAI {
        Err(PqDerivationError::UnsupportedScheme(origin.scheme))
    } else {
        let tag = [origin.scheme.to_byte(), origin.mode.to_byte()];
        let cryptovalue = Zeroizing::new(
            cryptovalue_from_subpath(
                CONTEXT_STRING,
                seed,
                ZIP_NUMBER,
                &[
                    PathElement::new(ChildIndex::hardened(origin.network.coin_type()), &[]),
                    PathElement::new(ChildIndex::hardened(u32::from(origin.account)), &[]),
                    PathElement::new(ChildIndex::hardened(u32::from(origin.scope.to_u8())), &[]),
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
        // `K` is the first 40 bytes of the cryptovalue and `S` the next 20; the rest is
        // discarded.
        let (secret, rest) = cryptovalue.split_at(SECRET_BYTES);
        let secret = SigningSecret::from_bytes(secret.try_into().expect("40 bytes"));
        let public_seed = rest[..PUBLIC_SEED_BYTES].try_into().expect("20 bytes");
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqSignError {
    /// The key of a registered origin could not be derived.
    Derivation(PqDerivationError),
    /// The key derived for a registered origin does not have the public key registered
    /// with it.
    KeyMismatch,
}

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

impl core::error::Error for PqSignError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Derivation(e) => Some(e),
            Self::KeyMismatch => None,
        }
    }
}

/// A [`PqSigner`] that holds a wallet seed and derives each post-quantum transparent key
/// under [ZIP 333] when a signature is requested, erasing the key afterwards.
///
/// The signer signs for the public keys registered with [`Self::register`]. Its
/// [`Debug`] output shows only how many keys are registered.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
pub struct SeedPqSigner {
    seed: SecretVec<u8>,
    keys: Vec<(PublicKey, PqKeyOrigin)>,
}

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

impl fmt::Debug for SeedPqSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedPqSigner")
            .field("registered_keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl PqSigner for SeedPqSigner {
    type Error = PqSignError;

    /// Signs `signature_digest` with the key registered for `public_key`, or returns
    /// `Ok(None)` if none is registered.
    ///
    /// # Errors
    ///
    /// - [`PqSignError::Derivation`] if the key of the registered origin cannot be
    ///   derived.
    /// - [`PqSignError::KeyMismatch`] if the derived key does not have `public_key`.
    fn sign(
        &self,
        public_key: &PublicKey,
        signature_digest: &[u8; 32],
    ) -> Result<Option<Signature>, PqSignError> {
        self.keys
            .iter()
            .find(|(registered, _)| registered == public_key)
            .map(|(_, origin)| {
                let key = derive_signing_key(self.seed.expose_secret(), origin)
                    .map_err(PqSignError::Derivation)?;
                if key.public_key() == *public_key {
                    Ok(key.sign(signature_digest))
                } else {
                    Err(PqSignError::KeyMismatch)
                }
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use secrecy::SecretVec;
    use transparent::{
        builder::{Error, PqInputInfo, PqSigner, TransparentBuilder, TransparentSigningSet},
        bundle::{
            OutPoint,
            pq::{
                Commitment, Output, Scheme,
                bonsai::{KeyMode, PublicKey, SigningKey, SigningSecret},
                verification::BonsaiSignatureChecker,
            },
        },
    };
    use zcash_protocol::consensus::NetworkType;
    use zcash_script::script;
    use zip32::{AccountId, ChildIndex, registered::SecretKey};

    use super::{
        MAX_SEED_BYTES, MIN_SEED_BYTES, PqDerivationError, PqKeyIndex, PqKeyOrigin, PqKeyScope,
        PqSignError, SeedPqSigner, derive_signing_key, pq_receiver,
    };

    /// A seed of the shortest length ZIP 32 allows.
    const SEED: [u8; 32] = [7; 32];
    /// The signature digest that the tests sign. Its value is arbitrary.
    const DIGEST: [u8; 32] = [0x5a; 32];

    fn origin(account: u32, index: u32, mode: KeyMode) -> PqKeyOrigin {
        PqKeyOrigin::new(
            NetworkType::Test,
            AccountId::try_from(account).unwrap(),
            PqKeyScope::External,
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
            PqKeyScope::External,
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
                &with(NetworkType::Main, PqKeyScope::External, Scheme::BONSAI)
            ),
            Some(PqDerivationError::ProvisionalMainnet)
        );
        assert_eq!(
            refuse(
                &SEED,
                &with(NetworkType::Test, PqKeyScope::Internal, Scheme::BONSAI)
            ),
            Some(PqDerivationError::InternalScope)
        );
        let unknown = Scheme::from_byte(u8::MAX);
        assert_eq!(
            refuse(
                &SEED,
                &with(NetworkType::Test, PqKeyScope::External, unknown)
            ),
            Some(PqDerivationError::UnsupportedScheme(unknown))
        );
        // The longest seed ZIP 32 allows is accepted.
        assert!(derive_signing_key(&[7; MAX_SEED_BYTES], &valid).is_ok());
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
    fn the_signer_signs_only_for_registered_matching_keys() {
        let key_origin = origin(0, 0, KeyMode::Regular);
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&key_origin).unwrap();
        assert_eq!(signer.sign(&public_key, &DIGEST), Ok(None));

        // A pair whose public key belongs to another origin.
        let other = signer.public_key(&origin(0, 1, KeyMode::Regular)).unwrap();
        signer.register(key_origin, other);
        assert_eq!(signer.sign(&other, &DIGEST), Err(PqSignError::KeyMismatch));

        signer.register(key_origin, public_key);
        let signature = signer.sign(&public_key, &DIGEST).unwrap().unwrap();
        assert!(public_key.verify(&DIGEST, &signature));
    }

    #[test]
    fn the_signer_reports_a_registered_origin_it_cannot_derive() {
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = public_key(&origin(0, 0, KeyMode::Regular));
        let mainnet = PqKeyOrigin::new(
            NetworkType::Main,
            AccountId::ZERO,
            PqKeyScope::External,
            PqKeyIndex::ZERO,
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        signer.register(mainnet, public_key);
        assert_eq!(
            signer.sign(&public_key, &DIGEST),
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
    fn scopes_and_indices_have_their_zip_333_ranges() {
        for byte in u8::MIN..=u8::MAX {
            assert_eq!(
                PqKeyScope::from_u8(byte).map(PqKeyScope::to_u8),
                (byte <= 1).then_some(byte)
            );
        }
        assert_eq!(
            PqKeyIndex::from_u32((1 << 31) - 1).map(PqKeyIndex::to_u32),
            Some((1 << 31) - 1)
        );
        assert_eq!(PqKeyIndex::from_u32(1 << 31), None);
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
