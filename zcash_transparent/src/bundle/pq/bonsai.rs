//! Keys and signatures of the Bonsai signature scheme of [ZIP 274], as used by PQ inputs
//! of [ZIP 273].
//!
//! [`PublicKey`], [`Signature`] and [`KeyMode`] are always available. Verification needs
//! the `pq-verification` feature, and `SigningKey` needs the `pq-signing` feature.
//!
//! ZIP 274 is a draft, and the Bonsai scheme has not been independently reviewed.
//!
//! [ZIP 273]: https://zips.z.cash/zip-0273
//! [ZIP 274]: https://zips.z.cash/zip-0274

use alloc::boxed::Box;
use core::fmt;

use zcash_script::pq::{self, Push, SchemeSizes};

#[cfg(feature = "pq-verification")]
use super::{SIGNATURE_DIGEST_BYTES, SIGNING_CONTEXT};

#[cfg(feature = "pq-signing")]
use zeroize::{Zeroize, Zeroizing};

#[cfg(all(test, feature = "pq-signing"))]
mod test_vectors;

/// The size of a Bonsai public key.
pub const PUBLIC_KEY_BYTES: usize = 40;
/// The size of a Bonsai signature.
pub const SIGNATURE_BYTES: usize = 7_812;
/// The size of the single-key body of a Bonsai public key.
pub const SINGLE_KEY_BODY_BYTES: usize = 1 + PUBLIC_KEY_BYTES + 1;

/// The size of the secret `K` from which a key is generated.
pub const SECRET_BYTES: usize = 40;
/// The size of the public seed `S` from which a key is generated.
pub const PUBLIC_SEED_BYTES: usize = 20;

/// The key and signature sizes of Bonsai, ZIP 273's `PublicKeyBytes` and `SignatureBytes`.
pub(crate) const SIZES: SchemeSizes =
    SchemeSizes::new(PUBLIC_KEY_BYTES, SIGNATURE_BYTES).expect("a Bonsai signature is not empty");

/// The size of the shortest push of a Bonsai signature.
pub(crate) const SIGNATURE_PUSH_BYTES: usize = Push::encoded_len_of(&[0; SIGNATURE_BYTES]);
/// The size of the shortest push of a single-key body.
pub(crate) const SINGLE_KEY_BODY_PUSH_BYTES: usize =
    Push::encoded_len_of(&[0; SINGLE_KEY_BODY_BYTES]);

// `SIZES` gives every key the size of a Bonsai key, and zcash_script refuses a single-key body
// only for a key of another size or a signature longer than an argument can be, so building
// the body of a Bonsai key cannot fail.
const _: () = assert!(SIGNATURE_BYTES <= pq::MAX_ARGUMENT_BYTES);

#[cfg(feature = "pq-verification")]
const _: () = {
    assert!(PUBLIC_KEY_BYTES == zpq_blake2_160::PUBLIC_KEY_BYTES);
    assert!(SIGNATURE_BYTES == zpq_blake2_160::SIGNATURE_BYTES);
    assert!(SIGNING_CONTEXT.len() <= zpq_blake2_160::MAX_CONTEXT_BYTES);
};

/// An error constructing a Bonsai key or signature from bytes of the wrong length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LengthError {
    expected: usize,
    actual: usize,
}

impl LengthError {
    /// Returns the length that the value requires.
    pub fn expected(&self) -> usize {
        self.expected
    }

    /// Returns the length of the bytes that were given.
    pub fn actual(&self) -> usize {
        self.actual
    }
}

impl fmt::Display for LengthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "expected {} bytes, found {}", self.expected, self.actual)
    }
}

impl core::error::Error for LengthError {}

/// Returns `bytes` as an array of `N` bytes, or the [`LengthError`] for its length.
fn to_array<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], LengthError> {
    bytes.try_into().map_err(|_| wrong_length::<N>(bytes))
}

/// Returns the [`LengthError`] for `bytes`, given in place of `N` bytes.
fn wrong_length<const N: usize>(bytes: &[u8]) -> LengthError {
    LengthError {
        expected: N,
        actual: bytes.len(),
    }
}

/// A Bonsai public key: the public seed followed by the hypertree root, as specified in
/// [ZIP 274].
///
/// [ZIP 274]: https://zips.z.cash/zip-0274
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; PUBLIC_KEY_BYTES]);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", hex::encode(self.0))
    }
}

impl PublicKey {
    /// Constructs a public key from its encoding.
    ///
    /// # Errors
    ///
    /// Returns a [`LengthError`] if `bytes` is not [`PUBLIC_KEY_BYTES`] long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LengthError> {
        to_array(bytes).map(|bytes| Self(*bytes))
    }

    /// Constructs a public key from its encoding.
    pub const fn from_array(bytes: [u8; PUBLIC_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the encoding.
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    /// Returns the single-key body of this key, as specified in [ZIP 273]: a push of the
    /// key (the byte `0x28`, then the key), then `OP_CHECKPQSIG` (the byte `0xba`).
    ///
    /// [`Commitment::from_body`] of the body gives the commitment of a PQ output that
    /// this key alone can spend.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#single-key-body
    /// [`Commitment::from_body`]: super::Commitment::from_body
    pub fn single_key_body(&self) -> [u8; SINGLE_KEY_BODY_BYTES] {
        let body = pq::single_key_body(&self.0, SIZES).expect(
            "the key has the size of a Bonsai key, and a Bonsai signature fits an argument",
        );
        body.0
            .try_into()
            .expect("a single-key body is a direct push of the key, then one opcode")
    }

    /// Returns whether `signature` is this key's signature of `signature_digest` under
    /// [`SIGNING_CONTEXT`], the context of every PQ input signature ([ZIP 273]).
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#signed-message
    #[cfg(feature = "pq-verification")]
    pub fn verify(
        &self,
        signature_digest: &[u8; SIGNATURE_DIGEST_BYTES],
        signature: &Signature,
    ) -> bool {
        verify_digest(&self.0, signature_digest, signature.as_bytes())
    }
}

/// Returns the encoded key if `body` is the single-key body of a Bonsai key, as
/// [`PublicKey::single_key_body`] produces it, or `None` otherwise.
pub(crate) fn parse_single_key_body(body: &[u8]) -> Option<&[u8; PUBLIC_KEY_BYTES]> {
    pq::parse_single_key_body(body, SIZES)
        .ok()
        .and_then(|key| key.try_into().ok())
}

/// Returns whether `signature` is the signature of `signature_digest` under `public_key`
/// and [`SIGNING_CONTEXT`].
#[cfg(feature = "pq-verification")]
pub(super) fn verify_digest(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    signature_digest: &[u8; SIGNATURE_DIGEST_BYTES],
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    zpq_blake2_160::verify(public_key, signature_digest, SIGNING_CONTEXT, signature)
}

/// A Bonsai signature, as specified in [ZIP 274].
///
/// [ZIP 274]: https://zips.z.cash/zip-0274
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8; SIGNATURE_BYTES]>);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", hex::encode(&self.0[..]))
    }
}

impl Signature {
    /// Constructs a signature from its encoding.
    ///
    /// # Errors
    ///
    /// Returns a [`LengthError`] if `bytes` is not [`SIGNATURE_BYTES`] long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LengthError> {
        if bytes.len() != SIGNATURE_BYTES {
            return Err(wrong_length::<SIGNATURE_BYTES>(bytes));
        }
        // Copying through a boxed slice puts the signature straight on the heap, where
        // `Box::new` would first build it on the stack.
        Box::<[u8]>::from(bytes)
            .try_into()
            .map(Self)
            .map_err(|_| wrong_length::<SIGNATURE_BYTES>(bytes))
    }

    /// Returns the encoding.
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_BYTES] {
        &self.0
    }
}

/// The mode of a Bonsai key, as specified in [ZIP 274].
///
/// The mode is an input to key generation: the same secrets give a different key in the
/// other mode, so a wallet must retain the mode with the secrets. Both modes have the same
/// public key and signature sizes, and the same verification.
///
/// [ZIP 274]: https://zips.z.cash/zip-0274
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyMode {
    /// The regular mode, encoded as 0.
    ///
    /// A regular key may make at most 2<sup>21</sup> signatures.
    Regular = 0,
    /// The high-volume mode, encoded as 1.
    ///
    /// A high-volume key may make at most 2<sup>28</sup> signatures. Its key generation
    /// builds a tree 128 times as large as a regular key's.
    HighVolume = 1,
}

impl Default for KeyMode {
    /// Returns [`KeyMode::Regular`], the mode that [ZIP 333] requires a wallet to use for
    /// an account unless its user chooses the high-volume mode.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
    fn default() -> Self {
        Self::Regular
    }
}

impl KeyMode {
    /// Returns the mode that `byte` encodes in [ZIP 274], or `None` if ZIP 274 defines no
    /// mode with that encoding.
    ///
    /// [ZIP 274]: https://zips.z.cash/zip-0274
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            b if b == Self::Regular.to_byte() => Some(Self::Regular),
            b if b == Self::HighVolume.to_byte() => Some(Self::HighVolume),
            _ => None,
        }
    }

    /// Returns the encoding of this mode in [ZIP 274].
    ///
    /// [ZIP 274]: https://zips.z.cash/zip-0274
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

// The scheme crate derives a key's secrets from the same mode byte.
#[cfg(feature = "pq-signing")]
const _: () = {
    assert!(zpq_blake2_160::KeyMode::Regular as u8 == KeyMode::Regular.to_byte());
    assert!(zpq_blake2_160::KeyMode::Custody as u8 == KeyMode::HighVolume.to_byte());
};

/// The secret `K` from which a Bonsai signing key is generated, as specified in
/// [ZIP 274].
///
/// The secret erases itself when it is dropped, and has no [`Debug`] output.
///
/// [ZIP 274]: https://zips.z.cash/zip-0274
#[cfg(feature = "pq-signing")]
pub struct SigningSecret(Zeroizing<[u8; SECRET_BYTES]>);

#[cfg(feature = "pq-signing")]
impl SigningSecret {
    /// Constructs the secret from its bytes, which must be used for nothing but Bonsai key
    /// generation.
    ///
    /// The function erases the copy of `bytes` that it receives. The caller is
    /// responsible for erasing its own.
    pub fn from_bytes(mut bytes: [u8; SECRET_BYTES]) -> Self {
        let secret = Self(Zeroizing::new(bytes));
        bytes.zeroize();
        secret
    }
}

/// A Bonsai signing key.
///
/// The key erases its secrets when it is dropped. Its [`Debug`] output shows only its
/// public key.
///
/// The signer is the reference signer of ZIP 274, which is not hardened against side
/// channels or fault injection.
#[cfg(feature = "pq-signing")]
pub struct SigningKey(zpq_blake2_160::SigningKey);

#[cfg(feature = "pq-signing")]
impl SigningKey {
    /// Generates the key of `mode` from the key-generation inputs of [ZIP 274].
    ///
    /// Inputs:
    /// - `mode`: the key mode, which must be retained with the secrets.
    /// - `secret`: the secret `K`.
    /// - `public_seed`: the 20-byte public seed `S`, which must be unique to this key and
    ///   chosen by no one else. It becomes the first half of the public key.
    ///
    /// [ZIP 274]: https://zips.z.cash/zip-0274
    #[must_use]
    pub fn from_seed(
        mode: KeyMode,
        secret: &SigningSecret,
        public_seed: &[u8; PUBLIC_SEED_BYTES],
    ) -> Self {
        let scheme_mode = match mode {
            KeyMode::Regular => zpq_blake2_160::KeyMode::Regular,
            KeyMode::HighVolume => zpq_blake2_160::KeyMode::Custody,
        };
        // The scheme's constructor erases the buffer that it receives, so it is given a
        // copy and `secret` keeps its bytes.
        let mut scheme_secret = secret.0.clone();
        Self(zpq_blake2_160::SigningKey::from_seed(
            scheme_mode,
            &mut scheme_secret,
            *public_seed,
        ))
    }

    /// Returns the public key of this key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.public_key())
    }

    /// Returns the mode that this key was generated in.
    #[must_use]
    pub fn mode(&self) -> KeyMode {
        match self.0.mode() {
            zpq_blake2_160::KeyMode::Regular => KeyMode::Regular,
            zpq_blake2_160::KeyMode::Custody => KeyMode::HighVolume,
        }
    }

    /// Signs `signature_digest`, the signature digest of a PQ input, with
    /// [`SIGNING_CONTEXT`] as the context, as specified in [ZIP 273].
    ///
    /// Signing is deterministic. The caller enforces the signing budget of the key's
    /// [`KeyMode`], across every copy and every restore of the key.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#signed-message
    pub fn sign(&self, signature_digest: &[u8; SIGNATURE_DIGEST_BYTES]) -> Signature {
        Signature(Box::new(
            self.0
                .sign(signature_digest, SIGNING_CONTEXT)
                .expect("the signing context is within the size limit"),
        ))
    }

    /// Signs `message` with `context`, for the test vectors of ZIP 274.
    #[cfg(test)]
    fn sign_raw(&self, message: &[u8], context: &[u8]) -> [u8; SIGNATURE_BYTES] {
        self.0.sign(message, context).unwrap()
    }
}

#[cfg(feature = "pq-signing")]
impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

/// Strategies for Bonsai keys.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::*;

    use super::{PUBLIC_KEY_BYTES, PublicKey};

    /// Generates a public key with arbitrary encoding bytes.
    ///
    /// The bytes are not checked to be the output of key generation.
    pub fn arb_public_key() -> impl Strategy<Value = PublicKey> {
        any::<[u8; PUBLIC_KEY_BYTES]>().prop_map(PublicKey::from_array)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec::Vec};
    use core::ops::Range;

    use proptest::{collection::vec, prelude::*};
    use zcash_script::pq::{OP_CHECKPQSIG, OP_CHECKPQSIGVERIFY};

    use super::{
        KeyMode, LengthError, PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, SINGLE_KEY_BODY_BYTES,
        Signature, parse_single_key_body, testing::arb_public_key,
    };
    use crate::bundle::pq::Commitment;

    /// The positions of the key in a single-key body: after the push opcode, before
    /// `OP_CHECKPQSIG`.
    const KEY_POSITIONS: Range<usize> = 1..1 + PUBLIC_KEY_BYTES;

    /// The longest arbitrary body generated, covering bodies shorter and longer than a
    /// single-key body.
    const MAX_ARBITRARY_BODY_BYTES: usize = 2 * SINGLE_KEY_BODY_BYTES;

    /// One edit to a single-key body: XOR one byte with a nonzero mask, add a byte at
    /// either end, or drop the byte at either end.
    #[derive(Clone, Copy, Debug)]
    enum Edit {
        Flip(usize, u8),
        Prepend(u8),
        Append(u8),
        DropFirst,
        DropLast,
    }

    impl Edit {
        fn apply(self, body: &[u8]) -> Vec<u8> {
            let mut edited = body.to_vec();
            match self {
                Edit::Flip(index, mask) => edited[index] ^= mask,
                Edit::Prepend(byte) => edited.insert(0, byte),
                Edit::Append(byte) => edited.push(byte),
                Edit::DropFirst => {
                    edited.remove(0);
                }
                Edit::DropLast => {
                    edited.pop();
                }
            }
            edited
        }

        /// Whether the edited body is still the single-key body of some key.
        fn keeps_template(self) -> bool {
            matches!(self, Edit::Flip(index, _) if KEY_POSITIONS.contains(&index))
        }
    }

    /// Generates an edit to a single-key body, mostly single-byte changes.
    fn arb_edit() -> impl Strategy<Value = Edit> {
        prop_oneof![
            4 => (0..SINGLE_KEY_BODY_BYTES, 1..=u8::MAX)
                .prop_map(|(index, mask)| Edit::Flip(index, mask)),
            1 => any::<u8>().prop_map(Edit::Prepend),
            1 => any::<u8>().prop_map(Edit::Append),
            1 => Just(Edit::DropFirst),
            1 => Just(Edit::DropLast),
        ]
    }

    proptest! {
        /// Parsing undoes encoding: `parse . encode = id`.
        #[test]
        fn parse_single_key_body_inverts_single_key_body(exp_public_key in arb_public_key()) {
            let body = exp_public_key.single_key_body();
            prop_assert_eq!(parse_single_key_body(&body), Some(exp_public_key.as_bytes()));
        }

        /// Among the bodies one edit away from an encoding, parsing accepts exactly the
        /// encodings, and encoding what it returns gives the body back:
        /// `encode . parse` is the identity where `parse` is defined.
        #[test]
        fn parse_single_key_body_accepts_exactly_the_encoded_near_misses(
            public_key in arb_public_key(),
            edit in arb_edit(),
        ) {
            let edited = edit.apply(&public_key.single_key_body());
            let parsed = parse_single_key_body(&edited);
            let exp_accepted = edit.keeps_template();
            prop_assert_eq!(parsed.is_some(), exp_accepted);
            if let Some(key) = parsed {
                prop_assert_eq!(&PublicKey::from_array(*key).single_key_body()[..], &edited[..]);
            }
        }

        /// `encode . parse` is the identity where `parse` is defined, on arbitrary bodies.
        #[test]
        fn parse_single_key_body_accepts_only_encoded_bodies(
            body in vec(any::<u8>(), 0..=MAX_ARBITRARY_BODY_BYTES),
        ) {
            if let Some(key) = parse_single_key_body(&body) {
                prop_assert_eq!(&PublicKey::from_array(*key).single_key_body()[..], &body[..]);
            }
        }
    }

    #[test]
    fn parse_single_key_body_rejects_other_bodies() {
        let body = PublicKey::from_array([7; PUBLIC_KEY_BYTES]).single_key_body();
        assert_eq!(parse_single_key_body(&[]), None);
        assert_eq!(
            parse_single_key_body(&body[..SINGLE_KEY_BODY_BYTES - 1]),
            None
        );

        let mut longer = [7; SINGLE_KEY_BODY_BYTES + 1];
        longer[0] = body[0];
        longer[SINGLE_KEY_BODY_BYTES] = OP_CHECKPQSIG;
        assert_eq!(parse_single_key_body(&longer), None);

        let mut other_push = body;
        other_push[0] += 1;
        assert_eq!(parse_single_key_body(&other_push), None);

        let mut other_check = body;
        other_check[SINGLE_KEY_BODY_BYTES - 1] = OP_CHECKPQSIGVERIFY;
        assert_eq!(parse_single_key_body(&other_check), None);
    }

    #[test]
    fn single_key_body_matches_the_zip_273_worked_example() {
        let public_key = PublicKey::from_bytes(
            &hex::decode(
                "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
            )
            .unwrap(),
        )
        .unwrap();
        let body = public_key.single_key_body();
        assert_eq!(
            hex::encode(body),
            "28c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07ba"
        );
        assert_eq!(
            hex::encode(Commitment::from_body(&body).as_bytes()),
            "40ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303"
        );
    }

    #[test]
    fn public_key_requires_its_length() {
        let bytes = [7; PUBLIC_KEY_BYTES + 1];
        for len in [0, PUBLIC_KEY_BYTES - 1, PUBLIC_KEY_BYTES + 1] {
            assert_eq!(
                PublicKey::from_bytes(&bytes[..len]),
                Err(LengthError {
                    expected: PUBLIC_KEY_BYTES,
                    actual: len,
                })
            );
        }
        let public_key = PublicKey::from_bytes(&bytes[..PUBLIC_KEY_BYTES]).unwrap();
        assert_eq!(public_key.as_bytes(), &bytes[..PUBLIC_KEY_BYTES]);
        assert_eq!(public_key, PublicKey::from_array([7; PUBLIC_KEY_BYTES]));
    }

    #[test]
    fn key_mode_bytes_round_trip() {
        assert_eq!(KeyMode::from_byte(0), Some(KeyMode::Regular));
        assert_eq!(KeyMode::from_byte(1), Some(KeyMode::HighVolume));
        for byte in u8::MIN..=u8::MAX {
            assert_eq!(
                KeyMode::from_byte(byte).map(KeyMode::to_byte),
                (byte <= 1).then_some(byte)
            );
        }
    }

    #[test]
    fn debug_prints_keys_and_signatures_in_hex() {
        let public_key = PublicKey::from_array([0xab; PUBLIC_KEY_BYTES]);
        assert_eq!(
            format!("{public_key:?}"),
            format!("PublicKey({})", "ab".repeat(PUBLIC_KEY_BYTES))
        );
        let signature = Signature::from_bytes(&[0x0c; SIGNATURE_BYTES]).unwrap();
        assert_eq!(
            format!("{signature:?}"),
            format!("Signature({})", "0c".repeat(SIGNATURE_BYTES))
        );
    }

    #[test]
    fn signature_requires_its_length() {
        let bytes = [9; SIGNATURE_BYTES + 1];
        for len in [0, SIGNATURE_BYTES - 1, SIGNATURE_BYTES + 1] {
            let error = Signature::from_bytes(&bytes[..len]).unwrap_err();
            assert_eq!((error.expected(), error.actual()), (SIGNATURE_BYTES, len));
        }
        let signature = Signature::from_bytes(&bytes[..SIGNATURE_BYTES]).unwrap();
        assert_eq!(signature.as_bytes(), &bytes[..SIGNATURE_BYTES]);
    }

    #[cfg(feature = "pq-signing")]
    mod signing {
        use alloc::format;

        use super::super::{
            KeyMode, PUBLIC_SEED_BYTES, PublicKey, SECRET_BYTES, SigningKey, SigningSecret,
            test_vectors::TEST_VECTORS,
        };

        const DIGEST: [u8; 32] = [0x5a; 32];
        const SECRET: [u8; SECRET_BYTES] = [0x11; SECRET_BYTES];
        const PUBLIC_SEED: [u8; PUBLIC_SEED_BYTES] = [0x22; PUBLIC_SEED_BYTES];

        fn signing_key(seed: u8) -> SigningKey {
            SigningKey::from_seed(
                KeyMode::Regular,
                &SigningSecret::from_bytes([seed; SECRET_BYTES]),
                &[seed.wrapping_add(1); PUBLIC_SEED_BYTES],
            )
        }

        #[test]
        fn signing_reproduces_the_zip_274_test_vectors() {
            let decode = |s: &str| hex::decode(s).unwrap();
            for vector in TEST_VECTORS {
                let key = SigningKey::from_seed(
                    vector.mode,
                    &SigningSecret::from_bytes(decode(vector.secret).try_into().unwrap()),
                    &decode(vector.pk_seed).try_into().unwrap(),
                );
                assert_eq!(key.mode(), vector.mode, "{}", vector.name);
                assert_eq!(
                    key.public_key(),
                    PublicKey::from_bytes(&decode(vector.public_key)).unwrap(),
                    "{}",
                    vector.name
                );
                assert!(
                    key.sign_raw(&decode(vector.message), &decode(vector.context))[..]
                        == decode(vector.signature)[..],
                    "{}",
                    vector.name
                );
            }
            // The vectors cover both modes.
            for mode in [KeyMode::Regular, KeyMode::HighVolume] {
                assert!(TEST_VECTORS.iter().any(|v| v.mode == mode));
            }
        }

        #[test]
        fn the_mode_changes_the_key() {
            assert_ne!(
                SigningKey::from_seed(
                    KeyMode::Regular,
                    &SigningSecret::from_bytes(SECRET),
                    &PUBLIC_SEED
                )
                .public_key(),
                SigningKey::from_seed(
                    KeyMode::HighVolume,
                    &SigningSecret::from_bytes(SECRET),
                    &PUBLIC_SEED
                )
                .public_key(),
            );
        }

        #[test]
        fn a_signature_verifies_only_under_its_key_and_digest() {
            let key = signing_key(1);
            let public_key = key.public_key();
            let signature = key.sign(&DIGEST);
            assert!(public_key.verify(&DIGEST, &signature));
            assert!(!public_key.verify(&[0xa5; 32], &signature));
            assert!(!signing_key(2).public_key().verify(&DIGEST, &signature));
        }

        #[test]
        fn debug_shows_only_the_public_key() {
            let key = SigningKey::from_seed(
                KeyMode::Regular,
                &SigningSecret::from_bytes(SECRET),
                &PUBLIC_SEED,
            );
            assert_eq!(
                format!("{key:?}"),
                format!("SigningKey {{ public_key: {:?}, .. }}", key.public_key())
            );
        }
    }
}
