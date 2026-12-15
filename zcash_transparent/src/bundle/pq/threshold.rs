//! The threshold body of post-quantum threshold (k-of-n) wallets, as the draft Revision 1
//! of [ZIP 48] specifies it.
//!
//! A threshold body is the script that an address of a threshold wallet commits to. It
//! uses the signature-check opcodes of [ZIP 273]. A threshold body with keys `K1` to `Kn`
//! and threshold `k` is the script
//!
//! ```text
//! <K1> OP_CHECKPQSIG <K2> OP_CHECKPQSIGADD … <Kn> OP_CHECKPQSIGADD <k> OP_NUMEQUAL
//! ```
//!
//! where each `<Ki>` is a direct push of a 40-byte Bonsai public key and `<k>` is the
//! shortest push of the number `k`. An input that spends it supplies one argument for each
//! key, in reverse order of the keys: a signature by that key, or an empty item. Exactly `k`
//! of the arguments are signatures, because `k + 1` valid signatures make `OP_NUMEQUAL`
//! fail.
//!
//! [ZIP 273]: https://zips.z.cash/zip-0273#signature-checks
//! [ZIP 48]: https://zips.z.cash/zip-0048

use alloc::vec::Vec;
use core::fmt;

use zcash_script::{
    pq::{BodyError, BodyParseError, Push, parse_threshold_body, threshold_body},
    script,
};

use super::{
    Commitment,
    bonsai::{PublicKey, SIGNATURE_BYTES, SIGNATURE_PUSH_BYTES, SIZES},
};

/// The most keys that a threshold body can have: `MaxCosigners` of the draft Revision 1 of
/// ZIP 48.
///
/// ZIP 273 allows at most 20 checks with a signature in one input, and a spend of a
/// threshold body has a signature for exactly the threshold number of keys. With at most
/// this many keys, a spend is possible for every threshold. The bound also keeps a
/// threshold body and its input script below the relay limits of ZIP 273.
pub const MAX_KEYS: usize = 20;

/// The fewest keys that a threshold body can have. The draft Revision 1 of ZIP 48 requires
/// at least 2 keys: a wallet with one key uses the single-key body of ZIP 273, and a script
/// of this template with one key is not a threshold body.
pub const MIN_KEYS: usize = 2;

/// A k-of-n threshold body: see the module documentation for the script.
///
/// Invariants: it has from [`MIN_KEYS`] to [`MAX_KEYS`] keys, no key occurs twice, and the
/// threshold is from 1 to the number of keys.
///
/// Key order: [`Self::new`] sorts the keys, as the draft Revision 1 of ZIP 48 requires.
/// [`Self::parse`] keeps the order of the parsed script and does not require sorted keys,
/// because the consensus rules of ZIP 273 accept every order. A signer must refuse a body
/// whose keys are not sorted: see [`Self::has_sorted_keys`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdBody {
    required: u8,
    keys: Vec<PublicKey>,
}

/// An error in building or parsing a [`ThresholdBody`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThresholdBodyError {
    /// The script is not a threshold body.
    NotThresholdBody,
    /// The body has fewer than [`MIN_KEYS`] keys, or more than [`MAX_KEYS`] keys.
    KeyCount(usize),
    /// The threshold is 0, or more than the number of keys.
    Required {
        /// The threshold.
        required: u8,
        /// The number of keys.
        keys: usize,
    },
    /// A key occurs more than once.
    DuplicateKey,
}

/// The error of a spend of a [`ThresholdBody`]: fewer keys have a signature than the
/// threshold requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotEnoughSignatures {
    found: usize,
    required: u8,
}

impl NotEnoughSignatures {
    /// Returns the number of keys of the body that have a signature.
    pub fn found(&self) -> usize {
        self.found
    }

    /// Returns the threshold of the body.
    pub fn required(&self) -> u8 {
        self.required
    }
}

impl fmt::Display for NotEnoughSignatures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} keys have a signature, but {} are required",
            self.found, self.required
        )
    }
}

impl core::error::Error for NotEnoughSignatures {}

impl fmt::Display for ThresholdBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotThresholdBody => f.write_str("the script is not a threshold body"),
            Self::KeyCount(count) => {
                write!(
                    f,
                    "a threshold body has {MIN_KEYS} to {MAX_KEYS} keys, not {count}"
                )
            }
            Self::Required { required, keys } => {
                write!(f, "a threshold of {required} is invalid for {keys} keys")
            }
            Self::DuplicateKey => f.write_str("a key occurs twice in the threshold body"),
        }
    }
}

impl core::error::Error for ThresholdBodyError {}

/// The script of the threshold template with the threshold `required` and the keys `keys`,
/// in the order given.
fn template_in_order(required: u8, keys: &[PublicKey]) -> Result<script::Code, BodyError> {
    let keys: Vec<_> = keys.iter().map(PublicKey::as_bytes).collect();
    threshold_body(required, &keys, SIZES)
}

/// Returns the [`ThresholdBodyError`] for the error of reading a threshold body.
///
/// The key count is checked before the threshold, as [`ThresholdBody::new`] checks it.
fn parse_error(error: BodyParseError) -> ThresholdBodyError {
    match error {
        BodyParseError::Refused(
            BodyError::TooFewKeys { count } | BodyError::TooManyKeys { count },
        ) => ThresholdBodyError::KeyCount(count),
        BodyParseError::Refused(BodyError::Threshold { keys, .. })
            if !(MIN_KEYS..=MAX_KEYS).contains(&keys) =>
        {
            ThresholdBodyError::KeyCount(keys)
        }
        BodyParseError::Refused(BodyError::Threshold { threshold, keys }) => {
            ThresholdBodyError::Required {
                required: threshold,
                keys,
            }
        }
        _ => ThresholdBodyError::NotThresholdBody,
    }
}

impl ThresholdBody {
    /// Constructs the threshold body that requires `required` signatures from `keys`.
    ///
    /// The body holds the keys sorted by their 40-byte encoding, as the draft Revision 1 of
    /// ZIP 48 requires, so every member that holds the same keys builds the same body.
    ///
    /// # Errors
    ///
    /// - [`ThresholdBodyError::KeyCount`] if `keys` has fewer than [`MIN_KEYS`] keys or
    ///   more than [`MAX_KEYS`] keys.
    /// - [`ThresholdBodyError::DuplicateKey`] if a key occurs twice.
    /// - [`ThresholdBodyError::Required`] if `required` is 0 or more than the number of
    ///   keys.
    pub fn new(required: u8, mut keys: Vec<PublicKey>) -> Result<Self, ThresholdBodyError> {
        keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        Self::checked(required, keys)
    }

    fn checked(required: u8, keys: Vec<PublicKey>) -> Result<Self, ThresholdBodyError> {
        if !(MIN_KEYS..=MAX_KEYS).contains(&keys.len()) {
            return Err(ThresholdBodyError::KeyCount(keys.len()));
        }
        if keys
            .iter()
            .enumerate()
            .any(|(i, key)| keys[..i].contains(key))
        {
            return Err(ThresholdBodyError::DuplicateKey);
        }
        if required == 0 || usize::from(required) > keys.len() {
            return Err(ThresholdBodyError::Required {
                required,
                keys: keys.len(),
            });
        }
        Ok(Self { required, keys })
    }

    /// Parses `body` as a threshold body.
    ///
    /// The keys keep the order in which `body` holds them; parsing does not require them to
    /// be sorted.
    ///
    /// # Errors
    ///
    /// - [`ThresholdBodyError::NotThresholdBody`] if `body` does not follow the template
    ///   exactly, with Bonsai keys, the shortest push of the threshold and no other bytes,
    ///   or if it is longer than [`MAX_BODY_BYTES`].
    /// - [`ThresholdBodyError::KeyCount`] if `body` holds fewer than [`MIN_KEYS`] keys or
    ///   more than [`MAX_KEYS`] keys.
    /// - [`ThresholdBodyError::DuplicateKey`] if a key occurs twice.
    /// - [`ThresholdBodyError::Required`] if the threshold is 0 or more than the number of
    ///   keys.
    ///
    /// [`MAX_BODY_BYTES`]: zcash_script::pq::MAX_BODY_BYTES
    pub fn parse(body: &script::Code) -> Result<Self, ThresholdBodyError> {
        Self::parse_bytes(&body.0)
    }

    /// Parses the script with the bytes `body` as a threshold body, as [`Self::parse`]
    /// does. A caller that holds the body as bytes uses this to parse it without a copy.
    pub(crate) fn parse_bytes(body: &[u8]) -> Result<Self, ThresholdBodyError> {
        let parsed = parse_threshold_body(body, SIZES).map_err(parse_error)?;
        let keys = parsed
            .public_keys()
            .iter()
            .map(|key| PublicKey::from_bytes(key))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ThresholdBodyError::NotThresholdBody)?;
        Self::checked(parsed.threshold(), keys)
    }

    /// Returns the number of signatures that a spend requires.
    pub fn required(&self) -> u8 {
        self.required
    }

    /// Returns the keys, in the order of the body.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// Returns whether the keys are sorted by their 40-byte encoding, as the draft
    /// Revision 1 of ZIP 48 requires.
    ///
    /// A body from [`Self::new`] always has sorted keys. A body from [`Self::parse`] can
    /// have another order, and a ZIP 48 signer must refuse to sign it.
    pub fn has_sorted_keys(&self) -> bool {
        self.keys
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
    }

    /// Returns the body script.
    pub fn to_body(&self) -> script::Code {
        template_in_order(self.required, &self.keys).expect(
            "the keys are Bonsai keys, and their count and the threshold are within the limits \
             of `zcash_script`'s template",
        )
    }

    /// Returns the format-0 commitment to the body.
    pub fn commitment(&self) -> Commitment {
        Commitment::from_body(&self.to_body().0)
    }

    /// Returns the size in bytes of the input script that spends this body with exactly
    /// [`Self::required`] signatures: the shortest push of each signature, an empty
    /// argument for each other key, then the shortest push of the body.
    pub fn spend_script_size(&self) -> usize {
        let signers = usize::from(self.required);
        signers * SIGNATURE_PUSH_BYTES
            + (self.keys.len() - signers) * Push::encoded_len_of(&[])
            + Push::encoded_len_of(&self.to_body().0)
    }

    /// Returns the arguments of an input script that spends this body, before the body
    /// itself: one argument for each key, in reverse order of the keys.
    ///
    /// Inputs: `signature_of` returns the signature of a key, or `None` if that key has not
    /// signed. The caller checks each signature before it gives it here.
    ///
    /// Outputs: the first [`Self::required`] keys, in the order of the body, that have a
    /// signature give their signature. Every other key gives an empty argument, so the
    /// arguments hold exactly the threshold number of signatures.
    ///
    /// # Errors
    ///
    /// [`NotEnoughSignatures`] if fewer keys than the threshold have a signature.
    pub fn spend_arguments<'a>(
        &self,
        signature_of: impl Fn(&PublicKey) -> Option<&'a [u8; SIGNATURE_BYTES]>,
    ) -> Result<Vec<&'a [u8]>, NotEnoughSignatures> {
        let mut used = 0;
        let mut arguments: Vec<&'a [u8]> = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            match signature_of(key) {
                Some(signature) if used < usize::from(self.required) => {
                    used += 1;
                    arguments.push(&signature[..]);
                }
                _ => arguments.push(&[][..]),
            }
        }
        if used < usize::from(self.required) {
            return Err(NotEnoughSignatures {
                found: used,
                required: self.required,
            });
        }
        arguments.reverse();
        Ok(arguments)
    }
}

/// Strategies for threshold bodies.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use alloc::vec::Vec;

    use proptest::{collection, prelude::*};

    use zcash_script::script;

    use super::{
        MAX_KEYS, MIN_KEYS, PublicKey, ThresholdBody, ThresholdBodyError, template_in_order,
    };
    use crate::bundle::pq::bonsai::PUBLIC_KEY_BYTES;

    /// Returns the threshold body that requires `required` signatures from `keys`, with the
    /// keys in the order given.
    ///
    /// [`ThresholdBody::new`] sorts the keys, as the draft Revision 1 of ZIP 48 requires.
    /// This builds the bodies with other key orders, which the consensus rules accept and a
    /// ZIP 48 signer refuses.
    ///
    /// # Panics
    ///
    /// Panics if `keys` and `required` are not a threshold body under the consensus rules:
    /// from 2 to 200 keys, and a threshold from 1 to the smaller of the number of keys and 20.
    pub fn threshold_body_in_order(required: u8, keys: &[PublicKey]) -> script::Code {
        template_in_order(required, keys).expect("the caller passes a valid threshold body")
    }

    /// Generates a threshold body with from [`MIN_KEYS`] to [`MAX_KEYS`] distinct keys and
    /// a threshold from 1 to the number of keys.
    ///
    /// The key bytes are not checked to be the output of key generation.
    pub fn arb_threshold_body() -> impl Strategy<Value = ThresholdBody> {
        collection::btree_set(any::<[u8; PUBLIC_KEY_BYTES]>(), MIN_KEYS..=MAX_KEYS)
            .prop_flat_map(|key_bytes| {
                let key_count =
                    u8::try_from(key_bytes.len()).expect("`MAX_KEYS` is at most `u8::MAX`");
                (1..=key_count, Just(key_bytes))
            })
            .prop_map(|(required, key_bytes)| {
                let keys = key_bytes
                    .into_iter()
                    .map(PublicKey::from_array)
                    .collect::<Vec<_>>();
                ThresholdBody::new(required, keys)
                    .expect("the keys are distinct, and their count and the threshold are valid")
            })
    }

    /// Generates a [`ThresholdBodyError`] of any variant, with arbitrary fields.
    pub fn arb_threshold_body_error() -> impl Strategy<Value = ThresholdBodyError> {
        prop_oneof![
            Just(ThresholdBodyError::NotThresholdBody),
            any::<usize>().prop_map(ThresholdBodyError::KeyCount),
            (any::<u8>(), any::<usize>())
                .prop_map(|(required, keys)| ThresholdBodyError::Required { required, keys }),
            Just(ThresholdBodyError::DuplicateKey),
        ]
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use proptest::prelude::*;
    use zcash_script::{
        Opcode,
        pattern::push_num,
        pq::MAX_BODY_BYTES,
        script::{self, Evaluable as _},
    };

    use super::{
        MAX_KEYS, NotEnoughSignatures, ThresholdBody, ThresholdBodyError,
        testing::threshold_body_in_order,
    };
    use crate::bundle::pq::bonsai::{PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES};

    /// The size of a key entry of the template: a push of the key and a check opcode.
    const ENTRY_BYTES: usize = PUBLIC_KEY_BYTES + 2;
    /// The longest shortest push of a threshold, which is at most `u8::MAX`.
    const MAX_THRESHOLD_PUSH_BYTES: usize = 3;
    /// The most key entries that a body holds with any threshold and `OP_NUMEQUAL`.
    const MOST_ENTRIES: usize = (MAX_BODY_BYTES - MAX_THRESHOLD_PUSH_BYTES - 1) / ENTRY_BYTES;

    fn key(id: u8) -> PublicKey {
        PublicKey::from_array([id; PUBLIC_KEY_BYTES])
    }

    /// Parses the script with the bytes `body`.
    fn parse(body: &[u8]) -> Result<ThresholdBody, ThresholdBodyError> {
        ThresholdBody::parse(&script::Code(body.to_vec()))
    }

    #[test]
    fn a_two_of_three_matches_the_zip_273_template() {
        let body = ThresholdBody::new(2, vec![key(0xc), key(0xa), key(0xb)]).unwrap();
        assert_eq!(body.keys(), [key(0xa), key(0xb), key(0xc)]);
        let bytes = body.to_body().0;
        // Three 42-byte key entries, `OP_2` and `OP_NUMEQUAL`, as in ZIP 273's 2-of-3.
        assert_eq!(bytes.len(), 128);
        let mut expected = Vec::new();
        for (id, opcode) in [(0xa, 0xba), (0xb, 0xbc), (0xc, 0xbc)] {
            expected.push(0x28);
            expected.extend_from_slice(&[id; PUBLIC_KEY_BYTES]);
            expected.push(opcode);
        }
        expected.extend_from_slice(&[0x52, 0x9c]);
        assert_eq!(bytes, expected);
        assert_eq!(parse(&bytes), Ok(body));
    }

    #[test]
    fn a_threshold_above_sixteen_uses_a_one_byte_push() {
        let keys: Vec<_> = (1..=20).map(key).collect();
        let body = ThresholdBody::new(17, keys).unwrap();
        let bytes = body.to_body().0;
        assert_eq!(&bytes[bytes.len() - 3..], &[0x01, 17, 0x9c]);
        assert_eq!(parse(&bytes), Ok(body));
    }

    #[test]
    fn parsing_keeps_the_order_of_the_body() {
        let sorted = ThresholdBody::new(1, vec![key(1), key(2)]).unwrap();
        let bytes = threshold_body_in_order(1, &[key(2), key(1)]).0;
        let parsed = parse(&bytes).unwrap();
        assert_eq!(parsed.keys(), [key(2), key(1)]);
        assert!(sorted.has_sorted_keys());
        assert!(!parsed.has_sorted_keys());
    }

    #[test]
    fn parsing_refuses_a_template_with_one_key() {
        // `<K1> OP_CHECKPQSIG OP_1 OP_NUMEQUAL`: the template with one key.
        let mut bytes = vec![0x28];
        bytes.extend_from_slice(&[1; PUBLIC_KEY_BYTES]);
        bytes.extend_from_slice(&[0xba, 0x51, 0x9c]);
        assert_eq!(parse(&bytes), Err(ThresholdBodyError::KeyCount(1)));
    }

    /// A script of the threshold template: an entry for each key, in the given order, then
    /// `threshold_push` and `OP_NUMEQUAL`. The script need not be a valid threshold body.
    fn template(keys: &[PublicKey], threshold_push: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (position, key) in keys.iter().enumerate() {
            bytes.push(0x28);
            bytes.extend_from_slice(key.as_bytes());
            // `OP_CHECKPQSIG` for the first key, `OP_CHECKPQSIGADD` for the others.
            bytes.push(if position == 0 { 0xba } else { 0xbc });
        }
        bytes.extend_from_slice(threshold_push);
        bytes.push(0x9c);
        bytes
    }

    #[test]
    fn parsing_checks_the_keys_and_the_threshold() {
        // `OP_1`, `OP_2` and `OP_3`.
        let (one, two, three) = ([0x51], [0x52], [0x53]);
        let valid = template(&[key(1), key(2)], &two);
        assert_eq!(parse(&valid), ThresholdBody::new(2, vec![key(1), key(2)]));
        // One key more than `MAX_KEYS`.
        let too_many: Vec<_> = (0..=20).map(key).collect();
        assert_eq!(
            parse(&template(&too_many, &one)),
            Err(ThresholdBodyError::KeyCount(MAX_KEYS + 1))
        );
        // A malformed key entry after `MAX_KEYS` keys makes the script no threshold body.
        // The 21st entry pushes 39 bytes.
        let mut malformed_last = template(&too_many[..MAX_KEYS], &one);
        let threshold_at = malformed_last.len() - one.len() - 1;
        let short_entry = [&[0x27][..], &[21; PUBLIC_KEY_BYTES - 1], &[0xbc]].concat();
        malformed_last.splice(threshold_at..threshold_at, short_entry);
        assert_eq!(
            parse(&malformed_last),
            Err(ThresholdBodyError::NotThresholdBody)
        );
        // A script with as many entries as a body can hold gives the count of its entries.
        // An entry is a push of a key and a check opcode.
        let entry_bytes = PUBLIC_KEY_BYTES + 2;
        let most_entries = (MAX_BODY_BYTES - one.len() - 1) / entry_bytes;
        let repeated = vec![key(1); most_entries];
        assert_eq!(
            parse(&template(&repeated, &one)),
            Err(ThresholdBodyError::KeyCount(most_entries))
        );
        // A script longer than a body can be is not read.
        let far_too_many = vec![key(1); most_entries + 1];
        assert_eq!(
            parse(&template(&far_too_many, &one)),
            Err(ThresholdBodyError::NotThresholdBody)
        );
        assert_eq!(
            parse(&template(&[key(1), key(1)], &one)),
            Err(ThresholdBodyError::DuplicateKey)
        );
        // A threshold of 3 for 2 keys.
        assert_eq!(
            parse(&template(&[key(1), key(2)], &three)),
            Err(ThresholdBodyError::Required {
                required: 3,
                keys: 2
            })
        );
    }

    proptest! {
        /// The key count is checked before the threshold, as `ThresholdBody::new` checks it.
        #[test]
        fn parsing_reports_too_many_keys_whatever_the_threshold(
            exp_key_count in (MAX_KEYS + 1)..=MOST_ENTRIES,
            required in (u8::try_from(MAX_KEYS).unwrap() + 1)..=u8::MAX,
        ) {
            let keys = vec![key(1); exp_key_count];
            let threshold_push =
                script::Component(vec![Opcode::PushValue(push_num(i64::from(required)))])
                    .to_bytes();

            let parsed = parse(&template(&keys, &threshold_push));

            prop_assert_eq!(parsed, Err(ThresholdBodyError::KeyCount(exp_key_count)));
        }
    }

    #[test]
    fn parsing_refuses_other_scripts() {
        let bytes = ThresholdBody::new(2, vec![key(1), key(2), key(3)])
            .unwrap()
            .to_body()
            .0;
        let not = Err(ThresholdBodyError::NotThresholdBody);
        assert_eq!(parse(&[]), not);
        assert_eq!(parse(&key(1).single_key_body()), not);
        let mut trailing = bytes.clone();
        trailing.push(0x9c);
        assert_eq!(parse(&trailing), not);
        let mut second_check = bytes.clone();
        second_check[2 * (PUBLIC_KEY_BYTES + 2) - 1] = 0xba;
        assert_eq!(parse(&second_check), not);
        // `<2>` written as a one-byte push instead of `OP_2`.
        let mut long_push = bytes[..bytes.len() - 2].to_vec();
        long_push.extend_from_slice(&[0x01, 2, 0x9c]);
        assert_eq!(parse(&long_push), not);
        let mut zero = bytes[..bytes.len() - 2].to_vec();
        zero.extend_from_slice(&[0x00, 0x9c]);
        assert_eq!(
            parse(&zero),
            Err(ThresholdBodyError::Required {
                required: 0,
                keys: 3
            })
        );
        // `OP_1 OP_NUMEQUAL`: a threshold with no key entry.
        assert_eq!(parse(&[0x51, 0x9c]), not);
        // The first key pushed with `OP_PUSHDATA1` instead of its direct push.
        let mut pushdata_key = vec![0x4c];
        pushdata_key.extend_from_slice(&bytes);
        assert_eq!(parse(&pushdata_key), not);
        // A key entry that pushes 39 bytes.
        let mut short_key = bytes.clone();
        short_key[0] = 0x27;
        short_key.remove(1);
        assert_eq!(parse(&short_key), not);
    }

    #[test]
    fn construction_checks_the_keys_and_the_threshold() {
        assert_eq!(
            ThresholdBody::new(1, vec![]),
            Err(ThresholdBodyError::KeyCount(0))
        );
        assert_eq!(
            ThresholdBody::new(1, vec![key(1)]),
            Err(ThresholdBodyError::KeyCount(1))
        );
        let too_many: Vec<_> = (0..=20).map(key).collect();
        assert_eq!(too_many.len(), MAX_KEYS + 1);
        assert_eq!(
            ThresholdBody::new(1, too_many),
            Err(ThresholdBodyError::KeyCount(MAX_KEYS + 1))
        );
        assert_eq!(
            ThresholdBody::new(1, vec![key(1), key(1)]),
            Err(ThresholdBodyError::DuplicateKey)
        );
        assert_eq!(
            ThresholdBody::new(0, vec![key(1), key(2)]),
            Err(ThresholdBodyError::Required {
                required: 0,
                keys: 2
            })
        );
        assert_eq!(
            ThresholdBody::new(3, vec![key(1), key(2)]),
            Err(ThresholdBodyError::Required {
                required: 3,
                keys: 2
            })
        );
    }

    /// The rows of the "Size and fees" table of the draft Revision 1 of ZIP 48: the
    /// threshold, the number of keys, the size of the body in bytes, and the size of the
    /// input script in bytes.
    const ZIP_48_SIZE_TABLE: [(u8, u8, usize, usize); 4] = [
        (2, 2, 86, 15_718),
        (2, 3, 128, 15_761),
        (3, 5, 212, 23_661),
        (20, 20, 843, 157_146),
    ];

    #[test]
    fn the_body_and_spend_sizes_match_the_size_table_of_zip_48() {
        for (required, key_count, exp_body_bytes, exp_input_script_bytes) in ZIP_48_SIZE_TABLE {
            let body = ThresholdBody::new(required, (1..=key_count).map(key).collect()).unwrap();

            let body_bytes = body.to_body().0.len();
            let input_script_bytes = body.spend_script_size();

            assert_eq!(body_bytes, exp_body_bytes);
            assert_eq!(input_script_bytes, exp_input_script_bytes);
        }
    }

    #[test]
    fn spend_script_size_matches_a_built_input_script() {
        for (required, count) in [(1, 2), (2, 3), (3, 5), (20, 20)] {
            let body = ThresholdBody::new(required, (1..=count).map(key).collect()).unwrap();
            let signature = [7; SIGNATURE_BYTES];
            let arguments = body.spend_arguments(|_| Some(&signature)).unwrap();
            let script = crate::bundle::pq::input_script(&arguments, &body.to_body()).unwrap();
            assert_eq!(body.spend_script_size(), script.0.0.len());
        }
    }

    #[test]
    fn spend_arguments_use_exactly_the_threshold_in_reverse_key_order() {
        let body = ThresholdBody::new(2, vec![key(1), key(2), key(3)]).unwrap();
        let signature = |id: u8| [id; SIGNATURE_BYTES];
        let (one, two, three) = (signature(1), signature(2), signature(3));
        // Keys 1 and 3 signed: the arguments are key 3, key 2 and key 1.
        let arguments = body
            .spend_arguments(|key| match key.as_bytes()[0] {
                1 => Some(&one),
                3 => Some(&three),
                _ => None,
            })
            .unwrap();
        assert_eq!(arguments, [&three[..], &[][..], &one[..]]);
        // All three signed: only the first two keys of the body are used.
        let arguments = body
            .spend_arguments(|key| match key.as_bytes()[0] {
                1 => Some(&one),
                2 => Some(&two),
                _ => Some(&three),
            })
            .unwrap();
        assert_eq!(arguments, [&[][..], &two[..], &one[..]]);
        assert_eq!(
            body.spend_arguments(|key| (key.as_bytes()[0] == 2).then_some(&two)),
            Err(NotEnoughSignatures {
                found: 1,
                required: 2
            })
        );
    }
}
