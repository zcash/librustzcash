//! Post-quantum P2SH full viewing key items, as specified in [ZIP 316].
//!
//! [ZIP 316]: https://zips.z.cash/zip-0316

use alloc::vec::Vec;
use core::fmt;

use zcash_encoding::CompactSize;

use super::Zip273Scheme;

/// The length in bytes of the key data of one entry of a single-key item for the Bonsai
/// scheme, which ZIP 316 defines as one external public key.
const SINGLE_KEY_ENTRY_LEN: u64 = 40;

/// The length in bytes of the scheme and the script pattern, which come before the entry
/// count.
const SCHEME_AND_PATTERN_LEN: usize = 2;

/// The identifier of a script pattern within a post-quantum P2SH full viewing key item.
///
/// A script pattern says how to construct the script of each receiver from the key data of
/// the item. Every byte value is a well-formed identifier. A consumer accepts an item with a
/// script pattern that it does not know, and must then report that it cannot scan for the
/// receivers of the item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Zip273ScriptPattern(u8);

impl Zip273ScriptPattern {
    /// Scripts that check a signature of one key.
    pub const SINGLE_KEY: Zip273ScriptPattern = Zip273ScriptPattern(0);

    /// Threshold scripts, as specified in [ZIP 48] Revision 1.
    ///
    /// [ZIP 48]: https://zips.z.cash/zip-0048
    pub const ZIP48_THRESHOLD: Zip273ScriptPattern = Zip273ScriptPattern(1);

    /// Constructs a script pattern identifier from its encoding.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `value`: the script pattern byte of a full viewing key item.
    ///
    /// Outputs: the identifier that `value` encodes.
    ///
    /// Side effects: None.
    pub const fn from_u8(value: u8) -> Self {
        Zip273ScriptPattern(value)
    }

    /// Returns the encoding of this script pattern identifier.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the script pattern byte that encodes this identifier.
    ///
    /// Side effects: None.
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

/// Errors in the structure of a post-quantum P2SH full viewing key item.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zip273FvkError {
    /// The data ends before the end of the entry count, or the entry count does not have
    /// its shortest encoding.
    MalformedHeader,
    /// The entry count is zero, or is greater than [`Zip273Fvk::MAX_ENTRIES`].
    EntryCount(u64),
    /// The item holds no key data.
    NoKeyData,
    /// The length of the key data of a single-key item does not match the entry count.
    KeyDataLength {
        /// The length in bytes that the entry count requires.
        expected: u64,
        /// The length in bytes of the key data.
        actual: usize,
    },
}

impl fmt::Display for Zip273FvkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Zip273FvkError::MalformedHeader => {
                write!(f, "the item header is truncated or not canonical")
            }
            Zip273FvkError::EntryCount(count) => write!(
                f,
                "entry count {count} is outside the range 1..={}",
                Zip273Fvk::MAX_ENTRIES
            ),
            Zip273FvkError::NoKeyData => write!(f, "the item holds no key data"),
            Zip273FvkError::KeyDataLength { expected, actual } => write!(
                f,
                "the key data has {actual} bytes, but the entry count requires {expected}"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Zip273FvkError {}

/// A post-quantum P2SH full viewing key item, which a Revision 2 Unified Full Viewing Key
/// can hold.
///
/// The item holds the public keys of a list of post-quantum P2SH receivers, and the script
/// pattern that a consumer needs to construct the script of each receiver.
///
/// This type guarantees the structure of the item, and that the key data of a Bonsai
/// single-key item has the length that the entry count requires. It does not interpret
/// other key data. In particular, a consumer of a ZIP 48 threshold item must decode the
/// policy in [`Self::key_data`], and must check that the policy matches the network, the
/// scheme, the entry count and the index mapping of the viewing key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Zip273Fvk {
    /// The number of entries that `encoding` declares.
    entry_count: u32,
    /// The data of the item, including its header.
    encoding: Vec<u8>,
}

impl Zip273Fvk {
    /// The largest number of receivers that an item can describe.
    pub const MAX_ENTRIES: u32 = 1 << 31;

    /// Constructs an item from its parts.
    ///
    /// Preconditions: ZIP 316 or a later ZIP defines the pair of `scheme` and
    /// `script_pattern`, because ZIP 316 forbids a producer to use any other pair.
    ///
    /// Inputs:
    /// - `scheme`: the signature scheme of the receivers.
    /// - `script_pattern`: the pattern of the scripts of the receivers.
    /// - `entry_count`: the number of receivers.
    /// - `key_data`: the key data that ZIP 316 specifies for `scheme` and
    ///   `script_pattern`.
    ///
    /// Outputs: the item. Returns an error if `entry_count` is out of range, if `key_data`
    /// is empty, or if `key_data` does not have the length that `entry_count` requires for
    /// a Bonsai single-key item.
    ///
    /// Side effects: None.
    pub fn from_parts(
        scheme: Zip273Scheme,
        script_pattern: Zip273ScriptPattern,
        entry_count: u32,
        key_data: &[u8],
    ) -> Result<Self, Zip273FvkError> {
        check_structure(
            scheme,
            script_pattern,
            u64::from(entry_count),
            key_data.len(),
        )?;

        let mut encoding = vec![scheme.to_u8(), script_pattern.to_u8()];
        CompactSize::write_unbounded(&mut encoding, u64::from(entry_count))
            .expect("writing to a Vec cannot fail");
        encoding.extend_from_slice(key_data);
        Ok(Zip273Fvk {
            entry_count,
            encoding,
        })
    }

    /// Constructs an item from its encoding as the data of a Unified Full Viewing Key item.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `data`: the scheme byte, the script pattern byte, the entry count, and then the key
    ///   data.
    ///
    /// Outputs: the item. Returns an error if the header is malformed, if the entry count is
    /// out of range, if there is no key data, or if the key data does not have the length
    /// that the entry count requires for a Bonsai single-key item. An unknown scheme or
    /// script pattern is not an error.
    ///
    /// Side effects: None.
    pub fn from_bytes(data: &[u8]) -> Result<Self, Zip273FvkError> {
        let (header, rest) = data
            .split_first_chunk::<SCHEME_AND_PATTERN_LEN>()
            .ok_or(Zip273FvkError::MalformedHeader)?;
        let [scheme, script_pattern] = *header;

        // The entry count can exceed the limit that `CompactSize::read` applies.
        let mut key_data = rest;
        let declared_count = CompactSize::read_unbounded(&mut key_data)
            .map_err(|_| Zip273FvkError::MalformedHeader)?;
        let entry_count = check_structure(
            Zip273Scheme::from_u8(scheme),
            Zip273ScriptPattern(script_pattern),
            declared_count,
            key_data.len(),
        )?;

        Ok(Zip273Fvk {
            entry_count,
            encoding: data.to_vec(),
        })
    }

    /// Returns the signature scheme of the receivers.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the scheme.
    ///
    /// Side effects: None.
    pub fn scheme(&self) -> Zip273Scheme {
        Zip273Scheme::from_u8(self.encoding[0])
    }

    /// Returns the pattern of the scripts of the receivers.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the script pattern.
    ///
    /// Side effects: None.
    pub fn script_pattern(&self) -> Zip273ScriptPattern {
        Zip273ScriptPattern(self.encoding[1])
    }

    /// Returns the number of receivers that this item describes.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the entry count, in the range `1..=`[`Self::MAX_ENTRIES`]. For key data that
    /// this type does not interpret, this is the count that the producer declared.
    ///
    /// Side effects: None.
    pub fn entry_count(&self) -> u32 {
        self.entry_count
    }

    /// Returns the key data of this item, which follows the entry count.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the key data, which is not empty. For a Bonsai single-key item, this is one
    /// 40-byte public key for each receiver. For a Bonsai threshold item, this is a `Z48P`
    /// policy encoding of ZIP 48.
    ///
    /// Side effects: None.
    pub fn key_data(&self) -> &[u8] {
        let count_len = CompactSize::serialized_size(self.entry_count as usize);
        &self.encoding[SCHEME_AND_PATTERN_LEN + count_len..]
    }

    /// Returns the encoding of this item as the data of a Unified Full Viewing Key item.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the scheme byte, the script pattern byte, the entry count, and then the key
    /// data.
    ///
    /// Side effects: None.
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoding
    }

    /// Returns whether this item describes ZIP 48 threshold receivers. A Unified Address
    /// that holds such a receiver holds no other receiver.
    pub(super) fn is_zip48_threshold(&self) -> bool {
        (self.scheme(), self.script_pattern())
            == (Zip273Scheme::BONSAI, Zip273ScriptPattern::ZIP48_THRESHOLD)
    }
}

/// Checks the entry count and the length of the key data of an item, before the caller
/// allocates space for the item.
///
/// Preconditions: None.
///
/// Inputs:
/// - `scheme`: the signature scheme of the receivers.
/// - `script_pattern`: the pattern of the scripts of the receivers.
/// - `declared_count`: the entry count in the header of the item.
/// - `key_data_len`: the length in bytes of the key data.
///
/// Outputs: the entry count. Returns an error if `declared_count` is out of range, if
/// `key_data_len` is zero, or if `key_data_len` is not the length that `declared_count`
/// requires for a Bonsai single-key item.
///
/// Side effects: None.
fn check_structure(
    scheme: Zip273Scheme,
    script_pattern: Zip273ScriptPattern,
    declared_count: u64,
    key_data_len: usize,
) -> Result<u32, Zip273FvkError> {
    let entry_count = u32::try_from(declared_count)
        .ok()
        .filter(|count| (1..=Zip273Fvk::MAX_ENTRIES).contains(count))
        .ok_or(Zip273FvkError::EntryCount(declared_count))?;

    if key_data_len == 0 {
        return Err(Zip273FvkError::NoKeyData);
    }

    if (scheme, script_pattern) == (Zip273Scheme::BONSAI, Zip273ScriptPattern::SINGLE_KEY) {
        // The product is at most 40 * 2^31, so it cannot overflow.
        let expected = SINGLE_KEY_ENTRY_LEN * u64::from(entry_count);
        if key_data_len as u64 != expected {
            return Err(Zip273FvkError::KeyDataLength {
                expected,
                actual: key_data_len,
            });
        }
    }

    Ok(entry_count)
}

/// The output omits the key data, because the keys identify the payment addresses of one
/// wallet.
impl fmt::Debug for Zip273Fvk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Zip273Fvk")
            .field("scheme", &self.scheme())
            .field("script_pattern", &self.script_pattern())
            .field("entry_count", &self.entry_count)
            .field("key_data", &"...")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use proptest::prelude::*;

    use super::{SINGLE_KEY_ENTRY_LEN, Zip273Fvk, Zip273FvkError, Zip273ScriptPattern};
    use crate::unified::{Zip273Scheme, address::testing::arb_zip273_fvk};

    /// A script pattern that no ZIP assigns.
    const UNASSIGNED_PATTERN: Zip273ScriptPattern = Zip273ScriptPattern::from_u8(0xFF);

    proptest! {
        #[test]
        fn an_item_survives_its_encoding_and_its_parts(exp_item in arb_zip273_fvk()) {
            let decoded = Zip273Fvk::from_bytes(exp_item.as_bytes());
            let rebuilt = Zip273Fvk::from_parts(
                exp_item.scheme(),
                exp_item.script_pattern(),
                exp_item.entry_count(),
                exp_item.key_data(),
            );

            prop_assert_eq!(decoded.as_ref(), Ok(&exp_item));
            prop_assert_eq!(rebuilt.as_ref(), Ok(&exp_item));
        }

        #[test]
        fn single_key_data_of_another_length_is_rejected(
            entry_count in 1u32..=8,
            actual in 1usize..=400,
        ) {
            let expected = SINGLE_KEY_ENTRY_LEN * u64::from(entry_count);
            let result = Zip273Fvk::from_parts(
                Zip273Scheme::BONSAI,
                Zip273ScriptPattern::SINGLE_KEY,
                entry_count,
                &vec![0; actual],
            );

            if actual as u64 == expected {
                prop_assert!(result.is_ok());
            } else {
                prop_assert_eq!(
                    result,
                    Err(Zip273FvkError::KeyDataLength { expected, actual })
                );
            }
        }
    }

    #[test]
    fn a_truncated_or_non_canonical_header_is_rejected() {
        let malformed: [&[u8]; 6] = [
            &[],
            &[1],
            &[1, 1],
            // A two-byte count without its second byte.
            &[1, 1, 0xFD, 1],
            // The count 1, encoded in two bytes and in four bytes.
            &[1, 1, 0xFD, 1, 0, 9],
            &[1, 1, 0xFE, 1, 0, 0, 0, 9],
        ];
        for data in malformed {
            assert_eq!(
                Zip273Fvk::from_bytes(data),
                Err(Zip273FvkError::MalformedHeader),
                "{data:?}"
            );
        }
    }

    #[test]
    fn an_entry_count_is_accepted_only_from_1_to_2_pow_31() {
        let with_count = |count| {
            Zip273Fvk::from_parts(Zip273Scheme::BONSAI, UNASSIGNED_PATTERN, count, &[9])
                .map(|item| (item.entry_count(), item.key_data().to_vec()))
        };

        assert_eq!(with_count(0), Err(Zip273FvkError::EntryCount(0)));
        for count in [1, 252, 253, 0xFFFF, 0x1_0000, Zip273Fvk::MAX_ENTRIES] {
            assert_eq!(with_count(count), Ok((count, vec![9])));
        }
        let excessive = Zip273Fvk::MAX_ENTRIES + 1;
        assert_eq!(
            with_count(excessive),
            Err(Zip273FvkError::EntryCount(u64::from(excessive)))
        );

        // A count that does not fit in a `u32`.
        let mut data = vec![1, UNASSIGNED_PATTERN.to_u8(), 0xFF];
        data.extend(u64::MAX.to_le_bytes());
        data.push(9);
        assert_eq!(
            Zip273Fvk::from_bytes(&data),
            Err(Zip273FvkError::EntryCount(u64::MAX))
        );
    }

    #[test]
    fn an_item_without_key_data_is_rejected() {
        for pattern in [
            Zip273ScriptPattern::SINGLE_KEY,
            Zip273ScriptPattern::ZIP48_THRESHOLD,
            UNASSIGNED_PATTERN,
        ] {
            assert_eq!(
                Zip273Fvk::from_parts(Zip273Scheme::BONSAI, pattern, 1, &[]),
                Err(Zip273FvkError::NoKeyData)
            );
        }
    }

    #[test]
    fn an_item_of_an_unknown_scheme_or_pattern_keeps_its_data_opaque() {
        let unknown_scheme = Zip273Scheme::from_u8(0xFF);
        // The length is not a multiple of the length of a Bonsai key.
        let key_data: Vec<u8> = (0..7).collect();
        for (scheme, pattern) in [
            (unknown_scheme, Zip273ScriptPattern::SINGLE_KEY),
            (Zip273Scheme::BONSAI, UNASSIGNED_PATTERN),
        ] {
            let item = Zip273Fvk::from_parts(scheme, pattern, 3, &key_data).unwrap();
            assert_eq!(item.scheme(), scheme);
            assert_eq!(item.script_pattern(), pattern);
            assert_eq!(item.key_data(), key_data);
        }
    }

    #[test]
    fn debug_output_omits_the_key_data() {
        let item =
            Zip273Fvk::from_parts(Zip273Scheme::BONSAI, UNASSIGNED_PATTERN, 1, &[77]).unwrap();
        assert_eq!(
            format!("{item:?}"),
            "Zip273Fvk { scheme: Zip273Scheme(1), script_pattern: Zip273ScriptPattern(255), \
             entry_count: 1, key_data: \"...\" }"
        );
    }
}
