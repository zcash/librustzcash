//! Implementation of [ZIP 316](https://zips.z.cash/zip-0316) Unified Addresses and Viewing Keys.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp;
use core::convert::{TryFrom, TryInto};
use core::fmt;
use core::num::TryFromIntError;

#[cfg(feature = "std")]
use std::error::Error;

use bech32::{Bech32m, Checksum, Hrp, primitives::decode::CheckedHrpstring};

use zcash_protocol::consensus::NetworkType;

pub(crate) mod address;
pub(crate) mod fvk;
pub(crate) mod ivk;
mod revision;
mod zip273;
mod zip273_fvk;
mod zip273_index;

pub use address::{Address, Receiver};
pub use fvk::{Fvk, Ufvk};
pub use ivk::{Ivk, Uivk};
pub use revision::Revision;
pub use zip273::{Zip273Receiver, Zip273Receivers, Zip273Scheme};
pub use zip273_fvk::{Zip273Fvk, Zip273FvkError, Zip273ScriptPattern};
pub use zip273_index::{Zip273IndexMapping, Zip273IndexMappingError, Zip273IndexRecord};

#[cfg(feature = "test-dependencies")]
pub use address::testing;

const PADDING_LEN: usize = 16;

/// Typecodes for data items (receivers / viewing keys).
///
/// The derived ordering places every `Unknown` typecode after every known typecode.
/// A decoder can return an `Unknown` typecode that holds the value of a known typecode,
/// such as `Unknown(0x01)` in a Revision 0 viewing key. The derived ordering therefore
/// does not always match ascending typecode value, which is the canonical encoding
/// order of items. To compare typecodes in encoding order, compare their `u32` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataTypecode {
    /// A transparent P2PKH address, FVK, or IVK encoding as specified in [ZIP 316].
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    P2pkh,
    /// In an address, a transparent P2SH address as specified in [ZIP 316].
    ///
    /// In a Revision 2 viewing key, a P2SH viewing key item: the encoding of a [BIP 388]
    /// wallet policy, whose descriptor template and key information vector together
    /// determine the redeem script a P2SH receiver is derived from. Revision 0 assigns
    /// this typecode no meaning in a viewing key.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    /// [BIP 388]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki
    P2sh,
    /// A Sapling raw address, FVK, or IVK encoding as specified in [ZIP 316].
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    Sapling,
    /// An Orchard raw address, FVK, or IVK encoding as specified in [ZIP 316].
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    Orchard,
    /// In an address, a post-quantum pay-to-script-hash receiver for post-quantum output
    /// format 0, as specified in [ZIP 273]. This is a transparent receiver.
    ///
    /// In a Revision 2 incoming viewing key, a list of such receivers. In a Revision 2
    /// full viewing key, the public keys and the script pattern of such receivers, as
    /// specified in [ZIP 316]. A Revision 0 viewing key cannot hold an item of this
    /// typecode, and a decoder rejects a key that does.
    ///
    /// A producer must not put an item of this typecode in a Revision 0 address. A
    /// consumer accepts a Revision 0 address that holds the item beside an Orchard item,
    /// if the address is otherwise valid.
    ///
    /// A container that holds an item of this typecode cannot also hold a Sapling item. An
    /// address that holds an item of this typecode cannot also hold a P2PKH or P2SH item. A
    /// viewing key can hold one P2PKH or P2SH item beside it, if the key also holds a
    /// [`MetadataItem::Zip273IndexMapping`].
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    Zip273,
    /// An unknown data typecode.
    Unknown(u32),
}

impl DataTypecode {
    /// Returns whether an item of this typecode is a transparent item. A Revision 2
    /// Unified Address that holds a transparent item has the `tu` prefix of [ZIP 316].
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: `true` for the P2PKH, P2SH and post-quantum P2SH typecodes, and `false`
    /// for every other typecode.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn is_transparent(&self) -> bool {
        match self {
            DataTypecode::P2pkh | DataTypecode::P2sh => true,
            DataTypecode::Zip273 => true,
            DataTypecode::Sapling | DataTypecode::Orchard | DataTypecode::Unknown(_) => false,
        }
    }

    /// Compares two typecodes by the order in which a sender prefers their receivers.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `a`, `b`: the typecodes to compare.
    ///
    /// Outputs: [`cmp::Ordering::Less`] if a sender prefers a receiver of typecode `a`
    /// to a receiver of typecode `b`, [`cmp::Ordering::Greater`] if the sender prefers
    /// `b` to `a`, and [`cmp::Ordering::Equal`] if `a` equals `b`. The order is Orchard,
    /// Sapling, post-quantum P2SH, P2SH, P2PKH, and then the unknown typecodes in
    /// descending typecode order.
    ///
    /// Side effects: None.
    pub fn preference_order(a: &Self, b: &Self) -> cmp::Ordering {
        use DataTypecode::*;
        match (a, b) {
            (Orchard, Orchard) | (Sapling, Sapling) | (P2sh, P2sh) | (P2pkh, P2pkh) => {
                cmp::Ordering::Equal
            }
            (Zip273, Zip273) => cmp::Ordering::Equal,

            (Unknown(a), Unknown(b)) => b.cmp(a),

            (Orchard, _) => cmp::Ordering::Less,
            (_, Orchard) => cmp::Ordering::Greater,

            (Sapling, _) => cmp::Ordering::Less,
            (_, Sapling) => cmp::Ordering::Greater,

            (Zip273, _) => cmp::Ordering::Less,
            (_, Zip273) => cmp::Ordering::Greater,

            (P2sh, _) => cmp::Ordering::Less,
            (_, P2sh) => cmp::Ordering::Greater,

            (P2pkh, _) => cmp::Ordering::Less,
            (_, P2pkh) => cmp::Ordering::Greater,
        }
    }
}

impl From<DataTypecode> for u32 {
    fn from(t: DataTypecode) -> Self {
        match t {
            DataTypecode::P2pkh => 0x00,
            DataTypecode::P2sh => 0x01,
            DataTypecode::Sapling => 0x02,
            DataTypecode::Orchard => 0x03,
            DataTypecode::Zip273 => 0x04,
            DataTypecode::Unknown(tc) => tc,
        }
    }
}

/// Typecodes for metadata items (0xC0..=0xFC).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MetadataTypecode {
    /// Viewing key birthday height (typecode 0xC0). 4-byte little-endian block height.
    BirthdayHeight,
    /// Expiry height (typecode 0xE0). 4-byte little-endian block height.
    ExpiryHeight,
    /// Expiry time (typecode 0xE1). 8-byte little-endian Unix timestamp.
    ExpiryTime,
    /// Index mapping of a post-quantum P2SH viewing key item (typecode 0xE2). A sequence of
    /// 8-byte records.
    Zip273IndexMapping,
    /// An unknown metadata typecode.
    Unknown(u32),
}

impl MetadataTypecode {
    /// Returns whether [ZIP 316] requires a reader to understand a metadata item of this
    /// type. A reader that does not understand such an item must reject the container
    /// that holds it, so the item cannot be dropped without changing the meaning of the
    /// container.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn is_must_understand(&self) -> bool {
        u32::from(*self) >= MUST_UNDERSTAND_METADATA_MIN
    }
}

impl From<MetadataTypecode> for u32 {
    fn from(t: MetadataTypecode) -> Self {
        match t {
            MetadataTypecode::BirthdayHeight => 0xC0,
            MetadataTypecode::ExpiryHeight => 0xE0,
            MetadataTypecode::ExpiryTime => 0xE1,
            MetadataTypecode::Zip273IndexMapping => 0xE2,
            MetadataTypecode::Unknown(tc) => tc,
        }
    }
}

/// The known Receiver and Viewing Key types.
///
/// This typecode covers both data items (receivers, viewing keys) and metadata items
/// as defined in [ZIP 316](https://zips.z.cash/zip-0316).
///
/// The typecodes `0xFFFA..=0xFFFF` reserved for experiments are currently not
/// distinguished from unknown values, and will be parsed as [`Typecode::Data`]`(`[`DataTypecode::Unknown`]`)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Typecode {
    /// A data item (receiver or viewing key).
    Data(DataTypecode),
    /// A metadata item.
    Metadata(MetadataTypecode),
}

// Convenience associated constants for backward compatibility.
impl Typecode {
    /// P2PKH data typecode.
    pub const P2PKH: Typecode = Typecode::Data(DataTypecode::P2pkh);
    /// P2SH data typecode.
    pub const P2SH: Typecode = Typecode::Data(DataTypecode::P2sh);
    /// Sapling data typecode.
    pub const SAPLING: Typecode = Typecode::Data(DataTypecode::Sapling);
    /// Orchard data typecode.
    pub const ORCHARD: Typecode = Typecode::Data(DataTypecode::Orchard);
    /// Post-quantum P2SH data typecode.
    pub const ZIP273: Typecode = Typecode::Data(DataTypecode::Zip273);
}

impl From<DataTypecode> for Typecode {
    fn from(tc: DataTypecode) -> Self {
        Typecode::Data(tc)
    }
}

impl From<MetadataTypecode> for Typecode {
    fn from(tc: MetadataTypecode) -> Self {
        Typecode::Metadata(tc)
    }
}

/// Boundary between "SHOULD-understand" (unknown) metadata and "MUST-understand" metadata.
const MUST_UNDERSTAND_METADATA_MIN: u32 = 0xE0;
/// Maximum metadata typecode value. Values >= 0xFD are reserved.
const METADATA_TYPECODE_MAX: u32 = 0xFC;
/// Minimum metadata typecode value.
const METADATA_TYPECODE_MIN: u32 = 0xC0;

impl Typecode {
    /// Returns the numeric typecode value.
    pub fn typecode_value(&self) -> u32 {
        match self {
            Typecode::Data(tc) => u32::from(*tc),
            Typecode::Metadata(tc) => u32::from(*tc),
        }
    }

    pub fn preference_order(a: &Self, b: &Self) -> cmp::Ordering {
        match (a, b) {
            // Data items always have preference over metadata.
            (Typecode::Data(_), Typecode::Metadata(_)) => cmp::Ordering::Less,
            (Typecode::Metadata(_), Typecode::Data(_)) => cmp::Ordering::Greater,

            // Metadata items: order by typecode.
            (Typecode::Metadata(a), Typecode::Metadata(b)) => u32::from(*a).cmp(&u32::from(*b)),

            (Typecode::Data(a), Typecode::Data(b)) => DataTypecode::preference_order(a, b),
        }
    }

    pub fn encoding_order(a: &Self, b: &Self) -> cmp::Ordering {
        a.typecode_value().cmp(&b.typecode_value())
    }

    pub fn is_transparent_data(&self) -> bool {
        match self {
            Typecode::Data(tc) => tc.is_transparent(),
            Typecode::Metadata(_) => false,
        }
    }
}

impl TryFrom<u32> for Typecode {
    type Error = ParseError;

    fn try_from(typecode: u32) -> Result<Self, Self::Error> {
        match typecode {
            0x00 => Ok(Typecode::Data(DataTypecode::P2pkh)),
            0x01 => Ok(Typecode::Data(DataTypecode::P2sh)),
            0x02 => Ok(Typecode::Data(DataTypecode::Sapling)),
            0x03 => Ok(Typecode::Data(DataTypecode::Orchard)),
            0x04 => Ok(Typecode::Data(DataTypecode::Zip273)),
            0x05..=0xBF => Ok(Typecode::Data(DataTypecode::Unknown(typecode))),
            tc @ METADATA_TYPECODE_MIN..=METADATA_TYPECODE_MAX => {
                match tc {
                    0xC0 => Ok(Typecode::Metadata(MetadataTypecode::BirthdayHeight)),
                    0xE0 => Ok(Typecode::Metadata(MetadataTypecode::ExpiryHeight)),
                    0xE1 => Ok(Typecode::Metadata(MetadataTypecode::ExpiryTime)),
                    0xE2 => Ok(Typecode::Metadata(MetadataTypecode::Zip273IndexMapping)),
                    // 0xC1..=0xDF: unknown SHOULD-understand metadata
                    // 0xE3..=0xFC: unknown MUST-understand metadata
                    _ => Ok(Typecode::Metadata(MetadataTypecode::Unknown(tc))),
                }
            }
            0xFD..=0x02000000 => Ok(Typecode::Data(DataTypecode::Unknown(typecode))),
            0x02000001..=u32::MAX => Err(ParseError::InvalidTypecodeValue(u64::from(typecode))),
        }
    }
}

impl From<Typecode> for u32 {
    fn from(t: Typecode) -> Self {
        t.typecode_value()
    }
}

impl TryFrom<Typecode> for usize {
    type Error = TryFromIntError;
    fn try_from(t: Typecode) -> Result<Self, Self::Error> {
        u32::from(t).try_into()
    }
}

/// A parsed metadata item.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MetadataItem {
    /// The height of the first block that a user of a viewing key should scan in order to
    /// detect funds, encoded as a 4-byte little-endian block height. A unified viewing key
    /// can hold this item; a Unified Address cannot.
    BirthdayHeight(u32),
    /// An expiry height, encoded as a 4-byte little-endian block height.
    ExpiryHeight(u32),
    /// An expiry time, encoded as an 8-byte little-endian Unix timestamp.
    ExpiryTime(u64),
    /// The mapping from diversifier indices to entries of the post-quantum P2SH item of a
    /// viewing key. Only a Revision 2 viewing key that holds a post-quantum P2SH item can
    /// hold this item.
    ///
    /// Software that copies a viewing key must copy this item. Without this item, the
    /// holder of the copy may issue an address for every entry of the post-quantum P2SH
    /// item.
    Zip273IndexMapping(Zip273IndexMapping),
    /// An unknown metadata item.
    Unknown { typecode: u32, data: Vec<u8> },
}

impl MetadataItem {
    /// Returns the typecode for this metadata item.
    pub fn typecode(&self) -> MetadataTypecode {
        match self {
            MetadataItem::BirthdayHeight(_) => MetadataTypecode::BirthdayHeight,
            MetadataItem::ExpiryHeight(_) => MetadataTypecode::ExpiryHeight,
            MetadataItem::ExpiryTime(_) => MetadataTypecode::ExpiryTime,
            MetadataItem::Zip273IndexMapping(_) => MetadataTypecode::Zip273IndexMapping,
            MetadataItem::Unknown { typecode, .. } => MetadataTypecode::Unknown(*typecode),
        }
    }

    /// Returns the raw data bytes for this metadata item.
    pub fn data(&self) -> Vec<u8> {
        match self {
            MetadataItem::BirthdayHeight(h) => h.to_le_bytes().to_vec(),
            MetadataItem::ExpiryHeight(h) => h.to_le_bytes().to_vec(),
            MetadataItem::ExpiryTime(t) => t.to_le_bytes().to_vec(),
            MetadataItem::Zip273IndexMapping(mapping) => mapping.to_bytes(),
            MetadataItem::Unknown { data, .. } => data.clone(),
        }
    }

    /// Returns the combined typecode for this metadata item.
    pub fn combined_typecode(&self) -> Typecode {
        Typecode::Metadata(self.typecode())
    }
}

/// An item within a unified container, which can be either a data item or a metadata item.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Uitem<T> {
    /// A data item (receiver or viewing key).
    Data(T),
    /// A metadata item.
    Metadata(MetadataItem),
}

impl<T: private::SealedItem> Uitem<T> {
    /// Compares items by the canonical encoding order of a unified container:
    /// ascending typecode value, with ties broken by the raw item data.
    pub(crate) fn encoding_order(a: &Self, b: &Self) -> cmp::Ordering {
        fn typecode_value<T: private::SealedItem>(item: &Uitem<T>) -> u32 {
            match item {
                Uitem::Data(d) => u32::from(d.typecode()),
                Uitem::Metadata(m) => u32::from(m.typecode()),
            }
        }

        typecode_value(a)
            .cmp(&typecode_value(b))
            .then_with(|| match (a, b) {
                (Uitem::Data(a), Uitem::Data(b)) => a.data().cmp(b.data()),
                (Uitem::Metadata(a), Uitem::Metadata(b)) => a.data().cmp(&b.data()),
                // The typecode ranges for data and metadata items are disjoint, so
                // items with equal typecodes are of the same kind.
                _ => cmp::Ordering::Equal,
            })
    }
}

/// The kinds of unified viewing key container in which a P2SH viewing key item can
/// occur, determining the multipath notation its descriptor template must use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum P2shItemKind {
    /// An item in a Unified Full Viewing Key, whose descriptor template must use the
    /// `/**` multipath notation for each key placeholder.
    FullViewing,
    /// An item in a Unified Incoming Viewing Key, whose descriptor template must use the
    /// `/*` notation for each key placeholder.
    IncomingViewing,
}

/// Errors in the structure of a ZIP 316 Revision 2 P2SH viewing key item.
///
/// The item payload encodes a [BIP 388] wallet policy: a descriptor template followed by
/// a vector of key information entries. Only the structure of the payload is validated;
/// full validation of the descriptor template against the BIP 388 grammar is the
/// responsibility of consumers that interpret the policy.
///
/// [BIP 388]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2shItemError {
    /// The item payload is not a well-formed encoding of a descriptor template and key
    /// information vector.
    Malformed,
    /// The descriptor template is not US-ASCII.
    TemplateEncoding,
    /// The key placeholders in the descriptor template do not correspond one-to-one
    /// with the entries of the key information vector.
    PlaceholderCount {
        /// The number of `@N` key placeholders in the descriptor template.
        placeholders: usize,
        /// The number of entries in the key information vector.
        keys: usize,
    },
    /// A key placeholder is not followed by the multipath notation required for the
    /// containing key kind (`/**` in a UFVK, `/*` in a UIVK).
    Multipath,
}

impl fmt::Display for P2shItemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            P2shItemError::Malformed => {
                write!(f, "malformed wallet policy container encoding")
            }
            P2shItemError::TemplateEncoding => {
                write!(f, "descriptor template is not US-ASCII")
            }
            P2shItemError::PlaceholderCount { placeholders, keys } => {
                write!(
                    f,
                    "template has {placeholders} key placeholders but {keys} key entries"
                )
            }
            P2shItemError::Multipath => {
                write!(
                    f,
                    "a key placeholder does not use the required multipath notation"
                )
            }
        }
    }
}

#[cfg(feature = "std")]
impl Error for P2shItemError {}

/// An error while attempting to parse a string as a Zcash address.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The unified container contains both P2PKH and P2SH items.
    BothP2phkAndP2sh,
    /// The unified container contains a duplicated typecode.
    DuplicateTypecode(Typecode),
    /// The parsed typecode exceeds the maximum allowed CompactSize value.
    InvalidTypecodeValue(u64),
    /// The string is an invalid encoding.
    InvalidEncoding(String),
    /// The items in the unified container are not in typecode order.
    InvalidTypecodeOrder,
    /// The Revision 0 unified container contains no Sapling or Orchard item. Items of
    /// unrecognised types do not satisfy this requirement.
    OnlyTransparent,
    /// The string is not Bech32m encoded, and so cannot be a unified address.
    NotUnified,
    /// The Bech32m string has an unrecognized human-readable prefix.
    UnknownPrefix(String),
    /// A MUST-understand metadata typecode was encountered that this implementation
    /// does not recognize.
    NotUnderstood(u32),
    /// A transparent receiver was found in a Revision 2 Unified Address.
    TransparentReceiverInR2Address,
    /// The unified container has no data items.
    NoDataItems,
    /// A metadata item has an invalid length.
    InvalidMetadataLength {
        typecode: u32,
        expected: usize,
        actual: usize,
    },
    /// A P2SH viewing key item is structurally invalid.
    InvalidP2shItem(P2shItemError),
    /// An item has a typecode that the container's revision does not define.
    NotDefinedInRevision {
        typecode: Typecode,
        revision: Revision,
    },
    /// The raw encoding of the container plus its 16 bytes of padding has this length in
    /// bytes, which is outside the range [`f4jumble::VALID_LENGTH`] that F4Jumble accepts.
    InvalidEncodedLength(usize),
    /// The unified container holds a post-quantum P2SH item and a data item of this
    /// typecode, which the container cannot hold together:
    /// - No container can hold a Sapling item beside a post-quantum P2SH item.
    /// - A Unified Address cannot hold a P2PKH or P2SH item beside it.
    /// - A Unified Full Viewing Key cannot hold an Orchard item beside a post-quantum P2SH
    ///   item for ZIP 48 threshold receivers.
    NotPermittedBesideZip273(DataTypecode),
    /// A post-quantum P2SH full viewing key item is structurally invalid.
    InvalidZip273Fvk(Zip273FvkError),
    /// The index mapping of a post-quantum P2SH viewing key item is invalid.
    InvalidZip273IndexMapping(Zip273IndexMappingError),
    /// A unified viewing key holds an index mapping, but holds no post-quantum P2SH item.
    UnexpectedZip273IndexMapping,
    /// A unified viewing key holds a post-quantum P2SH item and a P2PKH or P2SH item, but
    /// holds no index mapping.
    MissingZip273IndexMapping,
    /// A Unified Address holds a metadata item of a type that only a unified viewing key
    /// can hold.
    NotPermittedInAddress(MetadataTypecode),
    /// A unified viewing key holds a birthday height that is greater than its expiry
    /// height.
    BirthdayAfterExpiry {
        birthday_height: u32,
        expiry_height: u32,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::BothP2phkAndP2sh => write!(f, "UA contains both P2PKH and P2SH items"),
            ParseError::DuplicateTypecode(c) => write!(f, "Duplicate typecode {}", u32::from(*c)),
            ParseError::InvalidTypecodeValue(v) => write!(f, "Typecode value out of range {v}"),
            ParseError::InvalidEncoding(msg) => write!(f, "Invalid encoding: {msg}"),
            ParseError::InvalidTypecodeOrder => write!(f, "Items are out of order."),
            ParseError::OnlyTransparent => {
                write!(f, "Revision 0 UA/UVK contains no Sapling or Orchard item")
            }
            ParseError::NotUnified => write!(f, "Address is not Bech32m encoded"),
            ParseError::UnknownPrefix(s) => {
                write!(f, "Unrecognized Bech32m human-readable prefix: {s}")
            }
            ParseError::NotUnderstood(tc) => {
                write!(
                    f,
                    "MUST-understand metadata typecode 0x{tc:02X} not recognized"
                )
            }
            ParseError::TransparentReceiverInR2Address => {
                write!(
                    f,
                    "Transparent receivers are not permitted in Revision 2 Unified Addresses"
                )
            }
            ParseError::NoDataItems => {
                write!(f, "Unified container has no data items")
            }
            ParseError::InvalidMetadataLength {
                typecode,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "Metadata typecode 0x{typecode:02X} has invalid length: expected {expected}, got {actual}"
                )
            }
            ParseError::InvalidP2shItem(e) => {
                write!(f, "Invalid P2SH viewing key item: {e}")
            }
            ParseError::InvalidEncodedLength(length) => {
                write!(
                    f,
                    "Padded unified encoding of {length} bytes is outside the range {}..={} that F4Jumble accepts",
                    f4jumble::VALID_LENGTH.start(),
                    f4jumble::VALID_LENGTH.end()
                )
            }
            ParseError::NotDefinedInRevision { typecode, revision } => {
                write!(
                    f,
                    "Typecode 0x{:02X} is not defined in unified container revision {revision:?}",
                    typecode.typecode_value()
                )
            }
            ParseError::NotPermittedBesideZip273(typecode) => {
                write!(
                    f,
                    "Typecode 0x{:02X} is not permitted beside a post-quantum P2SH item",
                    u32::from(*typecode)
                )
            }
            ParseError::InvalidZip273Fvk(e) => {
                write!(f, "Invalid post-quantum P2SH full viewing key item: {e}")
            }
            ParseError::InvalidZip273IndexMapping(e) => {
                write!(f, "Invalid post-quantum index mapping: {e}")
            }
            ParseError::UnexpectedZip273IndexMapping => {
                write!(
                    f,
                    "Viewing key contains an index mapping but no post-quantum P2SH item"
                )
            }
            ParseError::MissingZip273IndexMapping => {
                write!(
                    f,
                    "Viewing key contains post-quantum P2SH and legacy transparent items but no index mapping"
                )
            }
            ParseError::NotPermittedInAddress(typecode) => {
                write!(
                    f,
                    "Metadata typecode 0x{:02X} is not permitted in a Unified Address",
                    u32::from(*typecode)
                )
            }
            ParseError::BirthdayAfterExpiry {
                birthday_height,
                expiry_height,
            } => {
                write!(
                    f,
                    "Birthday height {birthday_height} is greater than expiry height {expiry_height}"
                )
            }
        }
    }
}

#[cfg(feature = "std")]
impl Error for ParseError {}

pub(crate) mod private {
    use alloc::borrow::ToOwned;
    use alloc::vec::Vec;
    use core::cmp;
    use core::convert::{TryFrom, TryInto};
    use corez::io::Write;

    use super::{
        MUST_UNDERSTAND_METADATA_MIN, MetadataItem, MetadataTypecode, PADDING_LEN, ParseError,
        Typecode, Uitem, Zip273IndexMapping,
    };
    use crate::unified::Revision;
    use zcash_encoding::CompactSize;
    use zcash_protocol::consensus::NetworkType;

    /// A raw address or viewing key (data item).
    pub trait SealedItem: Clone {
        fn parse(typecode: super::DataTypecode, data: &[u8]) -> Result<Self, ParseError>;
        fn typecode(&self) -> super::DataTypecode;
        fn data(&self) -> &[u8];

        /// Returns the number of entries in this item if it is a post-quantum P2SH viewing
        /// key item, and `None` for every other item.
        fn zip273_entry_count(&self) -> Option<u64> {
            None
        }

        /// Returns whether this item describes ZIP 48 threshold receivers. An exporter must
        /// not put an Orchard item beside such an item.
        fn is_zip48_threshold(&self) -> bool {
            false
        }

        fn preference_order(a: &Self, b: &Self) -> cmp::Ordering {
            match super::DataTypecode::preference_order(&a.typecode(), &b.typecode()) {
                cmp::Ordering::Equal => a.data().cmp(b.data()),
                res => res,
            }
        }

        fn encoding_order(a: &Self, b: &Self) -> cmp::Ordering {
            match u32::from(a.typecode()).cmp(&u32::from(b.typecode())) {
                cmp::Ordering::Equal => a.data().cmp(b.data()),
                res => res,
            }
        }

        fn write_raw_encoding<W: Write>(&self, mut writer: W) -> corez::io::Result<()> {
            let data = self.data();
            CompactSize::write(
                &mut writer,
                <u32>::from(self.typecode())
                    .try_into()
                    .expect("a typecode fits in a usize"),
            )?;
            CompactSize::write(&mut writer, data.len())?;
            writer.write_all(data)
        }
    }

    /// Write a metadata item's raw encoding.
    fn write_metadata_raw_encoding<W: Write>(
        item: &MetadataItem,
        mut writer: W,
    ) -> corez::io::Result<()> {
        let tc_val: u32 = item.typecode().into();
        let data = item.data();
        CompactSize::write(
            &mut writer,
            tc_val.try_into().expect("a typecode fits in a usize"),
        )?;
        CompactSize::write(&mut writer, data.len())?;
        writer.write_all(&data)
    }

    /// The role of the caller that validates a unified container. Some rules of
    /// [ZIP 273] apply to a producer and not to a consumer.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Role {
        /// The caller constructs the container from items, as
        /// [`Encoding::try_from_items`](super::Encoding::try_from_items) does.
        Producer,
        /// The caller decodes the container from an encoding, as
        /// [`Encoding::decode`](super::Encoding::decode) does.
        Consumer,
    }

    /// The type of a unified container.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ContainerKind {
        /// A Unified Address.
        Address,
        /// A Unified Full Viewing Key.
        FullViewingKey,
        /// A Unified Incoming Viewing Key.
        IncomingViewingKey,
    }

    impl ContainerKind {
        /// Returns whether a consumer interprets a data item of a typecode in a container of
        /// this kind at a revision.
        ///
        /// Under [ZIP 316], a consumer must treat a P2SH item in a Revision 0 viewing key as
        /// an item with a typecode that the consumer does not recognise. The decoder
        /// therefore returns such an item as an unknown item.
        ///
        /// Preconditions: None.
        ///
        /// Inputs:
        /// - `revision`: the revision of the container.
        /// - `typecode`: the typecode of a data item.
        ///
        /// Outputs: `false` for the P2SH typecode in a Revision 0 viewing key. `true` in
        /// every other case, which includes every unknown typecode. The result is also
        /// `true` for the post-quantum P2SH typecode in a Revision 0 viewing key, because a
        /// consumer must reject that key instead of ignoring the item.
        ///
        /// Side effects: None.
        ///
        /// [ZIP 316]: https://zips.z.cash/zip-0316
        pub fn defines_data_typecode(
            self,
            revision: Revision,
            typecode: super::DataTypecode,
        ) -> bool {
            let is_r2 = match revision {
                Revision::R0 => false,
                Revision::R2 => true,
            };
            match (typecode, self) {
                (super::DataTypecode::P2sh, ContainerKind::Address) => true,
                (
                    super::DataTypecode::P2sh,
                    ContainerKind::FullViewingKey | ContainerKind::IncomingViewingKey,
                ) => is_r2,
                (
                    super::DataTypecode::P2pkh
                    | super::DataTypecode::Zip273
                    | super::DataTypecode::Sapling
                    | super::DataTypecode::Orchard
                    | super::DataTypecode::Unknown(_),
                    _,
                ) => true,
            }
        }
    }

    /// A Unified Container containing addresses or viewing keys.
    pub trait SealedContainer: super::Container + core::marker::Sized {
        const MAINNET: &'static str;
        const TESTNET: &'static str;
        const REGTEST: &'static str;

        const MAINNET_R2: &'static str;
        const TESTNET_R2: &'static str;
        const REGTEST_R2: &'static str;

        /// HRP constants for transparent-including R2 addresses.
        /// For non-address containers (UVKs), these are set to the same values as
        /// the R2 constants since the distinction does not apply.
        const MAINNET_R2_TI: &'static str;
        const TESTNET_R2_TI: &'static str;
        const REGTEST_R2_TI: &'static str;

        /// The type of this container.
        const KIND: ContainerKind;

        /// Implementations of this method should act as unchecked constructors
        /// of the container type; the caller is guaranteed to check the
        /// general invariants that apply to all unified containers.
        fn from_inner(revision: Revision, items: Vec<Uitem<Self::Item>>) -> Self;

        /// Returns the HRP that [`Encoding::encode`](super::Encoding::encode) uses for
        /// this container on a network.
        ///
        /// Preconditions: None.
        ///
        /// Inputs:
        /// - `network`: the network of the encoding.
        ///
        /// Outputs: the HRP string.
        ///
        /// Side effects: None.
        fn encoding_hrp(&self, network: &NetworkType) -> &'static str;

        /// Checks a decoded container against the HRP of the encoding that it was decoded
        /// from, and records that HRP in the container.
        ///
        /// Preconditions: `hrp` is an HRP that this container type uses for the revision
        /// of this container.
        ///
        /// Inputs:
        /// - `hrp`: the HRP of the encoding that this container was decoded from.
        ///
        /// Outputs: the container. On the network of `hrp`,
        /// [`Encoding::encode`](super::Encoding::encode) encodes the container with
        /// `hrp`. An error if the items of the container are not permitted in an encoding
        /// with `hrp`.
        ///
        /// Side effects: None.
        fn with_decoded_hrp(self, hrp: &str) -> Result<Self, ParseError>;

        fn hrp_network(hrp: &str) -> Option<(NetworkType, Revision)> {
            if hrp == Self::MAINNET {
                Some((NetworkType::Main, Revision::R0))
            } else if hrp == Self::TESTNET {
                Some((NetworkType::Test, Revision::R0))
            } else if hrp == Self::REGTEST {
                Some((NetworkType::Regtest, Revision::R0))
            } else if hrp == Self::MAINNET_R2 {
                Some((NetworkType::Main, Revision::R2))
            } else if hrp == Self::TESTNET_R2 {
                Some((NetworkType::Test, Revision::R2))
            } else if hrp == Self::REGTEST_R2 {
                Some((NetworkType::Regtest, Revision::R2))
            } else if hrp == Self::MAINNET_R2_TI {
                Some((NetworkType::Main, Revision::R2))
            } else if hrp == Self::TESTNET_R2_TI {
                Some((NetworkType::Test, Revision::R2))
            } else if hrp == Self::REGTEST_R2_TI {
                Some((NetworkType::Regtest, Revision::R2))
            } else {
                None
            }
        }

        fn write_raw_encoding<W: Write>(&self, mut writer: W) -> corez::io::Result<()> {
            for item in self.items_as_parsed() {
                match item {
                    Uitem::Data(data_item) => data_item.write_raw_encoding(&mut writer)?,
                    Uitem::Metadata(meta_item) => {
                        write_metadata_raw_encoding(meta_item, &mut writer)?;
                    }
                }
            }
            Ok(())
        }

        /// Returns the jumbled padded raw encoding of this Unified Address or viewing key.
        fn to_jumbled_bytes(&self, hrp: &str) -> Vec<u8> {
            assert!(hrp.len() <= PADDING_LEN);

            let mut padded = Vec::new();
            self.write_raw_encoding(&mut padded)
                .expect("writing to a Vec cannot fail");

            let mut padding = [0u8; PADDING_LEN];
            padding[0..hrp.len()].copy_from_slice(hrp.as_bytes());
            padded
                .write_all(&padding)
                .expect("writing to a Vec cannot fail");

            // `try_from_items_internal` rejects every container whose padded encoding is
            // outside `f4jumble::VALID_LENGTH`.
            f4jumble::f4jumble(&padded)
                .expect("the padded encoding of a unified container has a valid F4Jumble length")
        }

        /// Parse the items of the unified container, returning both data and metadata items.
        fn parse_items<T: Into<Vec<u8>>>(
            hrp: &str,
            buf: T,
            revision: Revision,
        ) -> Result<Vec<Uitem<Self::Item>>, ParseError> {
            fn read_raw_item(
                mut cursor: &mut corez::io::Cursor<&[u8]>,
            ) -> Result<(u32, Vec<u8>), ParseError> {
                let typecode = CompactSize::read(&mut cursor)
                    .map(|v| u32::try_from(v).expect("CompactSize::read enforces MAX_SIZE limit"))
                    .map_err(|e| {
                        ParseError::InvalidEncoding(format!(
                            "Failed to deserialize CompactSize-encoded typecode {e}"
                        ))
                    })?;
                let length = CompactSize::read(&mut cursor).map_err(|e| {
                    ParseError::InvalidEncoding(format!(
                        "Failed to deserialize CompactSize-encoded length {e}"
                    ))
                })?;
                let addr_end = cursor.position().checked_add(length).ok_or_else(|| {
                    ParseError::InvalidEncoding(format!(
                        "Length value {length} caused an overflow error"
                    ))
                })?;
                let buf = cursor.get_ref();
                if (buf.len() as u64) < addr_end {
                    return Err(ParseError::InvalidEncoding(format!(
                        "Truncated: unable to read {length} bytes of item data"
                    )));
                }
                let data = buf[cursor.position() as usize..addr_end as usize].to_vec();
                cursor.set_position(addr_end);
                Ok((typecode, data))
            }

            // Here we allocate if necessary to get a mutable Vec<u8> to unjumble.
            let mut encoded = buf.into();
            f4jumble::f4jumble_inv_mut(&mut encoded[..]).map_err(|e| {
                ParseError::InvalidEncoding(format!("F4Jumble decoding failed: {e}"))
            })?;

            // Validate and strip trailing padding bytes.
            if hrp.len() > 16 {
                return Err(ParseError::InvalidEncoding(
                    "Invalid human-readable part".to_owned(),
                ));
            }
            let mut expected_padding = [0; PADDING_LEN];
            expected_padding[0..hrp.len()].copy_from_slice(hrp.as_bytes());
            let encoded = match encoded.split_at(encoded.len() - PADDING_LEN) {
                (encoded, tail) if tail == expected_padding => Ok(encoded),
                _ => Err(ParseError::InvalidEncoding(
                    "Invalid padding bytes".to_owned(),
                )),
            }?;

            let mut cursor = corez::io::Cursor::new(encoded);
            let mut result = vec![];
            let mut prev_code = None;
            while cursor.position() < encoded.len().try_into().unwrap() {
                let (tc_val, data) = read_raw_item(&mut cursor)?;

                if Self::KIND == ContainerKind::Address {
                    // An ignored birthday still participates in the address's typecode order.
                    if Some(tc_val) < prev_code {
                        return Err(ParseError::InvalidTypecodeOrder);
                    } else if Some(tc_val) == prev_code {
                        return Err(ParseError::DuplicateTypecode(Typecode::try_from(tc_val)?));
                    }
                    prev_code = Some(tc_val);

                    if tc_val == u32::from(MetadataTypecode::BirthdayHeight) {
                        continue;
                    }
                }

                result.push(Self::parse_item(revision, tc_val, data)?);
            }
            assert_eq!(cursor.position(), encoded.len().try_into().unwrap());

            Ok(result)
        }

        /// Interprets one item of a container of this type.
        ///
        /// Preconditions: None.
        ///
        /// Inputs:
        /// - `revision`: the revision of the container that holds the item.
        /// - `typecode`: the typecode of the item.
        /// - `data`: the data of the item.
        ///
        /// Outputs: the data item or metadata item that `typecode` and `data` encode. A
        /// data item is an unknown item if no ZIP defines `typecode` in a container of
        /// this type at `revision`. Returns an error if `typecode` is not a valid typecode
        /// value, if `data` is not valid for a typed item of `typecode`, or if the
        /// metadata item is not permitted at `revision`.
        ///
        /// Side effects: None.
        fn parse_item(
            revision: Revision,
            typecode: u32,
            data: Vec<u8>,
        ) -> Result<Uitem<Self::Item>, ParseError> {
            match Typecode::try_from(typecode)? {
                Typecode::Data(dtc) => {
                    let dtc = if Self::KIND.defines_data_typecode(revision, dtc) {
                        dtc
                    } else {
                        super::DataTypecode::Unknown(u32::from(dtc))
                    };
                    Self::Item::parse(dtc, &data).map(Uitem::Data)
                }
                Typecode::Metadata(mtc) => {
                    parse_metadata_item(revision, mtc, data).map(Uitem::Metadata)
                }
            }
        }

        /// Returns the item that a decoder produces from the encoding of `item`.
        ///
        /// A caller can construct an unknown data item or an unknown metadata item that
        /// holds a typecode with a defined meaning. A decoder interprets the encoding of
        /// such an item according to that meaning, and this function interprets the item
        /// in the same way. A caller can also construct a typed data item whose data the
        /// decoder rejects, such as an `Ivk::P2sh` item with an empty payload. This
        /// function checks the data of each typed data item as the decoder does.
        ///
        /// Preconditions: None.
        ///
        /// Inputs:
        /// - `revision`: the revision of the container that holds the item.
        /// - `item`: the item to interpret.
        ///
        /// Outputs: the interpreted item for an unknown data item or an unknown metadata
        /// item, and `item` unchanged for every other item. Returns an error if the
        /// decoder rejects the encoding of `item`. A typed data item is an exception if
        /// no ZIP defines its typecode in a container of this type at `revision`. This
        /// function returns such an item unchanged, and `try_from_items_internal` rejects
        /// the item.
        ///
        /// Side effects: None.
        fn canonical_item(
            revision: Revision,
            item: Uitem<Self::Item>,
        ) -> Result<Uitem<Self::Item>, ParseError> {
            match &item {
                Uitem::Data(d) => match d.typecode() {
                    super::DataTypecode::Unknown(tc) => {
                        Self::parse_item(revision, tc, d.data().to_vec())
                    }
                    // No ZIP defines a format for the data of this item, so there is no
                    // format to check.
                    typecode if !Self::KIND.defines_data_typecode(revision, typecode) => Ok(item),
                    typecode => Self::Item::parse(typecode, d.data()).map(Uitem::Data),
                },
                Uitem::Metadata(MetadataItem::Unknown { typecode, data }) => {
                    Self::parse_item(revision, *typecode, data.clone())
                }
                Uitem::Metadata(_) => Ok(item),
            }
        }

        /// A private function that constructs a unified container with the
        /// specified items, which must be in ascending typecode order, and each of which
        /// must be an item that [`Self::parse_item`] can produce. `role` selects the rules
        /// for a producer or for a consumer of the container.
        fn try_from_items_internal(
            revision: Revision,
            items: Vec<Uitem<Self::Item>>,
            role: Role,
        ) -> Result<Self, ParseError> {
            assert!(u32::from(Typecode::P2SH) == u32::from(Typecode::P2PKH) + 1);

            let mut has_data_item = false;
            let mut has_shielded_item = false;
            let mut prev_code: Option<u32> = None;
            for item in &items {
                let t = match item {
                    Uitem::Data(d) => Typecode::Data(d.typecode()),
                    Uitem::Metadata(m) => m.combined_typecode(),
                };

                let t_code = Some(t.typecode_value());

                match item {
                    Uitem::Data(d) => {
                        if !is_permitted_data_typecode::<Self>(role, revision, d.typecode()) {
                            return Err(ParseError::NotDefinedInRevision {
                                typecode: t,
                                revision,
                            });
                        }
                    }
                    Uitem::Metadata(m) => match m.typecode() {
                        // Only a unified viewing key can hold these items. Both callers
                        // interpret every item before this check, so an unknown item cannot
                        // hold one of these typecodes.
                        typecode @ (MetadataTypecode::BirthdayHeight
                        | MetadataTypecode::Zip273IndexMapping)
                            if Self::KIND == ContainerKind::Address =>
                        {
                            return Err(ParseError::NotPermittedInAddress(typecode));
                        }
                        // No revision permits a MUST-understand item that this
                        // implementation does not recognize.
                        MetadataTypecode::Unknown(tc) if tc >= MUST_UNDERSTAND_METADATA_MIN => {
                            return Err(ParseError::NotUnderstood(tc));
                        }
                        // Revision 0 defines no MUST-understand metadata items.
                        _ if revision == Revision::R0
                            && t.typecode_value() >= MUST_UNDERSTAND_METADATA_MIN =>
                        {
                            return Err(ParseError::NotDefinedInRevision {
                                typecode: t,
                                revision,
                            });
                        }
                        _ => {}
                    },
                }

                if t_code < prev_code {
                    return Err(ParseError::InvalidTypecodeOrder);
                } else if t_code == prev_code {
                    return Err(ParseError::DuplicateTypecode(t));
                }

                if let Uitem::Data(d) = item {
                    has_data_item = true;
                    let dt = d.typecode();
                    if dt == super::DataTypecode::P2sh
                        && prev_code == Some(u32::from(super::DataTypecode::P2pkh))
                    {
                        return Err(ParseError::BothP2phkAndP2sh);
                    }

                    has_shielded_item |= matches!(
                        dt,
                        super::DataTypecode::Sapling | super::DataTypecode::Orchard
                    );
                }

                prev_code = t_code;
            }

            // Duplicate typecodes are rejected above, so `items` holds at most one
            // post-quantum P2SH item.
            check_zip273_companions(Self::KIND, &items)?;
            check_zip273_index_mapping(Self::KIND, &items)?;

            // A birthday height must not be greater than the expiry height.
            let birthday_height = items.iter().find_map(|item| match item {
                Uitem::Metadata(MetadataItem::BirthdayHeight(h)) => Some(*h),
                _ => None,
            });
            let expiry_height = items.iter().find_map(|item| match item {
                Uitem::Metadata(MetadataItem::ExpiryHeight(h)) => Some(*h),
                _ => None,
            });
            if let (Some(birthday_height), Some(expiry_height)) = (birthday_height, expiry_height)
                && birthday_height > expiry_height
            {
                return Err(ParseError::BirthdayAfterExpiry {
                    birthday_height,
                    expiry_height,
                });
            }

            // A container of any revision must contain at least one data item; one that
            // holds only metadata items is rejected.
            if !has_data_item {
                return Err(ParseError::NoDataItems);
            }

            // A Revision 0 container must also contain at least one Sapling or Orchard item.
            // ZIP 273's companion check above rules out Sapling beside a post-quantum
            // P2SH item, so such a Revision 0 address must contain Orchard.
            // Revision 2 does not have this requirement. For an address, the `zu`/`tu`
            // HRP rules apply instead: `with_decoded_hrp` checks them when decoding, and
            // `from_inner` chooses an HRP that satisfies them.
            if revision == Revision::R0 && !has_shielded_item {
                return Err(ParseError::OnlyTransparent);
            }

            let container = Self::from_inner(revision, items);

            // F4Jumble accepts only inputs in `VALID_LENGTH`, and its input is the raw
            // encoding followed by the padding.
            let mut raw = Vec::new();
            container
                .write_raw_encoding(&mut raw)
                .expect("writing to a Vec cannot fail");
            let padded_length = raw.len() + PADDING_LEN;
            if !f4jumble::VALID_LENGTH.contains(&padded_length) {
                return Err(ParseError::InvalidEncodedLength(padded_length));
            }

            Ok(container)
        }

        fn parse_internal<T: Into<Vec<u8>>>(
            hrp: &str,
            buf: T,
            revision: Revision,
        ) -> Result<Self, ParseError> {
            Self::parse_items(hrp, buf, revision)
                .and_then(|items| Self::try_from_items_internal(revision, items, Role::Consumer))
                .and_then(|container| container.with_decoded_hrp(hrp))
        }
    }

    /// Returns whether a container of type `C` may hold a data item of a typecode, for a
    /// caller in the given role.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `C`: the type of the container.
    /// - `role`: the role of the caller that validates the container.
    /// - `revision`: the revision of the container.
    /// - `typecode`: the typecode of a data item in the container.
    ///
    /// Outputs: `false` for the P2SH typecode in a Revision 0 viewing key, and for the
    /// post-quantum P2SH typecode in a Revision 0 viewing key. `false` for the
    /// post-quantum P2SH typecode in a Revision 0 address if `role` is
    /// [`Role::Producer`], because under ZIP 273 a producer must not put that receiver
    /// in a Revision 0 address. `true` in every other case. An unknown typecode is
    /// always permitted.
    ///
    /// Side effects: None.
    fn is_permitted_data_typecode<C: SealedContainer>(
        role: Role,
        revision: Revision,
        typecode: super::DataTypecode,
    ) -> bool {
        let is_forbidden_pq_p2sh = revision == Revision::R0
            && typecode == super::DataTypecode::Zip273
            && (C::KIND != ContainerKind::Address || role == Role::Producer);
        C::KIND.defines_data_typecode(revision, typecode) && !is_forbidden_pq_p2sh
    }

    /// Returns the first item of a container that a predicate selects among its data items.
    fn find_data_item<T: SealedItem>(
        items: &[Uitem<T>],
        predicate: impl Fn(&T) -> bool,
    ) -> Option<&T> {
        items.iter().find_map(|item| match item {
            Uitem::Data(d) if predicate(d) => Some(d),
            Uitem::Data(_) | Uitem::Metadata(_) => None,
        })
    }

    /// Checks the data items that a container holds beside a post-quantum P2SH item.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `kind`: the type of the container.
    /// - `items`: the items of the container.
    ///
    /// Outputs: `Ok(())` if `items` holds no post-quantum P2SH item, or if the container can
    /// hold every other data item beside it. Otherwise
    /// `Err(ParseError::NotPermittedBesideZip273(t))`, where `t` is the typecode of the first
    /// item that the container cannot hold beside the post-quantum P2SH item:
    /// - a Sapling item in any container;
    /// - a P2PKH or P2SH item in an address;
    /// - an Orchard item, if the post-quantum P2SH item is a full viewing key item for ZIP 48
    ///   threshold receivers.
    ///
    /// Side effects: None.
    fn check_zip273_companions<T: SealedItem>(
        kind: ContainerKind,
        items: &[Uitem<T>],
    ) -> Result<(), ParseError> {
        let Some(pq_item) = find_data_item(items, |d| d.typecode() == super::DataTypecode::Zip273)
        else {
            return Ok(());
        };
        let forbidden = find_data_item(items, |d| match d.typecode() {
            super::DataTypecode::Sapling => true,
            super::DataTypecode::P2pkh | super::DataTypecode::P2sh => {
                kind == ContainerKind::Address
            }
            super::DataTypecode::Orchard => pq_item.is_zip48_threshold(),
            super::DataTypecode::Zip273 | super::DataTypecode::Unknown(_) => false,
        });
        match forbidden {
            Some(d) => Err(ParseError::NotPermittedBesideZip273(d.typecode())),
            None => Ok(()),
        }
    }

    /// Checks the index mapping of a viewing key against its data items.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `kind`: the type of the container.
    /// - `items`: the items of the container.
    ///
    /// Outputs: `Ok(())` for an address, and for a viewing key whose index mapping is valid
    /// or may be absent. Otherwise, one of these errors:
    /// - [`ParseError::UnexpectedZip273IndexMapping`] if there is a mapping, but no
    ///   post-quantum P2SH item;
    /// - [`ParseError::MissingZip273IndexMapping`] if there is no mapping, but there is a
    ///   post-quantum P2SH item and a P2PKH or P2SH item;
    /// - [`ParseError::InvalidZip273IndexMapping`] if the mapping refers to a position beyond the
    ///   end of the post-quantum P2SH item.
    ///
    /// Side effects: None.
    fn check_zip273_index_mapping<T: SealedItem>(
        kind: ContainerKind,
        items: &[Uitem<T>],
    ) -> Result<(), ParseError> {
        if kind == ContainerKind::Address {
            return Ok(());
        }

        let mapping = items.iter().find_map(|item| match item {
            Uitem::Metadata(MetadataItem::Zip273IndexMapping(mapping)) => Some(mapping),
            Uitem::Metadata(_) | Uitem::Data(_) => None,
        });
        let entry_count = items.iter().find_map(|item| match item {
            Uitem::Data(d) => d.zip273_entry_count(),
            Uitem::Metadata(_) => None,
        });
        let has_legacy_item = find_data_item(items, |d| {
            matches!(
                d.typecode(),
                super::DataTypecode::P2pkh | super::DataTypecode::P2sh
            )
        })
        .is_some();

        match (mapping, entry_count) {
            (Some(mapping), Some(entry_count)) => mapping
                .check_array_indices(entry_count)
                .map_err(ParseError::InvalidZip273IndexMapping),
            (Some(_), None) => Err(ParseError::UnexpectedZip273IndexMapping),
            (None, Some(_)) if has_legacy_item => Err(ParseError::MissingZip273IndexMapping),
            (None, _) => Ok(()),
        }
    }

    /// Validates the structure of a ZIP 316 Revision 2 P2SH viewing key item payload: a
    /// [BIP 388] wallet policy consisting of a descriptor template and a key information
    /// vector.
    ///
    /// This checks the container framing, that the template is US-ASCII, that the `@N`
    /// key placeholders correspond one-to-one with the key information entries, and that
    /// each placeholder is followed by the multipath prefix `kind` requires (`/**` for a
    /// UFVK, `/*` for a UIVK). Only that prefix is checked; what follows it is not
    /// validated as a BIP 388 path component. This function does not validate the
    /// template against the full BIP 388 descriptor grammar, nor the key material
    /// itself; that is the responsibility of consumers that interpret the policy.
    ///
    /// [BIP 388]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki
    pub(crate) fn validate_p2sh_item(
        kind: super::P2shItemKind,
        data: &[u8],
    ) -> Result<(), super::P2shItemError> {
        use super::{P2shItemError, P2shItemKind};

        /// The length of one key information entry: a 32-byte BIP 32 chain code followed
        /// by a 33-byte SEC1 compressed public key.
        const KEY_INFO_LEN: usize = 65;

        let mut cursor = corez::io::Cursor::new(data);
        let template_len = CompactSize::read(&mut cursor)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(P2shItemError::Malformed)?;
        let template_start = usize::try_from(cursor.position()).expect("cursor fits in usize");
        let template_end = template_start
            .checked_add(template_len)
            .filter(|end| *end <= data.len())
            .ok_or(P2shItemError::Malformed)?;
        let template = &data[template_start..template_end];
        cursor.set_position(template_end as u64);

        let n_keys = CompactSize::read(&mut cursor)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(P2shItemError::Malformed)?;
        let keys_start = usize::try_from(cursor.position()).expect("cursor fits in usize");
        if n_keys
            .checked_mul(KEY_INFO_LEN)
            .and_then(|len| keys_start.checked_add(len))
            != Some(data.len())
        {
            return Err(P2shItemError::Malformed);
        }

        if !template.is_ascii() {
            return Err(P2shItemError::TemplateEncoding);
        }

        // Check that the `@N` key placeholders reference each key information entry
        // exactly once, and that each uses the required multipath notation.
        let mut placeholders = 0usize;
        let mut seen = alloc::vec![false; n_keys];
        let mut i = 0;
        while i < template.len() {
            if template[i] != b'@' {
                i += 1;
                continue;
            }
            let digits_start = i + 1;
            let digits_end = template[digits_start..]
                .iter()
                .position(|b| !b.is_ascii_digit())
                .map(|n| digits_start + n)
                .unwrap_or(template.len());
            let index: usize = core::str::from_utf8(&template[digits_start..digits_end])
                .ok()
                .filter(|s| !s.is_empty())
                .and_then(|s| s.parse().ok())
                .ok_or(P2shItemError::Malformed)?;
            if index >= n_keys || seen[index] {
                return Err(P2shItemError::PlaceholderCount {
                    placeholders: placeholders + 1,
                    keys: n_keys,
                });
            }
            seen[index] = true;
            placeholders += 1;

            let suffix = &template[digits_end..];
            let multipath_ok = match kind {
                P2shItemKind::FullViewing => suffix.starts_with(b"/**"),
                P2shItemKind::IncomingViewing => {
                    suffix.starts_with(b"/*") && !suffix.starts_with(b"/**")
                }
            };
            if !multipath_ok {
                return Err(P2shItemError::Multipath);
            }
            i = digits_end;
        }
        if placeholders != n_keys {
            return Err(P2shItemError::PlaceholderCount {
                placeholders,
                keys: n_keys,
            });
        }

        Ok(())
    }

    /// Parses a metadata item, enforcing the MUST-understand rules for the container's
    /// revision.
    fn parse_metadata_item(
        revision: Revision,
        typecode: MetadataTypecode,
        data: Vec<u8>,
    ) -> Result<MetadataItem, ParseError> {
        let tc_val = u32::from(typecode);
        // A Revision 0 container must not contain any metadata item in the
        // MUST-understand range.
        if revision == Revision::R0 && tc_val >= MUST_UNDERSTAND_METADATA_MIN {
            return Err(ParseError::NotUnderstood(tc_val));
        }
        match typecode {
            MetadataTypecode::BirthdayHeight => {
                let data: [u8; 4] =
                    data.as_slice()
                        .try_into()
                        .map_err(|_| ParseError::InvalidMetadataLength {
                            typecode: tc_val,
                            expected: 4,
                            actual: data.len(),
                        })?;
                Ok(MetadataItem::BirthdayHeight(u32::from_le_bytes(data)))
            }
            MetadataTypecode::ExpiryHeight => {
                let data: [u8; 4] =
                    data.as_slice()
                        .try_into()
                        .map_err(|_| ParseError::InvalidMetadataLength {
                            typecode: tc_val,
                            expected: 4,
                            actual: data.len(),
                        })?;
                Ok(MetadataItem::ExpiryHeight(u32::from_le_bytes(data)))
            }
            MetadataTypecode::ExpiryTime => {
                let data: [u8; 8] =
                    data.as_slice()
                        .try_into()
                        .map_err(|_| ParseError::InvalidMetadataLength {
                            typecode: tc_val,
                            expected: 8,
                            actual: data.len(),
                        })?;
                Ok(MetadataItem::ExpiryTime(u64::from_le_bytes(data)))
            }
            MetadataTypecode::Zip273IndexMapping => Zip273IndexMapping::from_bytes(&data)
                .map(MetadataItem::Zip273IndexMapping)
                .map_err(ParseError::InvalidZip273IndexMapping),
            MetadataTypecode::Unknown(tc) if tc >= MUST_UNDERSTAND_METADATA_MIN => {
                // An item in the MUST-understand range that this implementation does not
                // recognize renders the whole container unsupported.
                Err(ParseError::NotUnderstood(tc))
            }
            MetadataTypecode::Unknown(tc) => Ok(MetadataItem::Unknown { typecode: tc, data }),
        }
    }
}

use private::SealedItem;

/// The bech32m checksum algorithm, defined in [BIP-350], extended to allow all lengths
/// supported by [ZIP 316].
///
/// [BIP-350]: https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki
/// [ZIP 316]: https://zips.z.cash/zip-0316#solution
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bech32mZip316 {}
impl Checksum for Bech32mZip316 {
    type MidstateRepr = <Bech32m as Checksum>::MidstateRepr;
    // l^MAX from ZIP 316.
    const CODE_LENGTH: usize = 4194368;
    const CHECKSUM_LENGTH: usize = Bech32m::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32m::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32m::TARGET_RESIDUE;
}

/// Trait providing common encoding and decoding logic for Unified containers.
pub trait Encoding: private::SealedContainer {
    /// Constructs a value of a unified container type from a vector of items,
    /// sorted according to typecode as specified in ZIP 316.
    ///
    /// A Revision 2 address that this function constructs is encoded with the
    /// transparent-including (`tu`) prefix if it holds a transparent receiver, or a
    /// receiver of a type that this library does not recognize. Otherwise it is
    /// encoded with the shielded-only (`zu`) prefix.
    ///
    /// An unknown data item or an unknown metadata item can hold a typecode with a
    /// defined meaning. This function interprets such an item in the same way that a
    /// decoder interprets the encoding of the item. A decoder therefore produces the
    /// returned container from the encoding of that container.
    ///
    /// This function will return an error if ZIP 316 invariants are violated. It also
    /// returns [`ParseError::NotDefinedInRevision`] for a Revision 0 address that holds a
    /// post-quantum P2SH receiver. Under [ZIP 273], a producer must not make such an
    /// address, but [`Encoding::decode`] accepts one that also holds an Orchard receiver
    /// and is otherwise valid.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    fn try_from_items(
        revision: Revision,
        mut items: Vec<Uitem<Self::Item>>,
    ) -> Result<Self, ParseError> {
        items.sort_unstable_by(Uitem::encoding_order);
        let items = items
            .into_iter()
            .map(|item| Self::canonical_item(revision, item))
            .collect::<Result<Vec<_>, _>>()?;
        Self::try_from_items_internal(revision, items, private::Role::Producer)
    }

    /// Decodes a unified container from its string representation, preserving
    /// the order of its components so that it correctly obeys round-trip
    /// serialization invariants.
    ///
    /// This function accepts some encodings that [`Encoding::try_from_items`] does not
    /// produce. For example, this function accepts a Revision 0 address that holds a
    /// post-quantum P2SH receiver and an Orchard receiver.
    fn decode(s: &str) -> Result<(NetworkType, Revision, Self), ParseError> {
        if let Ok(parsed) = CheckedHrpstring::new::<Bech32mZip316>(s) {
            // An all-uppercase string is treated as its lowercase form, including
            // the 16-byte inner HRP padding validated by `parse_internal`.
            let hrp = parsed.hrp().to_lowercase();
            // Validate that the HRP corresponds to a known network before checking padding
            // so callers like `ZcashAddress::from_str` still fall through on `UnknownPrefix`.
            let (net, revision) = Self::hrp_network(&hrp)
                .ok_or_else(|| ParseError::UnknownPrefix(parsed.hrp().as_str().to_string()))?;

            let data = crate::encoding::data_to_bytes(&parsed).ok_or_else(|| {
                ParseError::InvalidEncoding("Invalid Bech32m padding bits".to_string())
            })?;

            Self::parse_internal(&hrp, data, revision).map(|value| (net, revision, value))
        } else {
            Err(ParseError::NotUnified)
        }
    }

    /// Encodes the contents of the unified container to its string representation
    /// using the correct constants for the specified network, preserving the
    /// ordering of the contained items such that it correctly obeys round-trip
    /// serialization invariants.
    ///
    /// A Revision 2 address that [`Encoding::decode`] decoded is encoded with the
    /// prefix of the encoding it was decoded from.
    fn encode(&self, network: &NetworkType) -> String {
        let hrp = self.encoding_hrp(network);
        bech32::encode::<Bech32mZip316>(Hrp::parse_unchecked(hrp), &self.to_jumbled_bytes(hrp))
            .expect("F4Jumble ensures length is short enough by construction")
    }
}

/// Trait for Unified containers, that exposes the items within them.
pub trait Container {
    /// The type of data item in this unified container.
    type Item: Item;

    /// Returns the revision of the unified encoding.
    fn revision(&self) -> Revision;

    /// Returns the data items contained within this container, sorted in preference order.
    ///
    /// The result omits the metadata items. To construct a copy of a viewing key, use
    /// [`Container::items_as_parsed`] instead. A copy without its metadata items can give its
    /// holder more authority than the original key, for example if the copy lacks a
    /// [`MetadataItem::Zip273IndexMapping`].
    fn items(&self) -> Vec<Self::Item> {
        let mut items: Vec<_> = self
            .items_as_parsed()
            .iter()
            .filter_map(|item| match item {
                Uitem::Data(d) => Some(d.clone()),
                Uitem::Metadata(_) => None,
            })
            .collect();
        items.sort_unstable_by(Self::Item::preference_order);
        items
    }

    /// Returns all items (data and metadata) in the order they were parsed from the
    /// string encoding.
    fn items_as_parsed(&self) -> &[Uitem<Self::Item>];

    /// Returns just the metadata items from this container.
    fn metadata_items(&self) -> Vec<&MetadataItem> {
        self.items_as_parsed()
            .iter()
            .filter_map(|item| match item {
                Uitem::Metadata(m) => Some(m),
                Uitem::Data(_) => None,
            })
            .collect()
    }
}

/// Trait for unified items, exposing specific methods on them.
pub trait Item: SealedItem {
    /// Returns the opaque typed encoding of this item.
    ///
    /// This is the same encoding used internally by [`Encoding::encode`].
    /// This API is for advanced usage; in most cases you should not depend
    /// on the typed encoding of items.
    fn typed_encoding(&self) -> Vec<u8> {
        let mut ret = vec![];
        self.write_raw_encoding(&mut ret)
            .expect("writing to a Vec cannot fail");
        ret
    }
}

impl<T: SealedItem> Item for T {}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::fmt::Debug;

    use assert_matches::assert_matches;
    use proptest::prelude::*;
    use zcash_protocol::consensus::NetworkType;

    use super::{
        Address, Encoding, Fvk, Ivk, METADATA_TYPECODE_MAX, METADATA_TYPECODE_MIN,
        MUST_UNDERSTAND_METADATA_MIN, MetadataItem, MetadataTypecode, ParseError, Receiver,
        Revision, SealedItem, Typecode, Ufvk, Uitem, Uivk,
    };

    /// Generates the metadata items of a viewing key, in which a birthday height, if present together with an
    /// expiry height, is not greater than that expiry height.
    pub(super) fn arb_metadata_items<T>() -> impl Strategy<Value = Vec<Uitem<T>>>
    where
        T: Debug,
    {
        (
            prop::option::of(any::<u32>()),
            prop::option::of(any::<u32>()),
            prop::option::of(any::<u64>()),
        )
            .prop_map(|(birthday, expiry, time)| {
                let (birthday, expiry) = match (birthday, expiry) {
                    (Some(b), Some(e)) => (Some(b.min(e)), Some(b.max(e))),
                    other => other,
                };
                birthday
                    .map(MetadataItem::BirthdayHeight)
                    .into_iter()
                    .chain(expiry.map(MetadataItem::ExpiryHeight))
                    .chain(time.map(MetadataItem::ExpiryTime))
                    .map(Uitem::Metadata)
                    .collect()
            })
    }

    fn check_shielded_alias<C: Encoding + Debug + PartialEq>(
        canonical: C::Item,
        unknown: impl Fn(u32, Vec<u8>) -> C::Item,
    ) where
        C::Item: Debug + PartialEq,
    {
        let typecode = u32::from(canonical.typecode());
        let data = canonical.data();
        let truncated = &data[..data.len() - 1];
        for revision in [Revision::R0, Revision::R2] {
            let alias = unknown(typecode, data.to_vec());
            let container = C::try_from_items(revision, vec![Uitem::Data(alias)]).unwrap();
            assert_eq!(container.items(), vec![canonical.clone()]);
            let encoded = container.encode(&NetworkType::Main);
            assert_eq!(
                C::decode(&encoded),
                Ok((NetworkType::Main, revision, container))
            );

            let alias = unknown(typecode, truncated.to_vec());
            assert_matches!(
                C::try_from_items(revision, vec![Uitem::Data(alias)]),
                Err(ParseError::InvalidEncoding(_))
            );
        }
    }

    #[test]
    fn shielded_receiver_aliases() {
        for canonical in [Receiver::Sapling([1; 43]), Receiver::Orchard([2; 43])] {
            check_shielded_alias::<Address>(canonical, |typecode, data| Receiver::Unknown {
                typecode,
                data,
            });
        }
    }

    #[test]
    fn shielded_fvk_aliases() {
        for canonical in [Fvk::Sapling([1; 128]), Fvk::Orchard([2; 96])] {
            check_shielded_alias::<Ufvk>(canonical, |typecode, data| Fvk::Unknown {
                typecode,
                data,
            });
        }
    }

    #[test]
    fn shielded_ivk_aliases() {
        for canonical in [Ivk::Sapling([1; 64]), Ivk::Orchard([2; 64])] {
            check_shielded_alias::<Uivk>(canonical, |typecode, data| Ivk::Unknown {
                typecode,
                data,
            });
        }
    }

    fn check_birthday_height_alias<C: Encoding + Debug + PartialEq>(orchard: C::Item) {
        /// The last valid birthday for the keys in this test.
        const EXPIRY_HEIGHT: u32 = 100;

        let typecode = u32::from(MetadataTypecode::BirthdayHeight);
        let construct = |data| {
            C::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(orchard.clone()),
                    Uitem::Metadata(MetadataItem::Unknown { typecode, data }),
                    Uitem::Metadata(MetadataItem::ExpiryHeight(EXPIRY_HEIGHT)),
                ],
            )
        };

        let late = EXPIRY_HEIGHT + 1;
        assert_eq!(
            construct(late.to_le_bytes().to_vec()),
            Err(ParseError::BirthdayAfterExpiry {
                birthday_height: late,
                expiry_height: EXPIRY_HEIGHT,
            })
        );

        let bytes = EXPIRY_HEIGHT.to_le_bytes();
        let truncated = &bytes[..bytes.len() - 1];
        assert_eq!(
            construct(truncated.to_vec()),
            Err(ParseError::InvalidMetadataLength {
                typecode,
                expected: bytes.len(),
                actual: truncated.len(),
            })
        );

        let key = construct(bytes.to_vec()).unwrap();
        assert_eq!(
            key.metadata_items(),
            vec![
                &MetadataItem::BirthdayHeight(EXPIRY_HEIGHT),
                &MetadataItem::ExpiryHeight(EXPIRY_HEIGHT),
            ]
        );
    }

    #[test]
    fn ufvk_birthday_height_alias() {
        check_birthday_height_alias::<Ufvk>(Fvk::Orchard([1; 96]));
    }

    #[test]
    fn uivk_birthday_height_alias() {
        check_birthday_height_alias::<Uivk>(Ivk::Orchard([1; 64]));
    }

    #[test]
    fn expiry_metadata_is_must_understand() {
        assert!(MetadataTypecode::ExpiryHeight.is_must_understand());
        assert!(MetadataTypecode::ExpiryTime.is_must_understand());
        assert!(MetadataTypecode::Zip273IndexMapping.is_must_understand());
    }

    #[test]
    fn must_understand_follows_typecode_range() {
        for value in METADATA_TYPECODE_MIN..=METADATA_TYPECODE_MAX {
            match Typecode::try_from(value) {
                Ok(Typecode::Metadata(tc)) => assert_eq!(
                    tc.is_must_understand(),
                    value >= MUST_UNDERSTAND_METADATA_MIN,
                    "typecode {value:#04X}"
                ),
                other => panic!("typecode {value:#04X} parsed as {other:?}"),
            }
        }
    }
}
