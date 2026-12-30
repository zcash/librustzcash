//! The index mapping of a post-quantum P2SH viewing key item, as specified in [ZIP 316].
//!
//! [ZIP 316]: https://zips.z.cash/zip-0316

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;

/// The length in bytes of an encoded index: a 4-byte little-endian integer.
const INDEX_LEN: usize = 4;

/// The length in bytes of an encoded [`Zip273IndexRecord`]: the diversifier index, then the array
/// index.
const RECORD_LEN: usize = 2 * INDEX_LEN;

/// One record of a [`Zip273IndexMapping`].
///
/// The record authorizes the holder of a viewing key to issue an address at one diversifier
/// index. The record selects the receiver that this address holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Zip273IndexRecord {
    /// The diversifier index of the address.
    diversifier_index: u32,
    /// The position of the receiver in the post-quantum P2SH item of the viewing key.
    array_index: u32,
}

impl Zip273IndexRecord {
    /// Constructs a record from its parts.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `diversifier_index`: the diversifier index of the address.
    /// - `array_index`: the position of the receiver in the post-quantum P2SH item of the
    ///   viewing key.
    ///
    /// Outputs: the record, or [`Zip273IndexMappingError::DiversifierIndex`] if
    /// `diversifier_index` is greater than [`Zip273IndexMapping::MAX_DIVERSIFIER_INDEX`]. The
    /// constructors of a viewing key check `array_index` against the number of entries in the
    /// item.
    ///
    /// Side effects: None.
    pub const fn from_parts(
        diversifier_index: u32,
        array_index: u32,
    ) -> Result<Self, Zip273IndexMappingError> {
        if diversifier_index > Zip273IndexMapping::MAX_DIVERSIFIER_INDEX {
            Err(Zip273IndexMappingError::DiversifierIndex(diversifier_index))
        } else {
            Ok(Zip273IndexRecord {
                diversifier_index,
                array_index,
            })
        }
    }

    /// Returns the diversifier index of the address.
    pub const fn diversifier_index(&self) -> u32 {
        self.diversifier_index
    }

    /// Returns the position of the receiver in the post-quantum P2SH item of the viewing key.
    pub const fn array_index(&self) -> u32 {
        self.array_index
    }
}

/// Errors in the index mapping of a post-quantum P2SH viewing key item.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zip273IndexMappingError {
    /// The length in bytes of the encoding is not a multiple of 8, the length of an encoded
    /// record.
    Length(usize),
    /// The record with this diversifier index follows a record with an equal or greater
    /// diversifier index.
    Order(u32),
    /// This diversifier index is greater than [`Zip273IndexMapping::MAX_DIVERSIFIER_INDEX`].
    DiversifierIndex(u32),
    /// Two records have this array index.
    DuplicateArrayIndex(u32),
    /// An array index is not less than the number of entries in the post-quantum P2SH item of
    /// the viewing key.
    ArrayIndexOutOfRange {
        /// The array index.
        array_index: u32,
        /// The number of entries in the item.
        entry_count: u64,
    },
}

impl fmt::Display for Zip273IndexMappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Zip273IndexMappingError::Length(len) => {
                write!(
                    f,
                    "a length of {len} bytes is not a multiple of {RECORD_LEN}"
                )
            }
            Zip273IndexMappingError::Order(j) => {
                write!(f, "the record for diversifier index {j} is out of order")
            }
            Zip273IndexMappingError::DiversifierIndex(j) => write!(
                f,
                "diversifier index {j} is greater than {}",
                Zip273IndexMapping::MAX_DIVERSIFIER_INDEX
            ),
            Zip273IndexMappingError::DuplicateArrayIndex(i) => {
                write!(f, "two records have the array index {i}")
            }
            Zip273IndexMappingError::ArrayIndexOutOfRange {
                array_index,
                entry_count,
            } => write!(
                f,
                "array index {array_index} is out of range for {entry_count} entries"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Zip273IndexMappingError {}

/// A mapping from diversifier indices to positions in the post-quantum P2SH item of a
/// Revision 2 unified viewing key.
///
/// The holder of the viewing key watches every receiver of the item. The holder may issue an
/// address that contains a receiver only at a diversifier index that the mapping defines.
///
/// An empty mapping and an absent mapping have different meanings. An empty mapping
/// authorizes no address. If a viewing key holds no mapping, then the holder may issue an
/// address at every position of the item, with the diversifier index equal to the position.
/// Software that removes a mapping from a viewing key therefore gives the holder more
/// authority.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Zip273IndexMapping(Vec<Zip273IndexRecord>);

impl Zip273IndexMapping {
    /// The largest diversifier index that a mapping can define.
    pub const MAX_DIVERSIFIER_INDEX: u32 = (1 << 31) - 1;

    /// Returns the empty mapping, which authorizes the holder of a viewing key to watch
    /// receivers and to issue no address.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the mapping without records.
    ///
    /// Side effects: None.
    pub const fn empty() -> Self {
        Zip273IndexMapping(Vec::new())
    }

    /// Constructs a mapping from its records.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `records`: the records, in strictly increasing order of diversifier index.
    ///
    /// Outputs: the mapping. Returns an error if the records are not in order, or if two
    /// records have the same array index.
    ///
    /// Side effects: None.
    pub fn from_records(records: &[Zip273IndexRecord]) -> Result<Self, Zip273IndexMappingError> {
        if let Some((_, next)) = records
            .iter()
            .zip(records.iter().skip(1))
            .find(|(prev, next)| prev.diversifier_index >= next.diversifier_index)
        {
            return Err(Zip273IndexMappingError::Order(next.diversifier_index));
        }

        let mut array_indices = BTreeSet::new();
        for record in records {
            if !array_indices.insert(record.array_index) {
                return Err(Zip273IndexMappingError::DuplicateArrayIndex(
                    record.array_index,
                ));
            }
        }

        Ok(Zip273IndexMapping(records.to_vec()))
    }

    /// Constructs a mapping from its encoding as the data of a metadata item.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `data`: the concatenated records. Each record is the diversifier index and then the
    ///   array index, as 4-byte little-endian integers.
    ///
    /// Outputs: the mapping. Returns an error if the length of `data` is not a multiple of 8,
    /// if the records are not in order, if a diversifier index is greater than
    /// [`Self::MAX_DIVERSIFIER_INDEX`], or if two records have the same array index.
    ///
    /// Side effects: None.
    pub fn from_bytes(data: &[u8]) -> Result<Self, Zip273IndexMappingError> {
        let (indices, _) = data.as_chunks::<INDEX_LEN>();
        let (records, _) = indices.as_chunks::<2>();
        if !data.len().is_multiple_of(RECORD_LEN) {
            return Err(Zip273IndexMappingError::Length(data.len()));
        }

        let records = records
            .iter()
            .map(|[j, i]| {
                Zip273IndexRecord::from_parts(u32::from_le_bytes(*j), u32::from_le_bytes(*i))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_records(&records)
    }

    /// Returns the encoding of this mapping as the data of a metadata item.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the concatenated records. Each record is the diversifier index and then the
    /// array index, as 4-byte little-endian integers.
    ///
    /// Side effects: None.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0
            .iter()
            .flat_map(|r| [r.diversifier_index, r.array_index])
            .flat_map(u32::to_le_bytes)
            .collect()
    }

    /// Returns the records of this mapping.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the records, in strictly increasing order of diversifier index.
    ///
    /// Side effects: None.
    pub fn records(&self) -> &[Zip273IndexRecord] {
        &self.0
    }

    /// Returns the position of the receiver for an address at a diversifier index.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `diversifier_index`: the diversifier index of the address.
    ///
    /// Outputs: the position in the post-quantum P2SH item of the viewing key, or `None` if
    /// this mapping does not define `diversifier_index`. In the second case, the holder of the
    /// viewing key must not issue an address with a post-quantum P2SH receiver at that index.
    ///
    /// Side effects: None.
    pub fn array_index(&self, diversifier_index: u32) -> Option<u32> {
        self.0
            .binary_search_by_key(&diversifier_index, |r| r.diversifier_index)
            .ok()
            .map(|position| self.0[position].array_index)
    }

    /// Checks that each array index of this mapping is less than `entry_count`, the number of
    /// entries in the post-quantum P2SH item of the viewing key.
    pub(super) fn check_array_indices(
        &self,
        entry_count: u64,
    ) -> Result<(), Zip273IndexMappingError> {
        match self
            .0
            .iter()
            .find(|r| u64::from(r.array_index) >= entry_count)
        {
            Some(record) => Err(Zip273IndexMappingError::ArrayIndexOutOfRange {
                array_index: record.array_index,
                entry_count,
            }),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use proptest::prelude::*;

    use super::{
        INDEX_LEN, RECORD_LEN, Zip273IndexMapping, Zip273IndexMappingError, Zip273IndexRecord,
    };
    use crate::unified::address::testing::arb_zip273_index_mapping;

    /// The number of entries in the item that the generated mappings refer to.
    const ENTRY_COUNT: u32 = 8;

    /// Constructs records from pairs of a diversifier index and an array index.
    fn records(pairs: &[(u32, u32)]) -> Vec<Zip273IndexRecord> {
        pairs
            .iter()
            .map(|&(diversifier_index, array_index)| {
                Zip273IndexRecord::from_parts(diversifier_index, array_index).unwrap()
            })
            .collect()
    }

    proptest! {
        #[test]
        fn a_mapping_survives_its_encoding(exp_mapping in arb_zip273_index_mapping(ENTRY_COUNT)) {
            let decoded = Zip273IndexMapping::from_bytes(&exp_mapping.to_bytes());
            prop_assert_eq!(decoded, Ok(exp_mapping));
        }

        #[test]
        fn a_mapping_defines_exactly_the_indices_of_its_records(
            mapping in arb_zip273_index_mapping(ENTRY_COUNT),
            other_index in any::<u32>(),
        ) {
            for record in mapping.records() {
                prop_assert_eq!(
                    mapping.array_index(record.diversifier_index),
                    Some(record.array_index)
                );
            }
            let is_listed = mapping
                .records()
                .iter()
                .any(|r| r.diversifier_index == other_index);
            prop_assert_eq!(mapping.array_index(other_index).is_some(), is_listed);
        }

        #[test]
        fn data_with_a_partial_record_is_rejected(
            data in prop::collection::vec(any::<u8>(), 0..64)
                .prop_filter("the length has a partial record", |d| {
                    !d.len().is_multiple_of(RECORD_LEN)
                }),
        ) {
            prop_assert_eq!(
                Zip273IndexMapping::from_bytes(&data),
                Err(Zip273IndexMappingError::Length(data.len()))
            );
        }
    }

    #[test]
    fn the_mapping_of_index_0_to_position_0_has_the_encoding_of_zip_316() {
        let mapping = Zip273IndexMapping::from_records(&records(&[(0, 0)])).unwrap();
        assert_eq!(mapping.to_bytes(), [0; RECORD_LEN]);
        assert_eq!(mapping.array_index(0), Some(0));
        assert_eq!(mapping.array_index(1), None);
    }

    #[test]
    fn records_out_of_order_are_rejected() {
        for pairs in [[(1, 0), (0, 1)], [(1, 0), (1, 1)]] {
            assert_eq!(
                Zip273IndexMapping::from_records(&records(&pairs)),
                Err(Zip273IndexMappingError::Order(pairs[1].0))
            );
        }
    }

    #[test]
    fn two_records_with_one_array_index_are_rejected() {
        // The records with the same array index are not adjacent.
        assert_eq!(
            Zip273IndexMapping::from_records(&records(&[(0, 3), (1, 0), (2, 3)])),
            Err(Zip273IndexMappingError::DuplicateArrayIndex(3))
        );
    }

    #[test]
    fn a_diversifier_index_is_accepted_only_below_2_pow_31() {
        let last = Zip273IndexMapping::MAX_DIVERSIFIER_INDEX;
        let excessive = last + 1;
        let encoded = [excessive.to_le_bytes(), [0; INDEX_LEN]].concat();
        let exp_error = Zip273IndexMappingError::DiversifierIndex(excessive);

        let record = Zip273IndexRecord::from_parts(last, 3).unwrap();
        assert_eq!(
            (record.diversifier_index(), record.array_index()),
            (last, 3)
        );
        assert_eq!(Zip273IndexRecord::from_parts(excessive, 0), Err(exp_error));
        assert_eq!(Zip273IndexMapping::from_bytes(&encoded), Err(exp_error));
    }

    #[test]
    fn an_array_index_is_accepted_only_below_the_entry_count() {
        let mapping = Zip273IndexMapping::from_records(&records(&[(0, 4), (1, 2)])).unwrap();
        assert_eq!(mapping.check_array_indices(5), Ok(()));
        assert_eq!(
            mapping.check_array_indices(4),
            Err(Zip273IndexMappingError::ArrayIndexOutOfRange {
                array_index: 4,
                entry_count: 4,
            })
        );
        assert_eq!(Zip273IndexMapping::empty().check_array_indices(1), Ok(()));
    }
}
