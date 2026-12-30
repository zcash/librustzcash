//! Post-quantum pay-to-script-hash receivers, as specified in [ZIP 273].
//!
//! A post-quantum output of format 0 holds a value, a scheme and a commitment. The
//! commitment is a 32-byte hash of a script. In ZIP 273, that script is the body. To
//! spend the output, the owner reveals the body, and a validator runs it. A receiver of
//! this kind holds the scheme and the commitment, and a sender copies both into the
//! output that pays the receiver.
//!
//! [ZIP 273]: https://zips.z.cash/zip-0273

use alloc::vec::Vec;
use core::fmt;

/// The length in bytes of a format 0 commitment.
const COMMITMENT_LEN: usize = 32;

/// The length in bytes of an encoded [`Zip273Receiver`]: one scheme byte, then the
/// commitment.
pub(crate) const ZIP273_RECEIVER_LEN: usize = 1 + COMMITMENT_LEN;

/// The identifier of a signature scheme within post-quantum output format 0.
///
/// Every byte value is a well-formed identifier, and a consumer of an address accepts a
/// scheme that it does not know. If the scheme of a receiver is not defined at the height
/// of a transaction that pays the receiver, that transaction is invalid. The sender then
/// keeps the funds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Zip273Scheme(u8);

impl Zip273Scheme {
    /// The Bonsai hash-based signature scheme, as specified in [ZIP 274].
    ///
    /// [ZIP 274]: https://zips.z.cash/zip-0274
    pub const BONSAI: Zip273Scheme = Zip273Scheme(1);

    /// Constructs a scheme identifier from its encoding.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `value`: the scheme byte of a receiver or of a post-quantum output.
    ///
    /// Outputs: the scheme identifier that `value` encodes.
    ///
    /// Side effects: None.
    pub const fn from_u8(value: u8) -> Self {
        Zip273Scheme(value)
    }

    /// Returns the encoding of this scheme identifier.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the scheme byte that encodes this identifier.
    ///
    /// Side effects: None.
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

/// A post-quantum pay-to-script-hash receiver for post-quantum output format 0.
///
/// A sender pays this receiver with a format 0 post-quantum output that carries the
/// scheme and the commitment of the receiver unchanged. The sender does not need to
/// know the scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Zip273Receiver(pub(crate) [u8; ZIP273_RECEIVER_LEN]);

impl Zip273Receiver {
    /// Constructs a receiver from its scheme and its commitment.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `scheme`: the signature scheme of the signature checks in the body.
    /// - `commitment`: the format 0 commitment to the body.
    ///
    /// Outputs: the receiver.
    ///
    /// Side effects: None.
    pub fn from_parts(scheme: Zip273Scheme, commitment: [u8; COMMITMENT_LEN]) -> Self {
        let mut bytes = [0u8; ZIP273_RECEIVER_LEN];
        bytes[0] = scheme.to_u8();
        bytes[1..].copy_from_slice(&commitment);
        Zip273Receiver(bytes)
    }

    /// Constructs a receiver from its encoding as the data of a Unified Address item.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `bytes`: the scheme byte, then the 32-byte commitment.
    ///
    /// Outputs: the receiver. Every value of `bytes` encodes a receiver.
    ///
    /// Side effects: None.
    pub fn from_bytes(bytes: [u8; ZIP273_RECEIVER_LEN]) -> Self {
        Zip273Receiver(bytes)
    }

    /// Returns the signature scheme of this receiver.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the scheme that a sender copies into the output.
    ///
    /// Side effects: None.
    pub fn scheme(&self) -> Zip273Scheme {
        Zip273Scheme(self.0[0])
    }

    /// Returns the commitment of this receiver.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the commitment that a sender copies into the output.
    ///
    /// Side effects: None.
    pub fn commitment(&self) -> &[u8; COMMITMENT_LEN] {
        self.0
            .last_chunk()
            .expect("a receiver is longer than its commitment")
    }

    /// Returns the encoding of this receiver as the data of a Unified Address item.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the scheme byte, then the 32-byte commitment.
    ///
    /// Side effects: None.
    pub fn to_bytes(&self) -> [u8; ZIP273_RECEIVER_LEN] {
        self.0
    }
}

/// A non-empty list of post-quantum pay-to-script-hash receivers, which a Revision 2
/// Unified Incoming Viewing Key carries.
///
/// A watch-only wallet cannot derive a post-quantum receiver from a key. The holder of
/// the spending keys therefore exports the receivers themselves.
///
/// If the viewing key holds a [`Zip273IndexMapping`], the mapping gives the position in the
/// list of the receiver for a Unified Address at each diversifier index. If the viewing key
/// holds no mapping, a Unified Address at index `j` contains the receiver at position `j`,
/// and no such address exists at an index at or beyond the length of the list.
///
/// [`Zip273IndexMapping`]: super::Zip273IndexMapping
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Zip273Receivers(Vec<u8>);

impl Zip273Receivers {
    /// Constructs a list of receivers.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `receivers`: the receivers, in the order of their positions in the list.
    ///
    /// Outputs: the list, or `None` if `receivers` is empty.
    ///
    /// Side effects: None.
    pub fn from_receivers(receivers: &[Zip273Receiver]) -> Option<Self> {
        (!receivers.is_empty())
            .then(|| Zip273Receivers(receivers.iter().flat_map(|r| r.0).collect()))
    }

    /// Constructs a list of receivers from its encoding as the data of a Unified
    /// Incoming Viewing Key item.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `data`: the concatenated encodings of the receivers.
    ///
    /// Outputs: the list, or `None` if `data` is empty or if its length is not a
    /// multiple of 33 bytes, the length of an encoded receiver.
    ///
    /// Side effects: None.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        (!data.is_empty() && data.len().is_multiple_of(ZIP273_RECEIVER_LEN))
            .then(|| Zip273Receivers(data.to_vec()))
    }

    /// Returns the encoding of this list as the data of a Unified Incoming Viewing Key
    /// item.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the concatenated encodings of the receivers, in index order.
    ///
    /// Side effects: None.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns whether this list is a prefix of another list.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `other`: the list to compare with.
    ///
    /// Outputs: `true` if `other` holds every receiver of this list at the same index, and
    /// `false` otherwise. A list is a prefix of itself.
    ///
    /// Side effects: None.
    pub fn is_prefix_of(&self, other: &Zip273Receivers) -> bool {
        // Every encoded receiver has the same length, so a prefix of the encoding is a
        // prefix of the list.
        other.0.starts_with(&self.0)
    }

    /// Returns the receiver at the given position in the list.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `index`: the position of the receiver in the list.
    ///
    /// Outputs: the receiver at `index`, or `None` if `index` is at or beyond the end of
    /// the list.
    ///
    /// Side effects: None.
    pub fn get(&self, index: usize) -> Option<Zip273Receiver> {
        self.encoded_receivers()
            .get(index)
            .copied()
            .map(Zip273Receiver)
    }

    /// Returns the receivers of this list.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the receivers, in index order. The iterator yields at least one
    /// receiver.
    ///
    /// Side effects: None.
    pub fn receivers(&self) -> impl Iterator<Item = Zip273Receiver> + '_ {
        self.encoded_receivers().iter().copied().map(Zip273Receiver)
    }

    /// Returns the number of receivers in this list.
    pub(super) fn entry_count(&self) -> u64 {
        self.encoded_receivers().len() as u64
    }

    /// Returns the encodings of the receivers of this list, in index order.
    fn encoded_receivers(&self) -> &[[u8; ZIP273_RECEIVER_LEN]] {
        // Every constructor rejects data of a length that is not a multiple of 33 bytes,
        // so no bytes remain.
        let (receivers, _) = self.0.as_chunks();
        receivers
    }
}

/// The output omits the receivers. Together, the receivers identify the payment
/// addresses of one wallet.
impl fmt::Debug for Zip273Receivers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Zip273Receivers").field(&"...").finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use proptest::prelude::*;

    use super::{Zip273Receiver, Zip273Receivers, Zip273Scheme};
    use crate::kind::unified::address::testing::arb_zip273_receivers;

    proptest! {
        #[test]
        fn receiver_list_prefix_is_the_list_order_on_receivers(
            first in arb_zip273_receivers(),
            second in arb_zip273_receivers(),
        ) {
            let first_receivers: Vec<_> = first.receivers().collect();
            let second_receivers: Vec<_> = second.receivers().collect();
            prop_assert_eq!(
                first.is_prefix_of(&second),
                second_receivers.starts_with(&first_receivers)
            );

            // Every non-empty prefix of a list, and the list itself, is a prefix.
            for len in 1..=first_receivers.len() {
                let prefix = Zip273Receivers::from_receivers(&first_receivers[..len]).unwrap();
                prop_assert!(prefix.is_prefix_of(&first));
            }

            // A list is a prefix of its extension, and an extension by at least one
            // receiver is not a prefix of the list.
            let extended = Zip273Receivers::from_receivers(
                &[first_receivers.as_slice(), second_receivers.as_slice()].concat(),
            )
            .unwrap();
            prop_assert!(first.is_prefix_of(&extended));
            prop_assert!(!extended.is_prefix_of(&first));
        }
    }

    #[test]
    fn receiver_parts_survive_construction() {
        let receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [7; 32]);
        assert_eq!(receiver.scheme(), Zip273Scheme::BONSAI);
        assert_eq!(receiver.commitment(), &[7; 32]);
        assert_eq!(Zip273Receiver::from_bytes(receiver.to_bytes()), receiver);
    }

    #[test]
    fn receiver_list_debug_output_omits_the_receivers() {
        let receivers = Zip273Receivers::from_receivers(&[
            Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [7; 32]),
            Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [8; 32]),
        ])
        .unwrap();
        assert_eq!(format!("{receivers:?}"), "Zip273Receivers(\"...\")");
    }

    #[test]
    fn empty_receiver_list_is_rejected() {
        assert_eq!(Zip273Receivers::from_receivers(&[]), None);
        assert_eq!(Zip273Receivers::from_bytes(&[]), None);
    }

    #[test]
    fn receiver_list_data_with_partial_receiver_is_rejected() {
        assert_eq!(Zip273Receivers::from_bytes(&[0; 32]), None);
        assert_eq!(Zip273Receivers::from_bytes(&[0; 34]), None);
        assert_eq!(Zip273Receivers::from_bytes(&[0; 65]), None);
    }
}
