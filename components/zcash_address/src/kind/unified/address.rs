use alloc::vec::Vec;
use core::convert::TryInto;

use zcash_protocol::{PoolType, consensus::NetworkType};

use super::{
    DataTypecode, ParseError, Uitem, Zip273Receiver,
    private::{ContainerKind, SealedItem},
};
use crate::{constants, unified::Revision};

/// The set of known Receivers for Unified Addresses.
///
/// Defined in [ZIP 316](https://zips.z.cash/zip-0316).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Receiver {
    Orchard([u8; 43]),
    Sapling([u8; 43]),
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
    Zip273(Zip273Receiver),
    Unknown { typecode: u32, data: Vec<u8> },
}

impl SealedItem for Receiver {
    fn parse(typecode: DataTypecode, addr: &[u8]) -> Result<Self, ParseError> {
        match typecode {
            DataTypecode::P2pkh => addr.try_into().map(Receiver::P2pkh),
            DataTypecode::P2sh => addr.try_into().map(Receiver::P2sh),
            DataTypecode::Sapling => addr.try_into().map(Receiver::Sapling),
            DataTypecode::Orchard => addr.try_into().map(Receiver::Orchard),
            DataTypecode::Zip273 => addr
                .try_into()
                .map(|bytes| Receiver::Zip273(Zip273Receiver::from_bytes(bytes))),
            // Preserve unknown typecodes for forward compatibility.
            DataTypecode::Unknown(tc) => Ok(Receiver::Unknown {
                typecode: tc,
                data: addr.to_vec(),
            }),
        }
        .map_err(|e| {
            ParseError::InvalidEncoding(format!(
                "Invalid address for typecode {}: {e}",
                u32::from(typecode)
            ))
        })
    }

    fn typecode(&self) -> DataTypecode {
        match self {
            Receiver::P2pkh(_) => DataTypecode::P2pkh,
            Receiver::P2sh(_) => DataTypecode::P2sh,
            Receiver::Sapling(_) => DataTypecode::Sapling,
            Receiver::Orchard(_) => DataTypecode::Orchard,
            Receiver::Zip273(_) => DataTypecode::Zip273,
            Receiver::Unknown { typecode, .. } => DataTypecode::Unknown(*typecode),
        }
    }

    fn data(&self) -> &[u8] {
        match self {
            Receiver::P2pkh(data) => data,
            Receiver::P2sh(data) => data,
            Receiver::Sapling(data) => data,
            Receiver::Orchard(data) => data,
            Receiver::Zip273(receiver) => &receiver.0,
            Receiver::Unknown { data, .. } => data,
        }
    }
}

/// A Unified Address.
///
/// # Examples
///
/// ```
/// # use core::convert::Infallible;
/// # use zcash_protocol::consensus::NetworkType;
/// use zcash_address::{
///     unified::{self, Container, Encoding},
///     ConversionError, TryFromAddress, ZcashAddress,
/// };
///
/// # #[cfg(not(feature = "std"))]
/// # fn main() {}
/// # #[cfg(feature = "std")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let address_from_user = || "u1pg2aaph7jp8rpf6yhsza25722sg5fcn3vaca6ze27hqjw7jvvhhuxkpcg0ge9xh6drsgdkda8qjq5chpehkcpxf87rnjryjqwymdheptpvnljqqrjqzjwkc2ma6hcq666kgwfytxwac8eyex6ndgr6ezte66706e3vaqrd25dzvzkc69kw0jgywtd0cmq52q5lkw6uh7hyvzjse8ksx";
/// let example_ua: &str = address_from_user();
///
/// // We can parse this directly as a `unified::Address`:
/// let (network, _revision, ua) = unified::Address::decode(example_ua)?;
///
/// // Or we can parse via `ZcashAddress` (which you should do):
/// struct MyUnifiedAddress(unified::Address);
/// impl TryFromAddress for MyUnifiedAddress {
///     // In this example we aren't checking the validity of the
///     // inner Unified Address, but your code should do so!
///     type Error = Infallible;
///
///     fn try_from_unified(
///         _net: NetworkType,
///         ua: unified::Address
///     ) -> Result<Self, ConversionError<Self::Error>> {
///         Ok(MyUnifiedAddress(ua))
///     }
/// }
/// let addr: ZcashAddress = example_ua.parse()?;
/// let parsed = addr.convert_if_network::<MyUnifiedAddress>(network)?;
/// assert_eq!(parsed.0, ua);
///
/// // We can obtain the receivers for the UA in preference order
/// // (the order in which wallets should prefer to use them):
/// let receivers: Vec<unified::Receiver> = ua.items();
///
/// // And we can create the UA from a list of receivers:
/// let new_ua = unified::Address::try_from_items(
///     unified::Revision::R0,
///     receivers.into_iter().map(unified::Uitem::Data).collect(),
/// )?;
/// assert_eq!(new_ua, ua);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Address {
    /// The kind of HRP in the encoding of this address. The kind also determines the
    /// revision of this address.
    pub(crate) hrp: AddressHrp,
    pub(crate) items: Vec<Uitem<Receiver>>,
}

/// A kind of human-readable part (HRP) for the encoding of a Unified Address.
///
/// [ZIP 316] defines one HRP per network for Revision 0. For Revision 2, it defines two
/// HRPs per network: a shielded-only HRP and a transparent-including HRP.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AddressHrp {
    /// The Revision 0 HRP, `u` on Mainnet.
    R0,
    /// The shielded-only Revision 2 HRP, `zu` on Mainnet.
    R2ShieldedOnly,
    /// The transparent-including Revision 2 HRP, `tu` on Mainnet.
    R2TransparentIncluding,
}

impl AddressHrp {
    /// Returns the revision of an address with this kind of HRP.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: [`Revision::R0`] for [`AddressHrp::R0`], and [`Revision::R2`] for the
    /// two Revision 2 kinds.
    ///
    /// Side effects: None.
    fn revision(self) -> Revision {
        match self {
            AddressHrp::R0 => Revision::R0,
            AddressHrp::R2ShieldedOnly | AddressHrp::R2TransparentIncluding => Revision::R2,
        }
    }

    /// Returns the HRP of this kind on a network.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `network`: the network of the encoding.
    ///
    /// Outputs: the HRP string, for example `tu` for
    /// [`AddressHrp::R2TransparentIncluding`] on Mainnet.
    ///
    /// Side effects: None.
    fn on_network(self, network: NetworkType) -> &'static str {
        match self {
            AddressHrp::R0 => constants::hrp_unified_address(network),
            AddressHrp::R2ShieldedOnly => constants::hrp_unified_address_r2(network),
            AddressHrp::R2TransparentIncluding => constants::hrp_unified_address_r2_ti(network),
        }
    }
}

/// Returns the kind of HRP for a Revision 2 address that holds the given items, for an
/// address that was not decoded from an encoding.
///
/// Preconditions: None.
///
/// Inputs:
/// - `items`: the items of a Revision 2 address.
///
/// Outputs: [`AddressHrp::R2TransparentIncluding`] if `items` holds a transparent
/// receiver, or a receiver of a type that this library does not recognize.
/// [`AddressHrp::R2ShieldedOnly`] otherwise. Under ZIP 316, a `zu` address must not hold
/// an item that could make transactions to it distinguishable on chain, and the effect of
/// an unrecognized receiver is unknown.
///
/// Side effects: None.
fn r2_hrp_for_items(items: &[Uitem<Receiver>]) -> AddressHrp {
    let requires_transparent_including = items.iter().any(|item| {
        matches!(
            item,
            Uitem::Data(d)
                if d.typecode().is_transparent()
                    || matches!(d.typecode(), DataTypecode::Unknown(_))
        )
    });
    if requires_transparent_including {
        AddressHrp::R2TransparentIncluding
    } else {
        AddressHrp::R2ShieldedOnly
    }
}

impl Address {
    /// Returns whether this address holds a receiver that can receive value in the given
    /// pool.
    ///
    /// - A P2PKH or P2SH receiver can receive value in [`PoolType::LEGACY_TRANSPARENT`].
    /// - A post-quantum P2SH receiver can receive value in [`PoolType::ZIP273_TRANSPARENT`].
    /// - A Sapling receiver can receive value in [`PoolType::SAPLING`].
    /// - An Orchard receiver can receive value in [`PoolType::ORCHARD`] and in
    ///   [`PoolType::IRONWOOD`].
    ///
    /// An unknown receiver can receive value in no pool.
    pub fn has_receiver_of_type(&self, pool_type: PoolType) -> bool {
        self.items.iter().any(|item| match item {
            Uitem::Data(Receiver::Orchard(_)) => {
                pool_type == PoolType::ORCHARD || pool_type == PoolType::IRONWOOD
            }
            Uitem::Data(Receiver::Sapling(_)) => pool_type == PoolType::SAPLING,
            Uitem::Data(Receiver::P2pkh(_) | Receiver::P2sh(_)) => {
                pool_type == PoolType::LEGACY_TRANSPARENT
            }
            Uitem::Data(Receiver::Zip273(_)) => pool_type == PoolType::ZIP273_TRANSPARENT,
            Uitem::Data(Receiver::Unknown { .. }) => false,
            Uitem::Metadata(_) => false,
        })
    }

    /// Returns whether this address contains the given receiver.
    pub fn contains_receiver(&self, receiver: &Receiver) -> bool {
        self.items.iter().any(|item| match item {
            Uitem::Data(r) => r == receiver,
            Uitem::Metadata(_) => false,
        })
    }

    /// Returns whether this address can receive a memo.
    pub fn can_receive_memo(&self) -> bool {
        self.items.iter().any(|item| {
            matches!(
                item,
                Uitem::Data(Receiver::Sapling(_)) | Uitem::Data(Receiver::Orchard(_))
            )
        })
    }
}

impl super::private::SealedContainer for Address {
    const MAINNET: &'static str = constants::mainnet::HRP_UNIFIED_ADDRESS;
    const TESTNET: &'static str = constants::testnet::HRP_UNIFIED_ADDRESS;
    const REGTEST: &'static str = constants::regtest::HRP_UNIFIED_ADDRESS;

    const MAINNET_R2: &'static str = constants::mainnet::HRP_UNIFIED_ADDRESS_R2;
    const TESTNET_R2: &'static str = constants::testnet::HRP_UNIFIED_ADDRESS_R2;
    const REGTEST_R2: &'static str = constants::regtest::HRP_UNIFIED_ADDRESS_R2;

    const MAINNET_R2_TI: &'static str = constants::mainnet::HRP_UNIFIED_ADDRESS_R2_TI;
    const TESTNET_R2_TI: &'static str = constants::testnet::HRP_UNIFIED_ADDRESS_R2_TI;
    const REGTEST_R2_TI: &'static str = constants::regtest::HRP_UNIFIED_ADDRESS_R2_TI;

    const KIND: ContainerKind = ContainerKind::Address;

    fn from_inner(revision: Revision, items: Vec<Uitem<Receiver>>) -> Self {
        let hrp = match revision {
            Revision::R0 => AddressHrp::R0,
            Revision::R2 => r2_hrp_for_items(&items),
        };
        Self { hrp, items }
    }

    fn encoding_hrp(&self, network: &NetworkType) -> &'static str {
        self.hrp.on_network(*network)
    }

    fn with_decoded_hrp(self, hrp: &str) -> Result<Self, ParseError> {
        let decoded_hrp = match self.hrp {
            // Revision 0 has one HRP per network.
            AddressHrp::R0 => AddressHrp::R0,
            AddressHrp::R2ShieldedOnly | AddressHrp::R2TransparentIncluding => {
                if hrp == Self::MAINNET_R2_TI
                    || hrp == Self::TESTNET_R2_TI
                    || hrp == Self::REGTEST_R2_TI
                {
                    AddressHrp::R2TransparentIncluding
                } else {
                    AddressHrp::R2ShieldedOnly
                }
            }
        };

        // A `zu` address must not hold a transparent receiver. A `zu` address may hold a
        // receiver of a type that this library does not recognize, such as a shielded
        // receiver type that a later revision of ZIP 316 defines.
        let has_transparent = self
            .items
            .iter()
            .any(|item| matches!(item, Uitem::Data(r) if r.typecode().is_transparent()));
        if decoded_hrp == AddressHrp::R2ShieldedOnly && has_transparent {
            return Err(ParseError::TransparentReceiverInR2Address);
        }

        Ok(Self {
            hrp: decoded_hrp,
            ..self
        })
    }
}

impl super::Encoding for Address {}
impl super::Container for Address {
    type Item = Receiver;

    fn revision(&self) -> Revision {
        self.hrp.revision()
    }

    fn items_as_parsed(&self) -> &[Uitem<Receiver>] {
        &self.items
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;

    use proptest::{
        array::{uniform11, uniform20, uniform32},
        collection::vec,
        prelude::*,
        sample::select,
        strategy::Strategy,
    };

    use super::{Address, AddressHrp, Receiver};
    use crate::unified::{
        DataTypecode, METADATA_TYPECODE_MIN, MetadataItem, Uitem, Zip273Fvk, Zip273IndexMapping,
        Zip273IndexRecord, Zip273Receiver, Zip273Receivers, Zip273Scheme, Zip273ScriptPattern,
    };

    /// The largest number of receivers in a list that [`arb_zip273_receivers`]
    /// generates.
    const MAX_ZIP273_RECEIVERS: usize = 8;

    prop_compose! {
        fn uniform43()(a in uniform11(0u8..), b in uniform32(0u8..)) -> [u8; 43] {
            let mut c = [0; 43];
            c[..11].copy_from_slice(&a);
            c[11..].copy_from_slice(&b);
            c
        }
    }

    /// A strategy to generate an arbitrary P2PKH or P2SH data typecode.
    ///
    /// The strategy never generates the post-quantum P2SH typecode. A container that holds
    /// an item of that typecode cannot also hold a P2PKH item, a P2SH item or a Sapling item.
    pub fn arb_transparent_typecode() -> impl Strategy<Value = DataTypecode> {
        select(vec![DataTypecode::P2pkh, DataTypecode::P2sh])
    }

    /// A strategy to generate an unrecognised data typecode below the metadata range.
    pub fn arb_unknown_typecode() -> impl Strategy<Value = DataTypecode> {
        // The data typecode with the highest value that this crate recognizes.
        let highest_known = DataTypecode::Zip273;
        ((u32::from(highest_known) + 1)..METADATA_TYPECODE_MIN).prop_map(DataTypecode::Unknown)
    }

    /// A strategy to generate a shielded data typecode, as ZIP 316 defines one: Sapling
    /// or Orchard.
    pub fn arb_shielded_typecode() -> impl Strategy<Value = DataTypecode> {
        select(vec![DataTypecode::Sapling, DataTypecode::Orchard])
    }

    /// A strategy to generate an arbitrary post-quantum signature scheme identifier,
    /// including identifiers with no defined signature scheme.
    pub fn arb_zip273_scheme() -> impl Strategy<Value = Zip273Scheme> {
        any::<u8>().prop_map(Zip273Scheme::from_u8)
    }

    prop_compose! {
        /// A strategy to generate an arbitrary post-quantum P2SH receiver.
        pub fn arb_zip273_receiver()(
            scheme in arb_zip273_scheme(),
            commitment in uniform32(any::<u8>()),
        ) -> Zip273Receiver {
            Zip273Receiver::from_parts(scheme, commitment)
        }
    }

    prop_compose! {
        /// A strategy to generate an arbitrary non-empty list of post-quantum P2SH
        /// receivers.
        pub fn arb_zip273_receivers()(
            receivers in vec(arb_zip273_receiver(), 1..=MAX_ZIP273_RECEIVERS),
        ) -> Zip273Receivers {
            Zip273Receivers::from_receivers(&receivers)
                .expect("the strategy generates at least one receiver")
        }
    }

    /// A strategy to generate an arbitrary Bonsai single-key full viewing key item.
    pub fn arb_zip273_single_key_fvk() -> impl Strategy<Value = Zip273Fvk> {
        vec(
            [uniform32(any::<u8>()), uniform32(any::<u8>())],
            1..=MAX_ZIP273_RECEIVERS,
        )
        .prop_map(|keys| {
            /// The length in bytes of a Bonsai public key.
            const KEY_LEN: usize = 40;

            let entry_count = u32::try_from(keys.len()).expect("the list is short");
            let key_data: Vec<u8> = keys
                .iter()
                .flat_map(|key| key.as_flattened()[..KEY_LEN].to_vec())
                .collect();
            Zip273Fvk::from_parts(
                Zip273Scheme::BONSAI,
                Zip273ScriptPattern::SINGLE_KEY,
                entry_count,
                &key_data,
            )
            .expect("the key data has one key for each entry")
        })
    }

    prop_compose! {
        /// A strategy to generate an arbitrary full viewing key item with a script pattern
        /// that no ZIP assigns.
        ///
        /// The item is long enough to be the only item of a Unified Full Viewing Key.
        pub fn arb_zip273_unknown_pattern_fvk()(
            scheme in arb_zip273_scheme(),
            script_pattern in 2u8..,
            entry_count in 1..=Zip273Fvk::MAX_ENTRIES,
            key_data in vec(any::<u8>(), 32..128),
        ) -> Zip273Fvk {
            let script_pattern = Zip273ScriptPattern::from_u8(script_pattern);
            Zip273Fvk::from_parts(scheme, script_pattern, entry_count, &key_data)
                .expect("the entry count is in range and the key data is not empty")
        }
    }

    /// A strategy to generate an arbitrary post-quantum P2SH full viewing key item that an
    /// Orchard item can accompany.
    pub fn arb_zip273_fvk() -> impl Strategy<Value = Zip273Fvk> {
        prop_oneof![
            arb_zip273_single_key_fvk(),
            arb_zip273_unknown_pattern_fvk()
        ]
    }

    /// A strategy to generate an arbitrary index mapping, which can be empty, for a
    /// post-quantum P2SH item with `entry_count` entries.
    pub fn arb_zip273_index_mapping(entry_count: u32) -> impl Strategy<Value = Zip273IndexMapping> {
        let len = 0..=MAX_ZIP273_RECEIVERS;
        (
            prop::collection::btree_set(0..=Zip273IndexMapping::MAX_DIVERSIFIER_INDEX, len.clone()),
            prop::collection::hash_set(0..entry_count, 0..=(entry_count as usize).min(*len.end())),
        )
            .prop_map(|(diversifier_indices, array_indices)| {
                let records: Vec<_> = diversifier_indices
                    .into_iter()
                    .zip(array_indices)
                    .map(|(diversifier_index, array_index)| {
                        Zip273IndexRecord::from_parts(diversifier_index, array_index)
                            .expect("the diversifier index is in range")
                    })
                    .collect();
                Zip273IndexMapping::from_records(&records)
                    .expect("the records are in order and have distinct array indices")
            })
    }

    /// A strategy to generate an arbitrary set of data typecodes that is valid for a
    /// Revision 0 Unified Address. Each set contains at least one Sapling or Orchard
    /// typecode, at most one unrecognised typecode, and at most one of the P2SH and
    /// P2PKH transparent typecodes.
    pub fn arb_typecodes() -> impl Strategy<Value = BTreeSet<DataTypecode>> {
        (
            prop::collection::btree_set(arb_shielded_typecode(), 1..=2),
            prop::option::of(arb_unknown_typecode()),
            prop::option::of(arb_transparent_typecode()),
        )
            .prop_map(|(shielded, unknown, transparent)| {
                shielded
                    .into_iter()
                    .chain(unknown)
                    .chain(transparent)
                    .collect()
            })
    }

    /// Generates an arbitrary sequence of Unified address items containing receivers
    /// corresponding to the provided set of typecodes, in canonical encoding order. The
    /// receivers of this address are likely to not represent valid protocol receivers,
    /// and should only be used for testing parsing and/or encoding functions that do not
    /// concern themselves with the validity of the underlying receivers.
    pub fn arb_unified_address_for_typecodes(
        typecodes: BTreeSet<DataTypecode>,
    ) -> impl Strategy<Value = Vec<Uitem<Receiver>>> {
        typecodes
            .into_iter()
            .map(|tc| match tc {
                DataTypecode::P2pkh => uniform20(0u8..).prop_map(Receiver::P2pkh).boxed(),
                DataTypecode::P2sh => uniform20(0u8..).prop_map(Receiver::P2sh).boxed(),
                DataTypecode::Sapling => uniform43().prop_map(Receiver::Sapling).boxed(),
                DataTypecode::Orchard => uniform43().prop_map(Receiver::Orchard).boxed(),
                DataTypecode::Zip273 => arb_zip273_receiver().prop_map(Receiver::Zip273).boxed(),
                DataTypecode::Unknown(typecode) => vec(any::<u8>(), 32..256)
                    .prop_map(move |data| Receiver::Unknown { typecode, data })
                    .boxed(),
            })
            .map(|s| s.prop_map(Uitem::Data))
            .collect::<Vec<_>>()
    }

    /// Generates an arbitrary R0 Unified address (shielded with optional transparent).
    pub fn arb_unified_address() -> impl Strategy<Value = Address> {
        arb_typecodes()
            .prop_flat_map(arb_unified_address_for_typecodes)
            .prop_map(|items| Address {
                hrp: AddressHrp::R0,
                items,
            })
    }

    /// Generates an arbitrary set of metadata items.
    pub fn arb_metadata_items() -> impl Strategy<Value = Vec<Uitem<Receiver>>> {
        (
            prop::option::of(
                any::<u32>().prop_map(|h| Uitem::Metadata(MetadataItem::ExpiryHeight(h))),
            ),
            prop::option::of(
                any::<u64>().prop_map(|t| Uitem::Metadata(MetadataItem::ExpiryTime(t))),
            ),
        )
            .prop_map(|(h, t)| h.into_iter().chain(t).collect())
    }

    /// A strategy to generate a shielded data typecode: Sapling or Orchard.
    #[cfg(feature = "test-dependencies")]
    #[deprecated(note = "use `arb_shielded_typecode`, which generates the same typecodes")]
    pub fn arb_known_shielded_typecode() -> impl Strategy<Value = DataTypecode> {
        arb_shielded_typecode()
    }

    /// Generates an arbitrary R2 shielded-only (`zu`) Unified address: at least one known
    /// shielded receiver (Sapling or Orchard), no transparent receivers, with optional metadata.
    pub fn arb_r2_shielded_address() -> impl Strategy<Value = Address> {
        (
            prop::collection::btree_set(arb_shielded_typecode(), 1..2),
            arb_metadata_items(),
        )
            .prop_flat_map(|(shielded_tcs, metadata)| {
                arb_unified_address_for_typecodes(shielded_tcs).prop_map(move |mut items| {
                    items.extend(metadata.clone());
                    Address {
                        hrp: AddressHrp::R2ShieldedOnly,
                        items,
                    }
                })
            })
    }

    /// Generates an arbitrary R2 transparent-including (`tu`) Unified address: at least one
    /// non-transparent receiver plus a transparent receiver, with optional metadata.
    pub fn arb_r2_transparent_including_address() -> impl Strategy<Value = Address> {
        (
            prop::collection::hash_set(
                prop_oneof![arb_shielded_typecode(), arb_unknown_typecode()],
                1..3,
            ),
            arb_transparent_typecode(),
            arb_metadata_items(),
        )
            .prop_flat_map(|(non_transparent_tcs, transparent_tc, metadata)| {
                let typecodes: BTreeSet<DataTypecode> = non_transparent_tcs
                    .into_iter()
                    .chain(Some(transparent_tc))
                    .collect();
                arb_unified_address_for_typecodes(typecodes).prop_map(move |mut items| {
                    items.extend(metadata.clone());
                    Address {
                        hrp: AddressHrp::R2TransparentIncluding,
                        items,
                    }
                })
            })
    }

    /// Generates an arbitrary Revision 2 (`tu`) Unified address that holds a post-quantum
    /// P2SH receiver, an optional Orchard receiver, and optional metadata.
    pub fn arb_r2_zip273_address() -> impl Strategy<Value = Address> {
        (
            prop::option::of(uniform43()),
            arb_zip273_receiver(),
            arb_metadata_items(),
        )
            .prop_map(|(orchard, pq_p2sh, metadata)| Address {
                hrp: AddressHrp::R2TransparentIncluding,
                items: orchard
                    .map(Receiver::Orchard)
                    .into_iter()
                    .chain(Some(Receiver::Zip273(pq_p2sh)))
                    .map(Uitem::Data)
                    .chain(metadata)
                    .collect(),
            })
    }
}

#[cfg(feature = "test-dependencies")]
pub mod test_vectors;

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::string::String;
    use alloc::vec::Vec;

    use crate::unified::Revision;
    use assert_matches::assert_matches;
    use zcash_encoding::MAX_COMPACT_SIZE;
    use zcash_protocol::consensus::{NetworkType, testing::arb_network_type};

    use crate::{
        kind::unified::{Container, Encoding, MetadataItem, Uitem, private::SealedContainer},
        unified::address::testing::{
            arb_r2_shielded_address, arb_r2_transparent_including_address, arb_unified_address,
        },
    };

    use proptest::prelude::*;

    use super::{Address, AddressHrp, ParseError, Receiver};
    use crate::unified::{Bech32mZip316, DataTypecode, MetadataTypecode, Typecode};

    proptest! {
        #[test]
        fn ua_roundtrip(
            network in arb_network_type(),
            ua in arb_unified_address(),
        ) {
            let encoded = ua.encode(&network);
            let decoded = Address::decode(&encoded);
            let decoded = decoded.map(|(net, _rev, addr)| (net, addr));
            prop_assert_eq!(&decoded, &Ok((network, ua)));
            let reencoded = decoded.unwrap().1.encode(&network);
            prop_assert_eq!(reencoded, encoded);
        }

        #[test]
        fn r2_shielded_ua_roundtrip(
            network in arb_network_type(),
            ua in arb_r2_shielded_address(),
        ) {
            let encoded = ua.encode(&network);
            let decoded = Address::decode(&encoded);
            let decoded = decoded.map(|(net, _rev, addr)| (net, addr));
            prop_assert_eq!(&decoded, &Ok((network, ua)));
            let reencoded = decoded.unwrap().1.encode(&network);
            prop_assert_eq!(reencoded, encoded);
        }

        #[test]
        fn r2_transparent_including_ua_roundtrip(
            network in arb_network_type(),
            ua in arb_r2_transparent_including_address(),
        ) {
            let encoded = ua.encode(&network);
            let decoded = Address::decode(&encoded);
            let decoded = decoded.map(|(net, _rev, addr)| (net, addr));
            prop_assert_eq!(&decoded, &Ok((network, ua)));
            let reencoded = decoded.unwrap().1.encode(&network);
            prop_assert_eq!(reencoded, encoded);
        }
    }

    #[test]
    fn padding() {
        // The test cases below use `Address { hrp: AddressHrp::R0, items: vec![Uitem::Data(Receiver::Orchard([1; 43]))] }` as base.
        let _ua = Address {
            hrp: AddressHrp::R0,
            items: vec![Uitem::Data(Receiver::Orchard([1; 43]))],
        };

        // Invalid padding ([0xff; 16] instead of [0x75, 0x00, 0x00, 0x00...])
        let invalid_padding = [
            0xe6, 0x59, 0xd1, 0xed, 0xf7, 0x4b, 0xe3, 0x5e, 0x5a, 0x54, 0x0e, 0x41, 0x5d, 0x2f,
            0x0c, 0x0d, 0x33, 0x42, 0xbd, 0xbe, 0x9f, 0x82, 0x62, 0x01, 0xc1, 0x1b, 0xd4, 0x1e,
            0x42, 0x47, 0x86, 0x23, 0x05, 0x4b, 0x98, 0xd7, 0x76, 0x86, 0xa5, 0xe3, 0x1b, 0xd3,
            0x03, 0xca, 0x24, 0x44, 0x8e, 0x72, 0xc1, 0x4a, 0xc6, 0xbf, 0x3f, 0x2b, 0xce, 0xa7,
            0x7b, 0x28, 0x69, 0xc9, 0x84,
        ];
        assert_eq!(
            Address::parse_internal(Address::MAINNET, &invalid_padding[..], Revision::R0),
            Err(ParseError::InvalidEncoding(
                "Invalid padding bytes".to_owned()
            ))
        );

        // Short padding (padded to 15 bytes instead of 16)
        let truncated_padding = [
            0x9a, 0x56, 0x12, 0xa3, 0x43, 0x45, 0xe0, 0x82, 0x6c, 0xac, 0x24, 0x8b, 0x3b, 0x45,
            0x72, 0x9a, 0x53, 0xd5, 0xf8, 0xda, 0xec, 0x07, 0x7c, 0xba, 0x9f, 0xa8, 0xd2, 0x97,
            0x5b, 0xda, 0x73, 0x1b, 0xd2, 0xd1, 0x32, 0x6b, 0x7b, 0x36, 0xdd, 0x57, 0x84, 0x2a,
            0xa0, 0x21, 0x23, 0x89, 0x73, 0x85, 0xe1, 0x4b, 0x3e, 0x95, 0xb7, 0xd4, 0x67, 0xbc,
            0x4b, 0x31, 0xee, 0x5a,
        ];
        assert_eq!(
            Address::parse_internal(Address::MAINNET, &truncated_padding[..], Revision::R0),
            Err(ParseError::InvalidEncoding(
                "Invalid padding bytes".to_owned()
            ))
        );
    }

    #[test]
    fn truncated() {
        // - Missing the last data byte of the Sapling receiver.
        let truncated_sapling_data = [
            0xaa, 0xb0, 0x6e, 0x7b, 0x26, 0x7a, 0x22, 0x17, 0x39, 0xfa, 0x07, 0x69, 0xe9, 0x32,
            0x2b, 0xac, 0x8c, 0x9e, 0x5e, 0x8a, 0xd9, 0x24, 0x06, 0x5a, 0x13, 0x79, 0x3a, 0x8d,
            0xb4, 0x52, 0xfa, 0x18, 0x4e, 0x33, 0x4d, 0x8c, 0x17, 0x77, 0x4d, 0x63, 0x69, 0x34,
            0x22, 0x70, 0x3a, 0xea, 0x30, 0x82, 0x5a, 0x6b, 0x37, 0xd1, 0x0d, 0xbe, 0x20, 0xab,
            0x82, 0x86, 0x98, 0x34, 0x6a, 0xd8, 0x45, 0x40, 0xd0, 0x25, 0x60, 0xbf, 0x1e, 0xb6,
            0xeb, 0x06, 0x85, 0x70, 0x4c, 0x42, 0xbc, 0x19, 0x14, 0xef, 0x7a, 0x05, 0xa0, 0x71,
            0xb2, 0x63, 0x80, 0xbb, 0xdc, 0x12, 0x08, 0x48, 0x28, 0x8f, 0x1c, 0x9e, 0xc3, 0x42,
            0xc6, 0x5e, 0x68, 0xa2, 0x78, 0x6c, 0x9e,
        ];
        assert_matches!(
            Address::parse_internal(Address::MAINNET, &truncated_sapling_data[..], Revision::R0),
            Err(ParseError::InvalidEncoding(_))
        );

        // - Truncated after the typecode of the Sapling receiver.
        let truncated_after_sapling_typecode = [
            0x87, 0x7a, 0xdf, 0x79, 0x6b, 0xe3, 0xb3, 0x40, 0xef, 0xe4, 0x5d, 0xc2, 0x91, 0xa2,
            0x81, 0xfc, 0x7d, 0x76, 0xbb, 0xb0, 0x58, 0x98, 0x53, 0x59, 0xd3, 0x3f, 0xbc, 0x4b,
            0x86, 0x59, 0x66, 0x62, 0x75, 0x92, 0xba, 0xcc, 0x31, 0x1e, 0x60, 0x02, 0x3b, 0xd8,
            0x4c, 0xdf, 0x36, 0xa1, 0xac, 0x82, 0x57, 0xed, 0x0c, 0x98, 0x49, 0x8f, 0x49, 0x7e,
            0xe6, 0x70, 0x36, 0x5b, 0x7b, 0x9e,
        ];
        assert_matches!(
            Address::parse_internal(
                Address::MAINNET,
                &truncated_after_sapling_typecode[..],
                Revision::R0
            ),
            Err(ParseError::InvalidEncoding(_))
        );
    }

    #[test]
    fn duplicate_typecode() {
        let ua = Address {
            hrp: AddressHrp::R0,
            items: vec![
                Uitem::Data(Receiver::Sapling([1; 43])),
                Uitem::Data(Receiver::Sapling([2; 43])),
            ],
        };
        let encoded = ua.to_jumbled_bytes(Address::MAINNET);
        assert_eq!(
            Address::parse_internal(Address::MAINNET, &encoded[..], Revision::R0),
            Err(ParseError::DuplicateTypecode(Typecode::Data(
                super::super::DataTypecode::Sapling
            )))
        );
    }

    #[test]
    fn p2pkh_and_p2sh() {
        let ua = Address {
            hrp: AddressHrp::R0,
            items: vec![
                Uitem::Data(Receiver::P2pkh([0; 20])),
                Uitem::Data(Receiver::P2sh([0; 20])),
            ],
        };
        let encoded = ua.to_jumbled_bytes(Address::MAINNET);
        assert_eq!(
            Address::parse_internal(Address::MAINNET, &encoded[..], Revision::R0),
            Err(ParseError::BothP2phkAndP2sh)
        );
    }

    #[test]
    fn addresses_out_of_order() {
        let ua = Address {
            hrp: AddressHrp::R0,
            items: vec![
                Uitem::Data(Receiver::Sapling([0; 43])),
                Uitem::Data(Receiver::P2pkh([0; 20])),
            ],
        };
        let encoded = ua.to_jumbled_bytes(Address::MAINNET);
        assert_eq!(
            Address::parse_internal(Address::MAINNET, &encoded[..], Revision::R0),
            Err(ParseError::InvalidTypecodeOrder)
        );
    }

    #[test]
    fn only_transparent() {
        let ua = Address {
            hrp: AddressHrp::R0,
            items: vec![Uitem::Data(Receiver::P2pkh([0; 20]))],
        };
        let encoded = ua.to_jumbled_bytes(Address::MAINNET);
        assert_eq!(
            Address::parse_internal(Address::MAINNET, &encoded[..], Revision::R0),
            Err(ParseError::OnlyTransparent)
        );
    }

    #[test]
    fn r0_address_with_only_transparent_and_unknown_receivers_is_rejected() {
        // ZIP 316 requires a Revision 0 address to contain a Sapling or Orchard
        // receiver. A sender ignores an unrecognised receiver, so a parser that
        // accepted this address would let a sender fall back to the P2PKH receiver.
        // A data typecode from the range ZIP 316 reserves for experiments.
        const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

        let items = vec![
            Uitem::Data(Receiver::P2pkh([0; 20])),
            Uitem::Data(Receiver::Unknown {
                typecode: EXPERIMENTAL_TYPECODE,
                data: vec![0; 32],
            }),
        ];
        assert_eq!(
            Address::try_from_items(Revision::R0, items.clone()),
            Err(ParseError::OnlyTransparent)
        );

        let ua = Address {
            hrp: AddressHrp::R0,
            items,
        };
        let encoded = ua.to_jumbled_bytes(Address::MAINNET);
        assert_eq!(
            Address::parse_internal(Address::MAINNET, &encoded[..], Revision::R0),
            Err(ParseError::OnlyTransparent)
        );
    }

    #[test]
    fn r0_address_with_only_an_unknown_receiver_is_rejected() {
        // A data typecode from the range ZIP 316 reserves for experiments.
        const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

        let items = vec![Uitem::Data(Receiver::Unknown {
            typecode: EXPERIMENTAL_TYPECODE,
            data: vec![0; 32],
        })];
        assert_eq!(
            Address::try_from_items(Revision::R0, items),
            Err(ParseError::OnlyTransparent)
        );
    }

    #[test]
    fn r0_address_with_a_shielded_and_an_unknown_receiver_is_accepted() {
        // A data typecode from the range ZIP 316 reserves for experiments.
        const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

        let items = vec![
            Uitem::Data(Receiver::P2pkh([0; 20])),
            Uitem::Data(Receiver::Sapling([0; 43])),
            Uitem::Data(Receiver::Unknown {
                typecode: EXPERIMENTAL_TYPECODE,
                data: vec![0; 32],
            }),
        ];
        let ua = Address::try_from_items(Revision::R0, items).unwrap();
        let encoded = ua.encode(&NetworkType::Main);
        assert_eq!(
            Address::decode(&encoded),
            Ok((NetworkType::Main, Revision::R0, ua))
        );
    }

    #[test]
    fn receivers_are_sorted() {
        let ua = Address {
            hrp: AddressHrp::R0,
            items: vec![
                Uitem::Data(Receiver::P2pkh([0; 20])),
                Uitem::Data(Receiver::Orchard([0; 43])),
                Uitem::Data(Receiver::Unknown {
                    typecode: 0xff,
                    data: vec![],
                }),
                Uitem::Data(Receiver::Sapling([0; 43])),
            ],
        };

        assert_eq!(
            ua.items(),
            vec![
                Receiver::Orchard([0; 43]),
                Receiver::Sapling([0; 43]),
                Receiver::P2pkh([0; 20]),
                Receiver::Unknown {
                    typecode: 0xff,
                    data: vec![],
                },
            ]
        )
    }

    #[test]
    fn address_receiver_queries() {
        use zcash_protocol::PoolType;

        // A UA with all receiver types
        let ua = Address {
            hrp: AddressHrp::R0,
            items: vec![
                Uitem::Data(Receiver::Orchard([0; 43])),
                Uitem::Data(Receiver::Sapling([1; 43])),
                Uitem::Data(Receiver::P2pkh([2; 20])),
            ],
        };

        // has_receiver_of_type
        assert!(ua.has_receiver_of_type(PoolType::ORCHARD));
        assert!(ua.has_receiver_of_type(PoolType::SAPLING));
        assert!(ua.has_receiver_of_type(PoolType::LEGACY_TRANSPARENT));

        // can_receive_memo: true only when Sapling or Orchard is present
        assert!(ua.can_receive_memo());

        // contains_receiver: exact data match required
        assert!(ua.contains_receiver(&Receiver::Orchard([0; 43])));
        assert!(!ua.contains_receiver(&Receiver::Orchard([1; 43]))); // same type, different data

        // Transparent-only address cannot receive memos
        let transparent_only = Address {
            hrp: AddressHrp::R0,
            items: vec![Uitem::Data(Receiver::P2pkh([0; 20]))],
        };
        assert!(!transparent_only.can_receive_memo());
        assert!(!transparent_only.has_receiver_of_type(PoolType::ORCHARD));
        assert!(!transparent_only.has_receiver_of_type(PoolType::SAPLING));
        assert!(transparent_only.has_receiver_of_type(PoolType::LEGACY_TRANSPARENT));

        // Unknown receiver does not count for any pool type
        let with_unknown = Address {
            hrp: AddressHrp::R0,
            items: vec![
                Uitem::Data(Receiver::Orchard([0; 43])),
                Uitem::Data(Receiver::Unknown {
                    typecode: 0xAA,
                    data: vec![0; 32],
                }),
            ],
        };
        assert!(!with_unknown.has_receiver_of_type(PoolType::SAPLING));
        // Unknown receiver is NOT counted as transparent
        assert!(!with_unknown.has_receiver_of_type(PoolType::LEGACY_TRANSPARENT));
    }

    #[test]
    fn r2_address_with_expiry() {
        // Construct an R2 address with Orchard + ExpiryHeight (no transparent = zu).
        let items = vec![
            Uitem::Data(Receiver::Orchard([7; 43])),
            Uitem::Metadata(MetadataItem::ExpiryHeight(1_000_000)),
        ];
        let ua = Address::try_from_items(Revision::R2, items).unwrap();
        assert_eq!(ua.revision(), Revision::R2);

        // Round-trip through encoding.
        let encoded = ua.encode(&NetworkType::Main);
        assert!(encoded.starts_with("zu1")); // shielded-only R2 mainnet HRP
        let (net, rev, decoded) = Address::decode(&encoded).unwrap();
        assert_eq!(net, NetworkType::Main);
        assert_eq!(rev, Revision::R2);
        assert_eq!(decoded, ua);

        // Check that metadata is preserved.
        let meta: Vec<_> = decoded.metadata_items();
        assert_eq!(meta.len(), 1);
        assert_eq!(*meta[0], MetadataItem::ExpiryHeight(1_000_000));
    }

    #[test]
    fn r2_tu_address_with_transparent() {
        // R2 addresses with transparent receivers encode as tu.
        let items = vec![
            Uitem::Data(Receiver::P2pkh([0; 20])),
            Uitem::Data(Receiver::Orchard([0; 43])),
            Uitem::Metadata(MetadataItem::ExpiryHeight(1_000_000)),
        ];
        let ua = Address::try_from_items(Revision::R2, items).unwrap();

        let encoded = ua.encode(&NetworkType::Main);
        assert!(encoded.starts_with("tu1")); // transparent-including R2 mainnet HRP

        // Round-trip decode.
        let (net, rev, decoded) = Address::decode(&encoded).unwrap();
        assert_eq!(net, NetworkType::Main);
        assert_eq!(rev, Revision::R2);
        assert_eq!(decoded, ua);
    }

    #[test]
    fn zu_address_rejects_transparent() {
        // Manually construct a zu-encoded payload containing transparent data.
        // The parse_internal with zu HRP should reject it.
        use crate::kind::unified::private::SealedContainer;

        let ua = Address {
            hrp: AddressHrp::R2TransparentIncluding,
            items: vec![
                Uitem::Data(Receiver::P2pkh([0; 20])),
                Uitem::Data(Receiver::Orchard([0; 43])),
                Uitem::Metadata(MetadataItem::ExpiryHeight(1_000_000)),
            ],
        };
        let encoded = ua.to_jumbled_bytes(Address::MAINNET_R2);
        assert_eq!(
            Address::parse_internal(Address::MAINNET_R2, &encoded[..], Revision::R2),
            Err(ParseError::TransparentReceiverInR2Address)
        );
    }

    #[test]
    fn tu_transparent_only_roundtrip() {
        // A tu address with only P2pkh + ExpiryHeight (no shielded) is valid.
        let items = vec![
            Uitem::Data(Receiver::P2pkh([1; 20])),
            Uitem::Metadata(MetadataItem::ExpiryHeight(500_000)),
        ];
        let ua = Address::try_from_items(Revision::R2, items).unwrap();

        let encoded = ua.encode(&NetworkType::Main);
        assert!(encoded.starts_with("tu1")); // transparent-including HRP

        // Round-trip.
        let (net, rev, decoded) = Address::decode(&encoded).unwrap();
        assert_eq!(net, NetworkType::Main);
        assert_eq!(rev, Revision::R2);
        assert_eq!(decoded, ua);
    }

    #[test]
    fn r2_rejects_metadata_only_container() {
        // An R2 address with only metadata (no data items) should fail.
        let items = vec![Uitem::Metadata(MetadataItem::ExpiryHeight(100))];
        assert_eq!(
            Address::try_from_items(Revision::R2, items),
            Err(ParseError::NoDataItems)
        );
    }

    #[test]
    fn r0_rejects_metadata_only_container() {
        // A container holding only metadata items has no data item whatever its
        // revision, which is distinct from holding only transparent items.
        // An unassigned metadata typecode below the MUST-understand range (which
        // starts at `0xE0`), so that a Revision 0 container may carry it without
        // being rejected as not understood.
        const SHOULD_UNDERSTAND_METADATA_TYPECODE: u32 = 0xC1;

        let items = vec![Uitem::Metadata(MetadataItem::Unknown {
            typecode: SHOULD_UNDERSTAND_METADATA_TYPECODE,
            data: vec![],
        })];
        assert_eq!(
            Address::try_from_items(Revision::R0, items),
            Err(ParseError::NoDataItems)
        );
    }

    /// Encodes the items of `ua` with the given prefix, without consulting the prefix
    /// that `ua` records.
    fn encode_with_prefix(ua: &Address, hrp: &str) -> String {
        bech32::encode::<Bech32mZip316>(
            bech32::Hrp::parse_unchecked(hrp),
            &ua.to_jumbled_bytes(hrp),
        )
        .unwrap()
    }

    /// Item lists that hold a data item of a type that this library does not recognize.
    fn items_with_unrecognised_receiver() -> [Vec<Uitem<Receiver>>; 2] {
        // A data typecode from the range ZIP 316 reserves for experiments
        // (`0xFFFA..=0xFFFF`), which no revision assigns a meaning to.
        const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

        let unrecognised = Uitem::Data(Receiver::Unknown {
            typecode: EXPERIMENTAL_TYPECODE,
            data: vec![0; 32],
        });
        [
            vec![unrecognised.clone()],
            vec![Uitem::Data(Receiver::Orchard([1; 43])), unrecognised],
        ]
    }

    #[test]
    fn constructed_address_with_unrecognised_receiver_uses_tu() {
        // ZIP 316 forbids a `zu` address to hold an item that could make transactions
        // to it distinguishable on chain. The effect of an unrecognised receiver is
        // unknown, so a constructed address that holds one is encoded as `tu`.
        for items in items_with_unrecognised_receiver() {
            let ua = Address::try_from_items(Revision::R2, items).unwrap();

            let encoded = ua.encode(&NetworkType::Main);
            assert!(
                encoded.starts_with("tu1"),
                "expected a tu address: {encoded}"
            );

            let (net, rev, decoded) = Address::decode(&encoded).unwrap();
            assert_eq!(net, NetworkType::Main);
            assert_eq!(rev, Revision::R2);
            assert_eq!(decoded, ua);
            assert_eq!(decoded.encode(&NetworkType::Main), encoded);
        }
    }

    #[test]
    fn tu_address_with_unrecognised_receiver_keeps_prefix() {
        // A later revision of ZIP 316 can define a transparent receiver type that this
        // library does not recognize. A decoded `tu` address that holds such a
        // receiver, and no transparent receiver of a recognized type, must re-encode
        // with the `tu` prefix.
        for items in items_with_unrecognised_receiver() {
            let ua = Address::try_from_items(Revision::R2, items).unwrap();
            let tu_encoded = encode_with_prefix(&ua, Address::MAINNET_R2_TI);

            let (_, _, decoded) = Address::decode(&tu_encoded).unwrap();
            assert_eq!(decoded, ua);
            assert_eq!(decoded.encode(&NetworkType::Main), tu_encoded);
        }
    }

    #[test]
    fn zu_address_with_unrecognised_receiver_keeps_prefix() {
        // ZIP 316 requires only that a `zu` address contain no transparent receiver.
        // A decoded `zu` address that holds a receiver of an unrecognised type, such as
        // a shielded receiver type that a later revision defines, must re-encode with
        // the `zu` prefix.
        for items in items_with_unrecognised_receiver() {
            let constructed = Address::try_from_items(Revision::R2, items).unwrap();
            let zu_encoded = encode_with_prefix(&constructed, Address::MAINNET_R2);

            let (net, rev, decoded) = Address::decode(&zu_encoded).unwrap();
            assert_eq!(net, NetworkType::Main);
            assert_eq!(rev, Revision::R2);
            assert_eq!(decoded.items_as_parsed(), constructed.items_as_parsed());
            assert_eq!(decoded.encode(&NetworkType::Main), zu_encoded);

            // The two addresses are encoded with different prefixes, so they are not
            // equal.
            assert_ne!(decoded, constructed);
        }
    }

    #[test]
    fn tu_address_with_recognised_transparent_receiver_equals_constructed() {
        // A constructed address with a recognized transparent receiver is encoded as
        // `tu`, so decoding that encoding gives back the same address.
        let items = vec![
            Uitem::Data(Receiver::P2pkh([3; 20])),
            Uitem::Data(Receiver::Orchard([4; 43])),
        ];
        let ua = Address::try_from_items(Revision::R2, items).unwrap();
        let encoded = ua.encode(&NetworkType::Main);
        assert!(encoded.starts_with("tu1"));

        let (_, _, decoded) = Address::decode(&encoded).unwrap();
        assert_eq!(decoded, ua);
        assert_eq!(decoded.encode(&NetworkType::Main), encoded);
    }

    #[test]
    fn testnet_tu_address_with_typecode_4_roundtrips() {
        // A Testnet `tu` address that holds an Orchard receiver and a receiver of
        // typecode 0x04, and no P2PKH or P2SH receiver. Under ZIP 273, 0x04 is a
        // transparent receiver type, so a decoder that recognizes it rejects the `zu`
        // form of this address. The vector comes from a review of a draft of ZIP 273.
        const VECTOR: &str = "tutest1zrphze6tmkl60jytvaj5cp088kzlz6t698ey8m5ym9an9d03spemy6pjssejp8485mspu0d8wws84namazud8edmhe55z25hcauuhc4uy5hqew5t5kjq24a2xc5x7w9k93p85ddp0m5d3qxvuagm4td39yn4vgzh";

        let (net, rev, ua) = Address::decode(VECTOR).unwrap();
        assert_eq!(net, NetworkType::Test);
        assert_eq!(rev, Revision::R2);
        assert_eq!(ua.encode(&net), VECTOR);

        let rebuilt = Address::try_from_items(rev, ua.items_as_parsed().to_vec()).unwrap();
        assert_eq!(rebuilt, ua);
        assert_eq!(rebuilt.encode(&net), VECTOR);
    }

    #[test]
    fn rejects_typecode_above_compact_size_bound() {
        // A typecode is encoded as a CompactSize, so a container holding a typecode
        // above the CompactSize bound has no valid encoding.
        let oversized_typecode = MAX_COMPACT_SIZE + 1;
        let items = vec![Uitem::Data(Receiver::Unknown {
            typecode: oversized_typecode,
            data: vec![0; 32],
        })];
        assert_eq!(
            Address::try_from_items(Revision::R2, items),
            Err(ParseError::InvalidTypecodeValue(u64::from(
                oversized_typecode
            )))
        );
    }

    #[test]
    fn r0_rejects_must_understand_metadata() {
        // Construct an R0 address encoding that contains a MUST-understand metadata item.
        // We build the raw bytes manually: Orchard receiver + ExpiryHeight metadata.
        use crate::kind::unified::private::SealedContainer;

        let ua = Address {
            hrp: AddressHrp::R0,
            items: vec![
                Uitem::Data(Receiver::Orchard([1; 43])),
                Uitem::Metadata(MetadataItem::ExpiryHeight(100)),
            ],
        };
        let encoded = ua.to_jumbled_bytes(Address::MAINNET);
        // Parsing as R0 should fail with NotUnderstood.
        assert_matches!(
            Address::parse_internal(Address::MAINNET, &encoded[..], Revision::R0),
            Err(ParseError::NotUnderstood(0xE0))
        );
    }

    #[test]
    fn r2_rejects_unknown_must_understand_metadata() {
        // An unknown MUST-understand metadata (e.g. 0xE5) should fail in R2 too.
        use crate::kind::unified::private::SealedContainer;

        let ua = Address {
            hrp: AddressHrp::R2ShieldedOnly,
            items: vec![
                Uitem::Data(Receiver::Orchard([1; 43])),
                Uitem::Metadata(MetadataItem::Unknown {
                    typecode: 0xE5,
                    data: vec![0; 4],
                }),
            ],
        };
        let encoded = ua.to_jumbled_bytes(Address::MAINNET_R2);
        assert_matches!(
            Address::parse_internal(Address::MAINNET_R2, &encoded[..], Revision::R2),
            Err(ParseError::NotUnderstood(0xE5))
        );
    }

    #[test]
    fn r0_construction_rejects_must_understand_metadata() {
        // Revision 0 defines no MUST-understand metadata, so an R0 container holding an
        // expiry item has no encoding that an R0 decoder accepts.
        use crate::kind::unified::MetadataTypecode;

        const EXPIRY_HEIGHT: u32 = 100;
        const EXPIRY_TIME: u64 = 1_700_000_000;

        for (meta, typecode) in [
            (
                MetadataItem::ExpiryHeight(EXPIRY_HEIGHT),
                MetadataTypecode::ExpiryHeight,
            ),
            (
                MetadataItem::ExpiryTime(EXPIRY_TIME),
                MetadataTypecode::ExpiryTime,
            ),
        ] {
            let items = vec![
                Uitem::Data(Receiver::Orchard([1; 43])),
                Uitem::Metadata(meta.clone()),
            ];
            assert_eq!(
                Address::try_from_items(Revision::R0, items.clone()),
                Err(ParseError::NotDefinedInRevision {
                    typecode: Typecode::Metadata(typecode),
                    revision: Revision::R0,
                })
            );
            assert!(Address::try_from_items(Revision::R2, items).is_ok());
        }
    }

    #[test]
    fn construction_rejects_unknown_must_understand_metadata() {
        // A MUST-understand metadata typecode that no revision assigns a meaning to.
        const UNKNOWN_MUST_UNDERSTAND_TYPECODE: u32 = 0xE5;

        for revision in [Revision::R0, Revision::R2] {
            let items = vec![
                Uitem::Data(Receiver::Orchard([1; 43])),
                Uitem::Metadata(MetadataItem::Unknown {
                    typecode: UNKNOWN_MUST_UNDERSTAND_TYPECODE,
                    data: vec![0; 4],
                }),
            ];
            assert_eq!(
                Address::try_from_items(revision, items),
                Err(ParseError::NotUnderstood(UNKNOWN_MUST_UNDERSTAND_TYPECODE))
            );
        }
    }

    #[test]
    fn construction_rejects_encodings_outside_f4jumble_range() {
        // A data typecode from the range ZIP 316 reserves for experiments
        // (`0xFFFA..=0xFFFF`), which no revision assigns a meaning to.
        const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

        // The 3-byte typecode, the 1-byte length, and the 16 bytes of padding are below
        // F4Jumble's minimum input length.
        let too_short = vec![Uitem::Data(Receiver::Unknown {
            typecode: EXPERIMENTAL_TYPECODE,
            data: vec![],
        })];
        assert_matches!(
            Address::try_from_items(Revision::R2, too_short),
            Err(ParseError::InvalidEncodedLength(length))
                if length < *f4jumble::VALID_LENGTH.start()
        );

        let too_long = vec![Uitem::Data(Receiver::Unknown {
            typecode: EXPERIMENTAL_TYPECODE,
            data: vec![0; *f4jumble::VALID_LENGTH.end()],
        })];
        assert_matches!(
            Address::try_from_items(Revision::R2, too_long),
            Err(ParseError::InvalidEncodedLength(length))
                if length > *f4jumble::VALID_LENGTH.end()
        );
    }

    #[test]
    fn unknown_receiver_with_p2pkh_typecode_is_constructed_as_p2pkh_receiver() {
        let items = vec![
            Uitem::Data(Receiver::Unknown {
                typecode: u32::from(DataTypecode::P2pkh),
                data: vec![1; 20],
            }),
            Uitem::Data(Receiver::Orchard([2; 43])),
        ];
        let ua = Address::try_from_items(Revision::R2, items).unwrap();
        assert_eq!(
            ua.items_as_parsed(),
            &[
                Uitem::Data(Receiver::P2pkh([1; 20])),
                Uitem::Data(Receiver::Orchard([2; 43])),
            ]
        );

        // The encoder selects the transparent-including prefix for the receiver, so the
        // decoder accepts the encoding.
        let encoded = ua.encode(&NetworkType::Main);
        assert!(
            encoded.starts_with("tu1"),
            "expected a tu address: {encoded}"
        );
        assert_eq!(
            Address::decode(&encoded),
            Ok((NetworkType::Main, Revision::R2, ua))
        );
    }

    #[test]
    fn unknown_receiver_with_sapling_typecode_and_short_data_is_rejected() {
        let items = vec![Uitem::Data(Receiver::Unknown {
            typecode: u32::from(DataTypecode::Sapling),
            data: vec![0; 42],
        })];
        assert_matches!(
            Address::try_from_items(Revision::R0, items),
            Err(ParseError::InvalidEncoding(_))
        );
    }

    #[test]
    fn unknown_metadata_with_expiry_height_typecode_is_constructed_as_expiry_height() {
        const EXPIRY_HEIGHT: u32 = 100;

        let items = vec![
            Uitem::Data(Receiver::Orchard([2; 43])),
            Uitem::Metadata(MetadataItem::Unknown {
                typecode: u32::from(MetadataTypecode::ExpiryHeight),
                data: EXPIRY_HEIGHT.to_le_bytes().to_vec(),
            }),
        ];
        let ua = Address::try_from_items(Revision::R2, items).unwrap();
        assert_eq!(
            ua.items_as_parsed(),
            &[
                Uitem::Data(Receiver::Orchard([2; 43])),
                Uitem::Metadata(MetadataItem::ExpiryHeight(EXPIRY_HEIGHT)),
            ]
        );
    }

    #[test]
    fn expiry_height_with_wrong_length_is_rejected_by_construction_and_decoding() {
        let short_length = size_of::<u32>() - 1;
        let expected_error = || ParseError::InvalidMetadataLength {
            typecode: u32::from(MetadataTypecode::ExpiryHeight),
            expected: size_of::<u32>(),
            actual: short_length,
        };
        let items = vec![
            Uitem::Data(Receiver::Orchard([2; 43])),
            Uitem::Metadata(MetadataItem::Unknown {
                typecode: u32::from(MetadataTypecode::ExpiryHeight),
                data: vec![0; short_length],
            }),
        ];
        assert_eq!(
            Address::try_from_items(Revision::R2, items.clone()),
            Err(expected_error())
        );

        // An encoding assembled without `try_from_items`.
        let encoded = Address {
            hrp: AddressHrp::R2ShieldedOnly,
            items,
        }
        .to_jumbled_bytes(Address::MAINNET_R2);
        assert_eq!(
            Address::parse_internal(Address::MAINNET_R2, &encoded[..], Revision::R2),
            Err(expected_error())
        );
    }

    #[test]
    fn transparent_only_r2_address_round_trips() {
        // A lone P2PKH receiver has the shortest encoding that F4Jumble accepts.
        let ua = Address::try_from_items(Revision::R2, vec![Uitem::Data(Receiver::P2pkh([1; 20]))])
            .expect("a P2PKH receiver alone is a valid Revision 2 address");
        let encoded = ua.encode(&NetworkType::Main);
        assert!(
            encoded.starts_with("tu1"),
            "expected a tu address: {encoded}"
        );
        assert_eq!(
            Address::decode(&encoded),
            Ok((NetworkType::Main, Revision::R2, ua))
        );
    }

    /// A Producer must not include a birthday height in a Unified Address, whether as a
    /// typed item or as an unknown item with the birthday height typecode.
    #[test]
    fn try_from_items_rejects_birthday_height() {
        let orchard = Uitem::Data(Receiver::Orchard([0; 43]));
        let typed = Uitem::Metadata(MetadataItem::BirthdayHeight(1));
        let untyped = Uitem::Metadata(MetadataItem::Unknown {
            typecode: u32::from(MetadataTypecode::BirthdayHeight),
            data: 1u32.to_le_bytes().to_vec(),
        });
        for revision in [Revision::R0, Revision::R2] {
            for birthday in [typed.clone(), untyped.clone()] {
                assert_eq!(
                    Address::try_from_items(revision, vec![orchard.clone(), birthday]),
                    Err(ParseError::NotPermittedInAddress(
                        MetadataTypecode::BirthdayHeight
                    ))
                );
            }
        }
    }

    /// A Consumer must ignore a birthday height in a Unified Address, even one whose data
    /// is not a valid birthday height.
    #[test]
    fn decode_ignores_birthday_height() {
        /// A data length that a valid birthday height item cannot have.
        const INVALID_BIRTHDAY_LEN: usize = 3;

        let orchard = Uitem::Data(Receiver::Orchard([0; 43]));
        let expected = Address::try_from_items(Revision::R0, vec![orchard.clone()]).unwrap();
        for data in [1u32.to_le_bytes().to_vec(), vec![0; INVALID_BIRTHDAY_LEN]] {
            // `try_from_items` rejects this content, so build the container directly.
            let with_birthday = Address {
                hrp: AddressHrp::R0,
                items: vec![
                    orchard.clone(),
                    Uitem::Metadata(MetadataItem::Unknown {
                        typecode: u32::from(MetadataTypecode::BirthdayHeight),
                        data,
                    }),
                ],
            };
            assert_eq!(
                Address::decode(&with_birthday.encode(&NetworkType::Main)),
                Ok((NetworkType::Main, Revision::R0, expected.clone()))
            );
        }
    }

    #[test]
    fn decode_rejects_duplicate_birthday_height() {
        let orchard = Uitem::Data(Receiver::Orchard([0; 43]));
        let birthday = Uitem::Metadata(MetadataItem::BirthdayHeight(1));
        for hrp in [AddressHrp::R0, AddressHrp::R2ShieldedOnly] {
            let address = Address {
                hrp,
                items: vec![orchard.clone(), birthday.clone(), birthday.clone()],
            };
            assert_eq!(
                Address::decode(&address.encode(&NetworkType::Main)),
                Err(ParseError::DuplicateTypecode(Typecode::Metadata(
                    MetadataTypecode::BirthdayHeight
                )))
            );
        }
    }

    #[test]
    fn decode_rejects_out_of_order_birthday_height() {
        for hrp in [AddressHrp::R0, AddressHrp::R2ShieldedOnly] {
            let address = Address {
                hrp,
                items: vec![
                    Uitem::Metadata(MetadataItem::BirthdayHeight(1)),
                    Uitem::Data(Receiver::Orchard([0; 43])),
                ],
            };
            assert_eq!(
                Address::decode(&address.encode(&NetworkType::Main)),
                Err(ParseError::InvalidTypecodeOrder)
            );
        }
    }

    mod pq_p2sh {
        use assert_matches::assert_matches;
        use proptest::prelude::*;
        use zcash_protocol::{
            PoolType,
            consensus::{NetworkType, testing::arb_network_type},
        };

        use super::super::{Address, AddressHrp, ParseError, Receiver};
        use crate::{
            constants,
            kind::unified::{
                Container, Encoding, Item, MetadataItem, MetadataTypecode, Uitem,
                Zip273IndexMapping, Zip273Receiver, Zip273Scheme,
                private::{SealedContainer, SealedItem},
            },
            unified::{DataTypecode, Revision, Typecode, address::testing::arb_r2_zip273_address},
        };

        /// The commitment of the single-key body in the worked example of ZIP 273.
        const SPEC_EXAMPLE_COMMITMENT: [u8; 32] = [
            0x40, 0xea, 0x1d, 0xc2, 0x55, 0x07, 0xb3, 0x47, 0x9d, 0x9b, 0x26, 0x8a, 0x47, 0xf3,
            0xfd, 0x5b, 0x69, 0xab, 0xab, 0x59, 0x9f, 0x62, 0x91, 0x78, 0x0f, 0xb7, 0x99, 0xd9,
            0xea, 0x5f, 0x13, 0x03,
        ];

        /// A data typecode in the experimental range `0xFFFA..=0xFFFF` of ZIP 316, which has
        /// no meaning in any revision.
        const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

        fn spec_example_receiver() -> Receiver {
            Receiver::Zip273(Zip273Receiver::from_parts(
                Zip273Scheme::BONSAI,
                SPEC_EXAMPLE_COMMITMENT,
            ))
        }

        #[test]
        fn an_address_with_an_index_mapping_is_rejected() {
            let items = vec![
                Uitem::Data(spec_example_receiver()),
                Uitem::Metadata(MetadataItem::Zip273IndexMapping(Zip273IndexMapping::empty())),
            ];
            let exp_result = Err(ParseError::NotPermittedInAddress(
                MetadataTypecode::Zip273IndexMapping,
            ));

            let constructed = Address::try_from_items(Revision::R2, items.clone());
            // Construct the address directly, because `try_from_items` rejects it.
            let encoded = Address {
                hrp: AddressHrp::R2TransparentIncluding,
                items,
            }
            .encode(&NetworkType::Main);
            let decoded = Address::decode(&encoded).map(|(_, _, address)| address);

            assert_eq!(constructed, exp_result);
            assert_eq!(decoded, exp_result);
        }

        #[test]
        fn pq_p2sh_receiver_item_has_the_layout_of_zip_273() {
            // `04 | 21 | scheme | commitment[32]`
            let mut expected = vec![0x04, 0x21, 0x01];
            expected.extend_from_slice(&SPEC_EXAMPLE_COMMITMENT);
            assert_eq!(spec_example_receiver().typed_encoding(), expected);
        }

        #[test]
        fn pq_p2sh_receiver_with_wrong_length_is_rejected() {
            for data in [&[0; 32][..], &[0; 34][..]] {
                assert_matches!(
                    Receiver::parse(DataTypecode::Zip273, data),
                    Err(ParseError::InvalidEncoding(_))
                );
            }
        }

        #[test]
        fn pq_p2sh_receiver_with_undefined_scheme_is_accepted() {
            // A scheme byte with no defined signature scheme.
            const UNDEFINED_SCHEME: u8 = 0xFF;

            let mut data = [0; 33];
            data[0] = UNDEFINED_SCHEME;
            assert_matches!(
                Receiver::parse(DataTypecode::Zip273, &data),
                Ok(Receiver::Zip273(r)) if r.scheme() == Zip273Scheme::from_u8(UNDEFINED_SCHEME)
            );
        }

        proptest! {
            #[test]
            fn r2_pq_p2sh_ua_roundtrip(
                network in arb_network_type(),
                ua in arb_r2_zip273_address(),
            ) {
                let encoded = ua.encode(&network);
                let tu_prefix = format!("{}1", constants::hrp_unified_address_r2_ti(network));
                prop_assert!(encoded.starts_with(&tu_prefix));
                prop_assert_eq!(Address::decode(&encoded), Ok((network, Revision::R2, ua)));
            }
        }

        #[test]
        fn r0_address_with_pq_p2sh_receiver_is_not_constructed() {
            let receiver = spec_example_receiver();
            let unknown = Receiver::Unknown {
                typecode: u32::from(DataTypecode::Zip273),
                data: receiver.data().to_vec(),
            };

            // The receiver alone, and then beside an Orchard receiver.
            for pq_receiver in [receiver, unknown] {
                for mut items in [vec![], vec![Uitem::Data(Receiver::Orchard([1; 43]))]] {
                    items.push(Uitem::Data(pq_receiver.clone()));
                    assert_eq!(
                        Address::try_from_items(Revision::R0, items),
                        Err(ParseError::NotDefinedInRevision {
                            typecode: Typecode::ZIP273,
                            revision: Revision::R0,
                        })
                    );
                }
            }
        }

        #[test]
        fn r0_construction_reports_an_error_in_an_earlier_receiver_first() {
            // In typecode order, each list breaks a rule before the post-quantum P2SH
            // receiver.
            for (others, expected) in [
                (
                    vec![Receiver::Orchard([1; 43]), Receiver::Orchard([2; 43])],
                    ParseError::DuplicateTypecode(Typecode::ORCHARD),
                ),
                (
                    vec![Receiver::P2pkh([1; 20]), Receiver::P2sh([2; 20])],
                    ParseError::BothP2phkAndP2sh,
                ),
            ] {
                let items = others
                    .into_iter()
                    .chain([spec_example_receiver()])
                    .map(Uitem::Data)
                    .collect();
                assert_eq!(Address::try_from_items(Revision::R0, items), Err(expected));
            }
        }

        #[test]
        fn r0_address_with_orchard_and_pq_p2sh_receivers_is_decoded() {
            let orchard = Uitem::Data(Receiver::Orchard([1; 43]));
            let pq_p2sh = Uitem::Data(spec_example_receiver());
            let unrecognized = Uitem::Data(Receiver::Unknown {
                typecode: EXPERIMENTAL_TYPECODE,
                data: vec![0; 32],
            });

            for items in [
                vec![orchard.clone(), pq_p2sh.clone()],
                vec![orchard.clone(), pq_p2sh.clone(), unrecognized],
            ] {
                // A Revision 0 encoding assembled without `try_from_items`.
                let ua = Address {
                    hrp: AddressHrp::R0,
                    items,
                };
                let encoded = ua.encode(&NetworkType::Main);
                assert_eq!(
                    Address::decode(&encoded),
                    Ok((NetworkType::Main, Revision::R0, ua.clone()))
                );
                assert!(ua.has_receiver_of_type(PoolType::ZIP273_TRANSPARENT));
                assert!(!ua.has_receiver_of_type(PoolType::LEGACY_TRANSPARENT));
            }

            // A producer that puts these two receivers in an address must use Revision 2.
            let produced = Address::try_from_items(Revision::R2, vec![orchard, pq_p2sh]).unwrap();
            assert!(
                produced.encode(&NetworkType::Main).starts_with("tu1"),
                "expected a tu address"
            );
        }

        #[test]
        fn r0_address_with_pq_p2sh_receiver_and_no_orchard_receiver_is_not_decoded() {
            let unrecognized = Uitem::Data(Receiver::Unknown {
                typecode: EXPERIMENTAL_TYPECODE,
                data: vec![0; 32],
            });

            // A Revision 0 address must hold a shielded receiver, and an unrecognized
            // receiver is not a shielded receiver.
            for others in [vec![], vec![unrecognized]] {
                let mut items = vec![Uitem::Data(spec_example_receiver())];
                items.extend(others);
                let encoded = Address {
                    hrp: AddressHrp::R0,
                    items,
                }
                .encode(&NetworkType::Main);
                assert_eq!(Address::decode(&encoded), Err(ParseError::OnlyTransparent));
            }
        }

        #[test]
        fn pq_p2sh_receiver_beside_p2pkh_p2sh_or_sapling_receiver_is_rejected() {
            for other in [
                Receiver::P2pkh([0; 20]),
                Receiver::P2sh([0; 20]),
                Receiver::Sapling([0; 43]),
            ] {
                let other_typecode = other.typecode();
                let mut items = vec![Uitem::Data(spec_example_receiver()), Uitem::Data(other)];
                assert_eq!(
                    Address::try_from_items(Revision::R2, items.clone()),
                    Err(ParseError::NotPermittedBesideZip273(other_typecode))
                );

                items.sort_unstable_by(Uitem::encoding_order);
                for (hrp, hrp_str, revision) in [
                    (
                        AddressHrp::R2TransparentIncluding,
                        Address::MAINNET_R2_TI,
                        Revision::R2,
                    ),
                    (AddressHrp::R0, Address::MAINNET, Revision::R0),
                ] {
                    let encoded = Address {
                        hrp,
                        items: items.clone(),
                    }
                    .to_jumbled_bytes(hrp_str);
                    assert_eq!(
                        Address::parse_internal(hrp_str, &encoded[..], revision),
                        Err(ParseError::NotPermittedBesideZip273(other_typecode))
                    );
                }
            }
        }

        #[test]
        fn pq_p2sh_receiver_beside_unrecognized_receiver_is_accepted() {
            let unrecognized = Receiver::Unknown {
                typecode: EXPERIMENTAL_TYPECODE,
                data: vec![0; 32],
            };

            // The two receivers alone, and then beside an Orchard receiver.
            for mut items in [vec![], vec![Uitem::Data(Receiver::Orchard([1; 43]))]] {
                items.push(Uitem::Data(spec_example_receiver()));
                items.push(Uitem::Data(unrecognized.clone()));
                let ua = Address::try_from_items(Revision::R2, items).unwrap();
                assert!(ua.items().contains(&spec_example_receiver()));
                assert!(ua.items().contains(&unrecognized));

                let encoded = ua.encode(&NetworkType::Main);
                assert_eq!(
                    Address::decode(&encoded),
                    Ok((NetworkType::Main, Revision::R2, ua))
                );
            }
        }

        #[test]
        fn zu_address_with_pq_p2sh_receiver_is_rejected() {
            let encoded = Address {
                hrp: AddressHrp::R2ShieldedOnly,
                items: vec![
                    Uitem::Data(Receiver::Orchard([1; 43])),
                    Uitem::Data(spec_example_receiver()),
                ],
            }
            .to_jumbled_bytes(Address::MAINNET_R2);
            assert_eq!(
                Address::parse_internal(Address::MAINNET_R2, &encoded[..], Revision::R2),
                Err(ParseError::TransparentReceiverInR2Address)
            );
        }

        #[test]
        fn orchard_receiver_is_preferred_to_pq_p2sh_receiver() {
            let ua = Address {
                hrp: AddressHrp::R2TransparentIncluding,
                items: vec![
                    Uitem::Data(Receiver::Orchard([1; 43])),
                    Uitem::Data(spec_example_receiver()),
                ],
            };
            assert_eq!(
                ua.items(),
                vec![Receiver::Orchard([1; 43]), spec_example_receiver()]
            );
        }

        #[test]
        fn address_with_only_pq_p2sh_receiver_receives_into_pq_transparent_pool_without_memo() {
            let ua =
                Address::try_from_items(Revision::R2, vec![Uitem::Data(spec_example_receiver())])
                    .unwrap();
            assert!(ua.has_receiver_of_type(PoolType::ZIP273_TRANSPARENT));
            assert!(!ua.has_receiver_of_type(PoolType::LEGACY_TRANSPARENT));
            assert!(!ua.has_receiver_of_type(PoolType::ORCHARD));
            assert!(!ua.has_receiver_of_type(PoolType::SAPLING));
            assert!(!ua.can_receive_memo());
        }

        #[test]
        fn unknown_receiver_with_pq_p2sh_typecode_is_constructed_as_pq_p2sh_receiver() {
            let receiver = spec_example_receiver();
            let items = vec![Uitem::Data(Receiver::Unknown {
                typecode: u32::from(DataTypecode::Zip273),
                data: receiver.data().to_vec(),
            })];
            let ua = Address::try_from_items(Revision::R2, items).unwrap();
            assert_eq!(ua.items_as_parsed(), &[Uitem::Data(receiver)]);

            let encoded = ua.encode(&NetworkType::Main);
            assert!(
                encoded.starts_with("tu1"),
                "expected a tu address: {encoded}"
            );
            assert_eq!(
                Address::decode(&encoded),
                Ok((NetworkType::Main, Revision::R2, ua))
            );
        }
    }
}
