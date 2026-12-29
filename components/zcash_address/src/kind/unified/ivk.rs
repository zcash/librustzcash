use alloc::vec::Vec;
use core::{convert::TryInto, fmt};

use zcash_protocol::consensus::NetworkType;

use super::{
    Container, DataTypecode, Encoding, P2shItemKind, ParseError, Uitem, Zip273Receivers,
    private::{ContainerKind, SealedContainer, SealedItem, validate_p2sh_item},
};
use crate::{constants, unified::Revision};

/// The set of known IVKs for Unified IVKs.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Ivk {
    /// The raw encoding of an Orchard Incoming Viewing Key.
    ///
    /// `(dk, ivk)` each 32 bytes.
    Orchard([u8; 64]),

    /// Data contained within the Sapling component of a Unified Incoming Viewing Key.
    ///
    /// In order to ensure that Unified Addresses can always be derived from UIVKs, we
    /// store more data here than was specified to be part of a Sapling IVK. Specifically,
    /// we store the same data here as we do for Orchard.
    ///
    /// `(dk, ivk)` each 32 bytes.
    Sapling([u8; 64]),

    /// A pruned version of the extended public key for the BIP 44 account corresponding to the
    /// transparent address subtree from which transparent addresses are derived,
    /// at the external `change` BIP 44 path, i.e. `m/44'/133'/<account_id>'/0`. This
    /// includes just the chain code (32 bytes) and the compressed public key (33 bytes), and excludes
    /// the depth of in the derivation tree, the parent key fingerprint, and the child key
    /// number (which would reveal the wallet account number for which this UFVK was generated).
    ///
    /// Transparent addresses don't have "viewing keys" - the addresses themselves serve
    /// that purpose. However, we want the ability to derive diversified Unified Addresses
    /// from Unified Viewing Keys, and to not break the unlinkability property when they
    /// include transparent receivers. To achieve this, we treat the last hardened node in
    /// the BIP 44 derivation path as the "transparent viewing key"; all addresses derived
    /// from this node use non-hardened derivation, and can thus be derived just from this
    /// pruned extended public key.
    P2pkh([u8; 65]),

    /// The payload of a P2SH viewing key item: the canonical encoding of a [BIP 388]
    /// wallet policy (a descriptor template using `/*` multipath notation, followed by a
    /// key information vector), as specified for [ZIP 316] Revision 2.
    ///
    /// The payload is structurally validated during parsing; interpretation of the
    /// policy is the responsibility of the consumer.
    ///
    /// [BIP 388]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    P2sh(Vec<u8>),

    /// The post-quantum P2SH receivers that a watch-only wallet watches, as specified in
    /// [ZIP 273]. Only a Revision 2 UIVK can hold this item.
    ///
    /// The holder of the key watches every receiver. A [`MetadataItem::Zip273IndexMapping`] in
    /// the same UIVK says which receivers the holder may use in an address.
    ///
    /// [`MetadataItem::Zip273IndexMapping`]: super::MetadataItem::Zip273IndexMapping
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    Zip273(Zip273Receivers),

    Unknown {
        typecode: u32,
        data: Vec<u8>,
    },
}

impl fmt::Debug for Ivk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ivk::Orchard(_) => f.debug_tuple("Ivk::Orchard").field(&"...").finish(),
            Ivk::Sapling(_) => f.debug_tuple("Ivk::Sapling").field(&"...").finish(),
            Ivk::P2pkh(_) => f.debug_tuple("Ivk::P2pkh").field(&"...").finish(),
            Ivk::P2sh(_) => f.debug_tuple("Ivk::P2sh").field(&"...").finish(),
            Ivk::Zip273(_) => f.debug_tuple("Ivk::Zip273").field(&"...").finish(),
            Ivk::Unknown { typecode, .. } => f
                .debug_struct("Ivk::Unknown")
                .field("typecode", typecode)
                .field("data", &"...")
                .finish(),
        }
    }
}

impl SealedItem for Ivk {
    fn parse(typecode: DataTypecode, data: &[u8]) -> Result<Self, ParseError> {
        if typecode == DataTypecode::P2sh {
            validate_p2sh_item(P2shItemKind::IncomingViewing, data)
                .map_err(ParseError::InvalidP2shItem)?;
            return Ok(Ivk::P2sh(data.to_vec()));
        }
        if typecode == DataTypecode::Zip273 {
            return Zip273Receivers::from_bytes(data)
                .map(Ivk::Zip273)
                .ok_or_else(|| {
                    ParseError::InvalidEncoding(format!(
                        "Invalid post-quantum P2SH receiver list of {} bytes",
                        data.len()
                    ))
                });
        }
        let data = data.to_vec();
        match typecode {
            DataTypecode::P2pkh => data.try_into().map(Ivk::P2pkh),
            DataTypecode::P2sh => unreachable!("handled above"),
            DataTypecode::Zip273 => unreachable!("handled above"),
            DataTypecode::Sapling => data.try_into().map(Ivk::Sapling),
            DataTypecode::Orchard => data.try_into().map(Ivk::Orchard),
            DataTypecode::Unknown(tc) => Ok(Ivk::Unknown { typecode: tc, data }),
        }
        .map_err(|e| {
            ParseError::InvalidEncoding(format!(
                "Invalid ivk for typecode {}: {e:?}",
                u32::from(typecode)
            ))
        })
    }

    fn typecode(&self) -> DataTypecode {
        match self {
            Ivk::P2pkh(_) => DataTypecode::P2pkh,
            Ivk::P2sh(_) => DataTypecode::P2sh,
            Ivk::Sapling(_) => DataTypecode::Sapling,
            Ivk::Orchard(_) => DataTypecode::Orchard,
            Ivk::Zip273(_) => DataTypecode::Zip273,
            Ivk::Unknown { typecode, .. } => DataTypecode::Unknown(*typecode),
        }
    }

    fn data(&self) -> &[u8] {
        match self {
            Ivk::P2pkh(data) => data,
            Ivk::P2sh(data) => data,
            Ivk::Zip273(receivers) => receivers.as_bytes(),
            Ivk::Sapling(data) => data,
            Ivk::Orchard(data) => data,
            Ivk::Unknown { data, .. } => data,
        }
    }

    fn zip273_entry_count(&self) -> Option<u64> {
        match self {
            Ivk::Zip273(receivers) => Some(receivers.entry_count()),
            _ => None,
        }
    }
}

/// A Unified Incoming Viewing Key.
///
/// # Examples
///
/// ```
/// use zcash_address::unified::{self, Container, Encoding, Uitem};
///
/// # #[cfg(not(feature = "std"))]
/// # fn main() {}
/// # #[cfg(feature = "std")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let uivk_from_user = || "uivk1djetqg3fws7y7qu5tekynvcdhz69gsyq07ewvppmzxdqhpfzdgmx8urnkqzv7ylz78ez43ux266pqjhecd59fzhn7wpe6zarnzh804hjtkyad25ryqla5pnc8p5wdl3phj9fczhz64zprun3ux7y9jc08567xryumuz59rjmg4uuflpjqwnq0j0tzce0x74t4tv3gfjq7nczkawxy6y7hse733ae3vw7qfjd0ss0pytvezxp42p6rrpzeh6t2zrz7zpjk0xhngcm6gwdppxs58jkx56gsfflugehf5vjlmu7vj3393gj6u37wenavtqyhdvcdeaj86s6jczl4zq";
/// let example_uivk: &str = uivk_from_user();
///
/// let (network, _revision, uivk) = unified::Uivk::decode(example_uivk)?;
///
/// // We can obtain the pool-specific Incoming Viewing Keys for the UIVK in
/// // preference order (the order in which wallets should prefer to use their
/// // corresponding address receivers):
/// let ivks: Vec<unified::Ivk> = uivk.items();
///
/// // And we can create the UIVK from a list of IVKs:
/// let new_uivk = unified::Uivk::try_from_items(
///     unified::Revision::R0,
///     ivks.into_iter().map(Uitem::Data).collect(),
/// )?;
/// assert_eq!(new_uivk, uivk);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Uivk {
    pub(crate) revision: Revision,
    pub(crate) items: Vec<Uitem<Ivk>>,
}

impl Container for Uivk {
    type Item = Ivk;

    fn revision(&self) -> Revision {
        self.revision
    }

    /// Returns the IVKs and metadata items contained within this UIVK, in the order they
    /// were parsed from the string encoding.
    ///
    /// This API is for advanced usage; in most cases you should use `Uivk::items`.
    fn items_as_parsed(&self) -> &[Uitem<Ivk>] {
        &self.items
    }
}

impl Encoding for Uivk {}

impl SealedContainer for Uivk {
    const MAINNET: &'static str = constants::mainnet::HRP_UNIFIED_IVK;
    const TESTNET: &'static str = constants::testnet::HRP_UNIFIED_IVK;
    const REGTEST: &'static str = constants::regtest::HRP_UNIFIED_IVK;

    const MAINNET_R2: &'static str = constants::mainnet::HRP_UNIFIED_IVK_R2;
    const TESTNET_R2: &'static str = constants::testnet::HRP_UNIFIED_IVK_R2;
    const REGTEST_R2: &'static str = constants::regtest::HRP_UNIFIED_IVK_R2;

    const MAINNET_R2_TI: &'static str = constants::mainnet::HRP_UNIFIED_IVK_R2;
    const TESTNET_R2_TI: &'static str = constants::testnet::HRP_UNIFIED_IVK_R2;
    const REGTEST_R2_TI: &'static str = constants::regtest::HRP_UNIFIED_IVK_R2;

    const KIND: ContainerKind = ContainerKind::IncomingViewingKey;

    fn from_inner(revision: Revision, items: Vec<Uitem<Ivk>>) -> Self {
        Self { revision, items }
    }

    fn encoding_hrp(&self, network: &NetworkType) -> &'static str {
        match self.revision {
            Revision::R0 => constants::hrp_unified_ivk(*network),
            Revision::R2 => constants::hrp_unified_ivk_r2(*network),
        }
    }

    fn with_decoded_hrp(self, _hrp: &str) -> Result<Self, ParseError> {
        // A UIVK has one HRP per network and revision. The decoder found the network and
        // revision of this UIVK from `hrp`, so there is nothing further to check or
        // record.
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::vec::Vec;

    use assert_matches::assert_matches;

    use proptest::{
        array::{uniform1, uniform32},
        prelude::*,
    };

    use super::{Ivk, ParseError, Uivk};
    use crate::kind::unified::{
        Container, DataTypecode, Encoding, MetadataItem, P2shItemError, Revision, Typecode, Uitem,
        private::{SealedContainer, SealedItem},
        tests::arb_metadata_items,
    };
    use zcash_protocol::consensus::{NetworkType, testing::arb_network_type};

    prop_compose! {
        fn uniform64()(a in uniform32(0u8..), b in uniform32(0u8..)) -> [u8; 64] {
            let mut c = [0; 64];
            c[..32].copy_from_slice(&a);
            c[32..].copy_from_slice(&b);
            c
        }
    }

    prop_compose! {
        fn uniform65()(a in uniform1(0u8..), b in uniform64()) -> [u8; 65] {
            let mut c = [0; 65];
            c[..1].copy_from_slice(&a);
            c[1..].copy_from_slice(&b);
            c
        }
    }

    fn arb_shielded_ivk() -> impl Strategy<Value = Vec<Ivk>> {
        prop_oneof![
            vec![uniform64().prop_map(Ivk::Sapling)],
            vec![uniform64().prop_map(Ivk::Orchard)],
            vec![
                uniform64().prop_map(Ivk::Sapling as fn([u8; 64]) -> Ivk),
                uniform64().prop_map(Ivk::Orchard)
            ],
        ]
    }

    fn arb_transparent_ivk() -> impl Strategy<Value = Ivk> {
        uniform65().prop_map(Ivk::P2pkh)
    }

    prop_compose! {
        fn arb_unified_ivk()(
            shielded in arb_shielded_ivk(),
            transparent in prop::option::of(arb_transparent_ivk()),
            birthday_height in prop::option::of(any::<u32>()),
        ) -> Uivk {
            // Revision 0 permits a birthday height, because it is not MUST-understand.
            let mut items: Vec<Uitem<Ivk>> = transparent
                .into_iter()
                .chain(shielded)
                .map(Uitem::Data)
                .chain(birthday_height.map(|h| Uitem::Metadata(MetadataItem::BirthdayHeight(h))))
                .collect();
            items.sort_unstable_by(Uitem::encoding_order);
            Uivk {
                revision: Revision::R0,
                items,
            }
        }
    }

    prop_compose! {
        fn arb_r2_unified_ivk()(
            shielded in arb_shielded_ivk(),
            transparent in prop::option::of(arb_transparent_ivk()),
            metadata in arb_metadata_items(),
        ) -> Uivk {
            let mut items: Vec<Uitem<Ivk>> = transparent
                .into_iter()
                .chain(shielded)
                .map(Uitem::Data)
                .chain(metadata)
                .collect();
            items.sort_unstable_by(Uitem::encoding_order);
            Uivk {
                revision: Revision::R2,
                items,
            }
        }
    }

    // R2 allows transparent-only UIVKs.
    prop_compose! {
        fn arb_r2_transparent_only_ivk()(
            transparent in arb_transparent_ivk(),
            metadata in arb_metadata_items(),
        ) -> Uivk {
            let mut items: Vec<Uitem<Ivk>> = core::iter::once(Uitem::Data(transparent))
                .chain(metadata)
                .collect();
            items.sort_unstable_by(Uitem::encoding_order);
            Uivk {
                revision: Revision::R2,
                items,
            }
        }
    }

    proptest! {
        #[test]
        fn uivk_roundtrip(
            network in arb_network_type(),
            uivk in arb_unified_ivk(),
        ) {
            let encoded = uivk.encode(&network);
            let decoded = Uivk::decode(&encoded);
            let decoded = decoded.map(|(net, _rev, uivk)| (net, uivk));
            prop_assert_eq!(decoded, Ok((network, uivk)));
        }

        #[test]
        fn r2_uivk_roundtrip(
            network in arb_network_type(),
            uivk in arb_r2_unified_ivk(),
        ) {
            let encoded = uivk.encode(&network);
            let decoded = Uivk::decode(&encoded);
            let decoded = decoded.map(|(net, _rev, uivk)| (net, uivk));
            prop_assert_eq!(decoded, Ok((network, uivk)));
        }

        #[test]
        fn r2_transparent_only_uivk_roundtrip(
            network in arb_network_type(),
            uivk in arb_r2_transparent_only_ivk(),
        ) {
            let encoded = uivk.encode(&network);
            let decoded = Uivk::decode(&encoded);
            let decoded = decoded.map(|(net, _rev, uivk)| (net, uivk));
            prop_assert_eq!(decoded, Ok((network, uivk)));
        }
    }

    #[test]
    fn padding() {
        // Invalid padding ([0xff; 16] instead of [b'u', 0x00, 0x00, 0x00...])
        let invalid_padding = [
            0xba, 0xbc, 0xc0, 0x71, 0xcd, 0x3b, 0xfd, 0x9a, 0x32, 0x19, 0x7e, 0xeb, 0x8a, 0xa7,
            0x6e, 0xd4, 0xac, 0xcb, 0x59, 0xc2, 0x54, 0x26, 0xc6, 0xab, 0x71, 0xc7, 0xc3, 0x72,
            0xc, 0xa9, 0xad, 0xa4, 0xad, 0x8c, 0x9e, 0x35, 0x7b, 0x4c, 0x5d, 0xc7, 0x66, 0x12,
            0x8a, 0xc5, 0x42, 0x89, 0xc1, 0x77, 0x32, 0xdc, 0xe8, 0x4b, 0x51, 0x31, 0x30, 0x3,
            0x20, 0xe3, 0xb6, 0x8c, 0xbb, 0xab, 0xe8, 0x89, 0xf8, 0xed, 0xac, 0x6d, 0x8e, 0xb1,
            0x83, 0xe8, 0x92, 0x18, 0x28, 0x70, 0x1e, 0x81, 0x76, 0x56, 0xb6, 0x15,
        ];
        assert_eq!(
            Uivk::parse_internal(Uivk::MAINNET, &invalid_padding[..], Revision::R0),
            Err(ParseError::InvalidEncoding(
                "Invalid padding bytes".to_owned()
            ))
        );

        // Short padding (padded to 15 bytes instead of 16)
        let truncated_padding = [
            0x96, 0x73, 0x6a, 0x56, 0xbc, 0x44, 0x38, 0xe2, 0x47, 0x41, 0x1c, 0x70, 0xe4, 0x6,
            0x87, 0xbe, 0xb6, 0x90, 0xbd, 0xab, 0x1b, 0xd8, 0x27, 0x10, 0x0, 0x21, 0x30, 0x2, 0x77,
            0x87, 0x0, 0x25, 0x96, 0x94, 0x8f, 0x1e, 0x39, 0xd2, 0xd8, 0x65, 0xb4, 0x3c, 0x72,
            0xd8, 0xac, 0xec, 0x5b, 0xa2, 0x18, 0x62, 0x3f, 0xb, 0x88, 0xb4, 0x41, 0xf1, 0x55,
            0x39, 0x53, 0xbf, 0x2a, 0xd6, 0xcf, 0xdd, 0x46, 0xb7, 0xd8, 0xc1, 0x39, 0x34, 0x4d,
            0xf9, 0x65, 0x49, 0x14, 0xab, 0x7c, 0x55, 0x7b, 0x39, 0x47,
        ];
        assert_eq!(
            Uivk::parse_internal(Uivk::MAINNET, &truncated_padding[..], Revision::R0),
            Err(ParseError::InvalidEncoding(
                "Invalid padding bytes".to_owned()
            ))
        );
    }

    #[test]
    fn truncated() {
        // - Missing the last data byte of the Sapling ivk.
        let truncated_sapling_data = [
            0xce, 0xbc, 0xfe, 0xc5, 0xef, 0x2d, 0xe, 0x66, 0xc2, 0x8c, 0x34, 0xdc, 0x2e, 0x24,
            0xd2, 0xc7, 0x4b, 0xac, 0x36, 0xe0, 0x43, 0x72, 0xa7, 0x33, 0xa4, 0xe, 0xe0, 0x52,
            0x15, 0x64, 0x66, 0x92, 0x36, 0xa7, 0x60, 0x8e, 0x48, 0xe8, 0xb0, 0x30, 0x4d, 0xcb,
            0xd, 0x6f, 0x5, 0xd4, 0xb8, 0x72, 0x6a, 0xdc, 0x6c, 0x5c, 0xa, 0xf8, 0xdf, 0x95, 0x5a,
            0xba, 0xe1, 0xaa, 0x82, 0x51, 0xe2, 0x70, 0x8d, 0x13, 0x16, 0x88, 0x6a, 0xc0, 0xc1,
            0x99, 0x3c, 0xaf, 0x2c, 0x16, 0x54, 0x80, 0x7e, 0xb, 0xad, 0x31, 0x29, 0x26, 0xdd,
            0x7a, 0x55, 0x98, 0x1, 0x18, 0xb, 0x14, 0x94, 0xb2, 0x6b, 0x81, 0x67, 0x73, 0xa6, 0xd0,
            0x20, 0x94, 0x17, 0x3a, 0xf9, 0x98, 0x43, 0x58, 0xd6, 0x1, 0x10, 0x73, 0x32, 0xb4,
            0x99, 0xad, 0x6b, 0xfe, 0xc0, 0x97, 0xaf, 0xd2, 0xee, 0x8, 0xe5, 0x83, 0x6b, 0xb6,
            0xd9, 0x0, 0xef, 0x84, 0xff, 0xe8, 0x58, 0xba, 0xe8, 0x10, 0xea, 0x2d, 0xee, 0x72,
            0xf5, 0xd5, 0x8a, 0xb5, 0x1a,
        ];
        assert_matches!(
            Uivk::parse_internal(Uivk::MAINNET, &truncated_sapling_data[..], Revision::R0),
            Err(ParseError::InvalidEncoding(_))
        );

        // - Truncated after the typecode of the Sapling ivk.
        let truncated_after_sapling_typecode = [
            0xf7, 0x3, 0xd8, 0xbe, 0x6a, 0x27, 0xfa, 0xa1, 0xd3, 0x11, 0xea, 0x25, 0x94, 0xe2, 0xb,
            0xde, 0xed, 0x6a, 0xaa, 0x8, 0x46, 0x7d, 0xe4, 0xb1, 0xe, 0xf1, 0xde, 0x61, 0xd7, 0x95,
            0xf7, 0x82, 0x62, 0x32, 0x7a, 0x73, 0x8c, 0x55, 0x93, 0xa1, 0x63, 0x75, 0xe2, 0xca,
            0xcb, 0x73, 0xd5, 0xe5, 0xa3, 0xbd, 0xb3, 0xf2, 0x26, 0xfa, 0x1c, 0xa2, 0xad, 0xb6,
            0xd8, 0x21, 0x5e, 0x8, 0xa, 0x82, 0x95, 0x21, 0x74,
        ];
        assert_matches!(
            Uivk::parse_internal(
                Uivk::MAINNET,
                &truncated_after_sapling_typecode[..],
                Revision::R0
            ),
            Err(ParseError::InvalidEncoding(_))
        );
    }

    #[test]
    fn duplicate_typecode() {
        let uivk = Uivk {
            revision: Revision::R0,
            items: vec![
                Uitem::Data(Ivk::Sapling([1; 64])),
                Uitem::Data(Ivk::Sapling([2; 64])),
            ],
        };
        let encoded = uivk.encode(&NetworkType::Main);
        assert_eq!(
            Uivk::decode(&encoded).map(|(net, _rev, uivk)| (net, uivk)),
            Err(ParseError::DuplicateTypecode(Typecode::Data(
                DataTypecode::Sapling
            )))
        );
    }

    #[test]
    fn only_transparent() {
        // Raw Encoding of `Uivk { items: vec![Uitem::Data(Ivk::P2pkh([0; 65]))] }`.
        let encoded = [
            0x12, 0x51, 0x37, 0xc7, 0xac, 0x8c, 0xd, 0x13, 0x3a, 0x5f, 0xc6, 0x84, 0x53, 0x90,
            0xf8, 0xe7, 0x23, 0x34, 0xfb, 0xda, 0x49, 0x3c, 0x87, 0x1c, 0x8f, 0x1a, 0xe1, 0x63,
            0xba, 0xdf, 0x77, 0x64, 0x43, 0xcf, 0xdc, 0x37, 0x1f, 0xd2, 0x89, 0x60, 0xe3, 0x77,
            0x20, 0xd0, 0x1c, 0x5, 0x40, 0xe5, 0x43, 0x55, 0xc4, 0xe5, 0xf8, 0xaa, 0xe, 0x7a, 0xe7,
            0x8c, 0x53, 0x15, 0xb8, 0x8f, 0x90, 0x14, 0x33, 0x30, 0x52, 0x2b, 0x8, 0x89, 0x90,
            0xbd, 0xfe, 0xa4, 0xb7, 0x47, 0x20, 0x92, 0x6, 0xf0, 0x0, 0xf9, 0x64,
        ];

        assert_eq!(
            Uivk::parse_internal(Uivk::MAINNET, &encoded[..], Revision::R0),
            Err(ParseError::OnlyTransparent)
        );
    }

    #[test]
    fn ivks_are_sorted() {
        let uivk = Uivk {
            revision: Revision::R0,
            items: vec![
                Uitem::Data(Ivk::P2pkh([0; 65])),
                Uitem::Data(Ivk::Orchard([0; 64])),
                Uitem::Data(Ivk::Unknown {
                    typecode: 0x50,
                    data: vec![],
                }),
                Uitem::Data(Ivk::Sapling([0; 64])),
            ],
        };

        assert_eq!(
            uivk.items(),
            vec![
                Ivk::Orchard([0; 64]),
                Ivk::Sapling([0; 64]),
                Ivk::P2pkh([0; 65]),
                Ivk::Unknown {
                    typecode: 0x50,
                    data: vec![],
                },
            ]
        )
    }

    #[test]
    fn ivk_debug_redaction() {
        assert_eq!(
            format!("{:?}", Ivk::Orchard([0; 64])),
            "Ivk::Orchard(\"...\")"
        );
        assert_eq!(
            format!("{:?}", Ivk::Sapling([0; 64])),
            "Ivk::Sapling(\"...\")"
        );
        assert_eq!(format!("{:?}", Ivk::P2pkh([0; 65])), "Ivk::P2pkh(\"...\")");
        assert_eq!(
            format!(
                "{:?}",
                Ivk::Unknown {
                    typecode: 31337,
                    data: vec![4, 5, 6],
                }
            ),
            "Ivk::Unknown { typecode: 31337, data: \"...\" }"
        );
    }

    #[test]
    fn uivk_debug_redaction() {
        let uivk = Uivk {
            revision: Revision::R0,
            items: vec![
                Uitem::Data(Ivk::Sapling([0; 64])),
                Uitem::Data(Ivk::Unknown {
                    typecode: 9,
                    data: vec![8, 8, 8],
                }),
            ],
        };

        assert_eq!(
            format!("{uivk:?}"),
            "Uivk { revision: R0, items: [Data(Ivk::Sapling(\"...\")), Data(Ivk::Unknown { typecode: 9, data: \"...\" })] }"
        );
    }

    #[test]
    fn p2sh_ivk_item_parsing() {
        /// Chain code plus compressed pubkey.
        const KEY_INFO_LEN: usize = 65;
        let payload = |template: &str, n_keys: usize| {
            let mut payload = vec![];
            zcash_encoding::CompactSize::write(&mut payload, template.len()).unwrap();
            payload.extend_from_slice(template.as_bytes());
            zcash_encoding::CompactSize::write(&mut payload, n_keys).unwrap();
            payload.extend_from_slice(&vec![0u8; n_keys * KEY_INFO_LEN]);
            payload
        };

        let valid = payload("sh(sortedmulti(2,@0/*,@1/*,@2/*))", 3);
        assert_eq!(
            Ivk::parse(DataTypecode::P2sh, &valid),
            Ok(Ivk::P2sh(valid.clone()))
        );

        // A UIVK template must use `/*` notation, not the `/**` multipath notation.
        let fvk_notation = payload("sh(sortedmulti(2,@0/**,@1/**,@2/**))", 3);
        assert_eq!(
            Ivk::parse(DataTypecode::P2sh, &fvk_notation),
            Err(ParseError::InvalidP2shItem(P2shItemError::Multipath))
        );
    }

    #[test]
    fn r2_construction_rejects_typed_p2sh_item_with_malformed_payload() {
        // The decoder rejects the encoding of an empty P2SH payload, so construction
        // rejects the typed item too.
        let items = vec![
            Uitem::Data(Ivk::Orchard([0; 64])),
            Uitem::Data(Ivk::P2sh(vec![])),
        ];
        assert_matches!(
            Uivk::try_from_items(Revision::R2, items),
            Err(ParseError::InvalidP2shItem(_))
        );
    }

    #[test]
    fn r0_uivk_treats_p2sh_item_as_unrecognised() {
        // ZIP 316 gives Typecode 0x01 no meaning in a Revision 0 UIVK, so a consumer
        // must retain it as an unrecognised item rather than interpret it as a P2SH
        // viewing key item. This holds whether or not the payload happens to be a
        // well-formed BIP 388 wallet policy.
        const P2SH_TYPECODE: u32 = 0x01;
        /// Chain code plus compressed pubkey.
        const KEY_INFO_LEN: usize = 65;

        let policy = |template: &str, n_keys: usize| {
            let mut payload = vec![];
            zcash_encoding::CompactSize::write(&mut payload, template.len()).unwrap();
            payload.extend_from_slice(template.as_bytes());
            zcash_encoding::CompactSize::write(&mut payload, n_keys).unwrap();
            payload.extend_from_slice(&vec![0u8; n_keys * KEY_INFO_LEN]);
            payload
        };

        for payload in [
            policy("sh(sortedmulti(2,@0/*,@1/*,@2/*))", 3),
            b"not a wallet policy".to_vec(),
        ] {
            let uivk = Uivk::try_from_items(
                Revision::R0,
                vec![
                    Uitem::Data(Ivk::Unknown {
                        typecode: P2SH_TYPECODE,
                        data: payload.clone(),
                    }),
                    Uitem::Data(Ivk::Sapling([0; 64])),
                ],
            )
            .unwrap();

            let (_, revision, decoded) = Uivk::decode(&uivk.encode(&NetworkType::Main)).unwrap();
            assert_eq!(revision, Revision::R0);
            assert!(decoded.items().contains(&Ivk::Unknown {
                typecode: P2SH_TYPECODE,
                data: payload,
            }));
            assert!(
                !decoded
                    .items()
                    .iter()
                    .any(|ivk| matches!(ivk, Ivk::P2sh(_)))
            );
        }
    }

    mod pq_p2sh {
        use alloc::vec::Vec;

        use assert_matches::assert_matches;
        use proptest::prelude::*;
        use zcash_protocol::consensus::{NetworkType, testing::arb_network_type};

        use super::super::{Ivk, ParseError, Uivk};
        use super::uniform64;
        use crate::kind::unified::{
            Container, DataTypecode, Encoding, Item, MetadataItem, Revision, Typecode, Uitem,
            Zip273IndexMapping, Zip273IndexMappingError, Zip273IndexRecord, Zip273Receiver,
            Zip273Receivers, Zip273Scheme,
            address::testing::{arb_zip273_index_mapping, arb_zip273_receivers},
            private::{SealedContainer, SealedItem},
            tests::arb_metadata_items,
        };

        #[test]
        fn pq_p2sh_item_debug_output_is_redacted() {
            let receivers = Zip273Receivers::from_receivers(&[Zip273Receiver::from_parts(
                Zip273Scheme::BONSAI,
                [0; 32],
            )])
            .unwrap();
            assert_eq!(
                format!("{:?}", Ivk::Zip273(receivers)),
                "Ivk::Zip273(\"...\")"
            );
        }

        prop_compose! {
            fn arb_r2_zip273_uivk()(receivers in arb_zip273_receivers())(
                orchard in prop::option::of(uniform64()),
                mapping in prop::option::of(arb_zip273_index_mapping(
                    u32::try_from(receivers.entry_count()).unwrap(),
                )),
                receivers in Just(receivers),
                metadata in arb_metadata_items(),
            ) -> Uivk {
                let items = orchard
                    .map(Ivk::Orchard)
                    .into_iter()
                    .chain(Some(Ivk::Zip273(receivers)))
                    .map(Uitem::Data)
                    .chain(metadata)
                    .chain(mapping.map(MetadataItem::Zip273IndexMapping).map(Uitem::Metadata))
                    .collect();
                Uivk {
                    revision: Revision::R2,
                    items,
                }
            }
        }

        proptest! {
            #[test]
            fn r2_pq_p2sh_uivk_roundtrip(
                network in arb_network_type(),
                uivk in arb_r2_zip273_uivk(),
            ) {
                let encoded = uivk.encode(&network);
                let decoded = Uivk::decode(&encoded);
                prop_assert_eq!(decoded, Ok((network, Revision::R2, uivk)));
            }
        }

        #[test]
        fn pq_p2sh_item_follows_the_example_of_zip_273() {
            // The distinct entries `A`, `B` and `C` in the example of the UIVK item in
            // ZIP 273.
            let [a, b, c] =
                [1u8, 2, 3].map(|n| Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [n; 32]));

            // First export: `04 | 42 | A | B`.
            let first = Zip273Receivers::from_receivers(&[a, b]).unwrap();
            let mut first_encoding = vec![0x04, 0x42];
            first_encoding.extend(a.to_bytes());
            first_encoding.extend(b.to_bytes());
            assert_eq!(Ivk::Zip273(first.clone()).typed_encoding(), first_encoding);
            assert_eq!(first.get(0), Some(a));
            assert_eq!(first.get(1), Some(b));
            assert_eq!(first.get(2), None);

            // Second export: `04 | 63 | A | B | C`. The earlier entries keep their indices.
            let second = Zip273Receivers::from_receivers(&[a, b, c]).unwrap();
            let mut second_encoding = first_encoding;
            second_encoding[1] = 0x63;
            second_encoding.extend(c.to_bytes());
            assert_eq!(
                Ivk::Zip273(second.clone()).typed_encoding(),
                second_encoding
            );
            assert_eq!(second.get(0), Some(a));
            assert_eq!(second.get(1), Some(b));
            assert_eq!(second.get(2), Some(c));
            assert_eq!(second.get(3), None);
        }

        #[test]
        fn pq_p2sh_item_with_empty_or_partial_data_is_rejected() {
            for data in [&[][..], &[0; 32][..], &[0; 34][..], &[0; 67][..]] {
                assert_matches!(
                    Ivk::parse(DataTypecode::Zip273, data),
                    Err(ParseError::InvalidEncoding(_))
                );
            }
        }

        #[test]
        fn a_revision_0_uivk_with_a_pq_p2sh_item_is_rejected() {
            let receivers = Zip273Receivers::from_receivers(&[Zip273Receiver::from_parts(
                Zip273Scheme::BONSAI,
                [0; 32],
            )])
            .unwrap();
            let items = vec![
                Uitem::Data(Ivk::Orchard([0; 64])),
                Uitem::Data(Ivk::Zip273(receivers)),
            ];
            let exp_error = ParseError::NotDefinedInRevision {
                typecode: Typecode::ZIP273,
                revision: Revision::R0,
            };

            let constructed = Uivk::try_from_items(Revision::R0, items.clone());
            // Construct the container directly, because `try_from_items` rejects it.
            let encoded = Uivk {
                revision: Revision::R0,
                items,
            }
            .encode(&NetworkType::Main);

            assert_eq!(constructed.as_ref(), Err(&exp_error));
            assert_eq!(Uivk::decode(&encoded), Err(exp_error));
        }

        #[test]
        fn r2_uivk_with_pq_p2sh_item_of_partial_data_is_rejected() {
            // The data is not a multiple of the 33-byte receiver length.
            let encoded = Uivk {
                revision: Revision::R2,
                items: vec![
                    Uitem::Data(Ivk::Orchard([0; 64])),
                    Uitem::Data(Ivk::Unknown {
                        typecode: u32::from(DataTypecode::Zip273),
                        data: vec![0; 34],
                    }),
                ],
            }
            .encode(&NetworkType::Main);

            assert_matches!(Uivk::decode(&encoded), Err(ParseError::InvalidEncoding(_)));
        }

        /// Constructs a list of one receiver.
        fn one_receiver() -> Ivk {
            let receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [0; 32]);
            Ivk::Zip273(Zip273Receivers::from_receivers(&[receiver]).unwrap())
        }

        /// Checks that both `try_from_items` and `decode` return `exp_error` for a Revision 2
        /// UIVK with the given items.
        fn check_rejected(mut items: Vec<Uitem<Ivk>>, exp_error: ParseError) {
            let constructed = Uivk::try_from_items(Revision::R2, items.clone());

            items.sort_unstable_by(Uitem::encoding_order);
            let encoded = Uivk {
                revision: Revision::R2,
                items,
            }
            .encode(&NetworkType::Main);
            let decoded = Uivk::decode(&encoded).map(|(_, _, uivk)| uivk);

            let exp_result = Err(exp_error);
            assert_eq!(constructed, exp_result);
            assert_eq!(decoded, exp_result);
        }

        #[test]
        fn a_uivk_with_sapling_and_pq_p2sh_items_round_trips() {
            let uivk = Uivk::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(Ivk::Sapling([0; 64])),
                    Uitem::Data(one_receiver()),
                ],
            )
            .unwrap();
            let encoded = uivk.encode(&NetworkType::Main);
            assert_eq!(
                Uivk::decode(&encoded),
                Ok((NetworkType::Main, Revision::R2, uivk))
            );
        }

        #[test]
        fn a_legacy_transparent_item_beside_a_pq_p2sh_item_requires_a_mapping() {
            /// Chain code plus compressed pubkey.
            const KEY_INFO_LEN: usize = 65;

            // A structurally valid P2SH viewing key item, so that the check for a mapping and
            // not the payload check rejects the container.
            let p2sh_policy = {
                let template = "sh(sortedmulti(2,@0/*,@1/*,@2/*))";
                let n_keys = 3;
                let mut payload = vec![];
                zcash_encoding::CompactSize::write(&mut payload, template.len()).unwrap();
                payload.extend_from_slice(template.as_bytes());
                zcash_encoding::CompactSize::write(&mut payload, n_keys).unwrap();
                payload.extend_from_slice(&vec![0u8; n_keys * KEY_INFO_LEN]);
                payload
            };

            for legacy in [Ivk::P2pkh([0; 65]), Ivk::P2sh(p2sh_policy)] {
                let items = vec![Uitem::Data(one_receiver()), Uitem::Data(legacy)];
                check_rejected(items.clone(), ParseError::MissingZip273IndexMapping);

                let mapping = MetadataItem::Zip273IndexMapping(Zip273IndexMapping::empty());
                let with_mapping = items
                    .into_iter()
                    .chain(Some(Uitem::Metadata(mapping)))
                    .collect();
                let uivk = Uivk::try_from_items(Revision::R2, with_mapping).unwrap();
                assert_eq!(
                    Uivk::decode(&uivk.encode(&NetworkType::Main)),
                    Ok((NetworkType::Main, Revision::R2, uivk))
                );
            }
        }

        #[test]
        fn a_mapping_without_a_pq_p2sh_item_or_beyond_its_receivers_is_rejected() {
            let mapping =
                Zip273IndexMapping::from_records(&[Zip273IndexRecord::from_parts(0, 1).unwrap()])
                    .unwrap();
            let mapping = Uitem::Metadata(MetadataItem::Zip273IndexMapping(mapping));

            check_rejected(
                vec![Uitem::Data(Ivk::Orchard([0; 64])), mapping.clone()],
                ParseError::UnexpectedZip273IndexMapping,
            );
            check_rejected(
                vec![Uitem::Data(one_receiver()), mapping],
                ParseError::InvalidZip273IndexMapping(
                    Zip273IndexMappingError::ArrayIndexOutOfRange {
                        array_index: 1,
                        entry_count: 1,
                    },
                ),
            );
        }

        #[test]
        fn the_derivation_example_of_zip_316_encodes_a_receiver_and_an_empty_mapping() {
            // The UIVK items that ZIP 316 derives from the partial policy export of ZIP 48.
            const COMMITMENT: [u8; 32] = [
                0x87, 0xa4, 0x7f, 0x16, 0x5b, 0x30, 0x28, 0xc1, 0x13, 0x4f, 0x11, 0xec, 0xf6, 0x7c,
                0x37, 0x46, 0xc3, 0x2a, 0xbf, 0xd2, 0x60, 0x8f, 0x4e, 0x52, 0xf8, 0x9f, 0x9a, 0xc7,
                0xb1, 0x64, 0xdd, 0x7a,
            ];
            let exp_encoding = [&[0x04, 0x21, 0x01][..], &COMMITMENT, &[0xE2, 0x00]].concat();

            let receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, COMMITMENT);
            let receivers = Zip273Receivers::from_receivers(&[receiver]).unwrap();
            let uivk = Uivk::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(Ivk::Zip273(receivers)),
                    Uitem::Metadata(MetadataItem::Zip273IndexMapping(Zip273IndexMapping::empty())),
                ],
            )
            .unwrap();
            let mut encoding = vec![];
            uivk.write_raw_encoding(&mut encoding).unwrap();

            assert_eq!(encoding, exp_encoding);
        }

        #[test]
        fn pq_p2sh_item_beside_unrecognized_item_is_accepted() {
            // A data typecode in the experimental range `0xFFFA..=0xFFFF` of ZIP 316,
            // which has no meaning in any revision.
            const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

            let pq_item = Ivk::Zip273(
                Zip273Receivers::from_receivers(&[Zip273Receiver::from_parts(
                    Zip273Scheme::BONSAI,
                    [0; 32],
                )])
                .unwrap(),
            );
            let unrecognized = Ivk::Unknown {
                typecode: EXPERIMENTAL_TYPECODE,
                data: vec![0; 32],
            };

            // The two items alone, and then beside an Orchard item.
            for mut items in [vec![], vec![Uitem::Data(Ivk::Orchard([1; 64]))]] {
                items.push(Uitem::Data(pq_item.clone()));
                items.push(Uitem::Data(unrecognized.clone()));
                let uivk = Uivk::try_from_items(Revision::R2, items).unwrap();
                assert!(uivk.items().contains(&pq_item));
                assert!(uivk.items().contains(&unrecognized));

                let encoded = uivk.encode(&NetworkType::Main);
                assert_eq!(
                    Uivk::decode(&encoded),
                    Ok((NetworkType::Main, Revision::R2, uivk))
                );
            }
        }
    }
}
