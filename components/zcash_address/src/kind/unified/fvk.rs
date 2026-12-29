use alloc::vec::Vec;
use core::{convert::TryInto, fmt};

use zcash_protocol::consensus::NetworkType;

use super::{
    Container, DataTypecode, Encoding, P2shItemKind, ParseError, Uitem, Zip273Fvk,
    private::{ContainerKind, SealedContainer, SealedItem, validate_p2sh_item},
};
use crate::{constants, unified::Revision};

/// The set of known FVKs for Unified FVKs.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Fvk {
    /// The raw encoding of an Orchard Full Viewing Key.
    ///
    /// `(ak, nk, rivk)` each 32 bytes.
    Orchard([u8; 96]),

    /// Data contained within the Sapling component of a Unified Full Viewing Key
    ///
    /// `(ak, nk, ovk, dk)` each 32 bytes.
    Sapling([u8; 128]),

    /// A pruned version of the extended public key for the BIP 44 account corresponding to the
    /// transparent address subtree from which transparent addresses are derived. This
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
    /// wallet policy (a descriptor template using `/**` multipath notation, followed by
    /// a key information vector), as specified for [ZIP 316] Revision 2.
    ///
    /// The payload is structurally validated during parsing; interpretation of the
    /// policy is the responsibility of the consumer.
    ///
    /// [BIP 388]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    P2sh(Vec<u8>),

    /// The public keys and the script pattern of a list of post-quantum P2SH receivers, as
    /// specified in [ZIP 316]. Only a Revision 2 UFVK can hold this item.
    ///
    /// If a consumer does not support the scheme and the script pattern of the item, the
    /// consumer must report that it cannot scan for the receivers.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    Zip273(Zip273Fvk),

    Unknown {
        typecode: u32,
        data: Vec<u8>,
    },
}

impl fmt::Debug for Fvk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fvk::Orchard(_) => f.debug_tuple("Fvk::Orchard").field(&"...").finish(),
            Fvk::Sapling(_) => f.debug_tuple("Fvk::Sapling").field(&"...").finish(),
            Fvk::P2pkh(_) => f.debug_tuple("Fvk::P2pkh").field(&"...").finish(),
            Fvk::P2sh(_) => f.debug_tuple("Fvk::P2sh").field(&"...").finish(),
            Fvk::Zip273(_) => f.debug_tuple("Fvk::Zip273").field(&"...").finish(),
            Fvk::Unknown { typecode, .. } => f
                .debug_struct("Fvk::Unknown")
                .field("typecode", typecode)
                .field("data", &"...")
                .finish(),
        }
    }
}

impl SealedItem for Fvk {
    fn parse(typecode: DataTypecode, data: &[u8]) -> Result<Self, ParseError> {
        if typecode == DataTypecode::P2sh {
            validate_p2sh_item(P2shItemKind::FullViewing, data)
                .map_err(ParseError::InvalidP2shItem)?;
            return Ok(Fvk::P2sh(data.to_vec()));
        }
        if typecode == DataTypecode::Zip273 {
            return Zip273Fvk::from_bytes(data)
                .map(Fvk::Zip273)
                .map_err(ParseError::InvalidZip273Fvk);
        }
        let data = data.to_vec();
        match typecode {
            DataTypecode::P2pkh => data.try_into().map(Fvk::P2pkh),
            DataTypecode::P2sh => unreachable!("handled above"),
            DataTypecode::Sapling => data.try_into().map(Fvk::Sapling),
            DataTypecode::Orchard => data.try_into().map(Fvk::Orchard),
            DataTypecode::Zip273 => unreachable!("handled above"),
            DataTypecode::Unknown(tc) => Ok(Fvk::Unknown { typecode: tc, data }),
        }
        .map_err(|e| {
            ParseError::InvalidEncoding(format!(
                "Invalid fvk for typecode {}: {e:?}",
                u32::from(typecode)
            ))
        })
    }

    fn typecode(&self) -> DataTypecode {
        match self {
            Fvk::P2pkh(_) => DataTypecode::P2pkh,
            Fvk::P2sh(_) => DataTypecode::P2sh,
            Fvk::Zip273(_) => DataTypecode::Zip273,
            Fvk::Sapling(_) => DataTypecode::Sapling,
            Fvk::Orchard(_) => DataTypecode::Orchard,
            Fvk::Unknown { typecode, .. } => DataTypecode::Unknown(*typecode),
        }
    }

    fn data(&self) -> &[u8] {
        match self {
            Fvk::P2pkh(data) => data,
            Fvk::P2sh(data) => data,
            Fvk::Zip273(item) => item.as_bytes(),
            Fvk::Sapling(data) => data,
            Fvk::Orchard(data) => data,
            Fvk::Unknown { data, .. } => data,
        }
    }

    fn zip273_entry_count(&self) -> Option<u64> {
        match self {
            Fvk::Zip273(item) => Some(u64::from(item.entry_count())),
            _ => None,
        }
    }

    fn is_zip48_threshold(&self) -> bool {
        matches!(self, Fvk::Zip273(item) if item.is_zip48_threshold())
    }
}

/// A Unified Full Viewing Key.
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
/// # let ufvk_from_user = || "uview1cgrqnry478ckvpr0f580t6fsahp0a5mj2e9xl7hv2d2jd4ldzy449mwwk2l9yeuts85wjls6hjtghdsy5vhhvmjdw3jxl3cxhrg3vs296a3czazrycrr5cywjhwc5c3ztfyjdhmz0exvzzeyejamyp0cr9z8f9wj0953fzht0m4lenk94t70ruwgjxag2tvp63wn9ftzhtkh20gyre3w5s24f6wlgqxnjh40gd2lxe75sf3z8h5y2x0atpxcyf9t3em4h0evvsftluruqne6w4sm066sw0qe5y8qg423grple5fftxrqyy7xmqmatv7nzd7tcjadu8f7mqz4l83jsyxy4t8pkayytyk7nrp467ds85knekdkvnd7hqkfer8mnqd7pv";
/// let example_ufvk: &str = ufvk_from_user();
///
/// let (network, _revision, ufvk) = unified::Ufvk::decode(example_ufvk)?;
///
/// // We can obtain the pool-specific Full Viewing Keys for the UFVK in preference
/// // order (the order in which wallets should prefer to use their corresponding
/// // address receivers):
/// let fvks: Vec<unified::Fvk> = ufvk.items();
///
/// // And we can create the UFVK from a list of FVKs:
/// let new_ufvk = unified::Ufvk::try_from_items(
///     unified::Revision::R0,
///     fvks.into_iter().map(Uitem::Data).collect(),
/// )?;
/// assert_eq!(new_ufvk, ufvk);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ufvk {
    pub(crate) revision: Revision,
    pub(crate) items: Vec<Uitem<Fvk>>,
}

impl Container for Ufvk {
    type Item = Fvk;

    fn revision(&self) -> Revision {
        self.revision
    }

    /// Returns the FVKs contained within this UFVK, in the order they were
    /// parsed from the string encoding.
    ///
    /// This API is for advanced usage; in most cases you should use `Ufvk::items`.
    fn items_as_parsed(&self) -> &[Uitem<Fvk>] {
        &self.items
    }
}

impl Encoding for Ufvk {}

impl SealedContainer for Ufvk {
    const MAINNET: &'static str = constants::mainnet::HRP_UNIFIED_FVK;
    const TESTNET: &'static str = constants::testnet::HRP_UNIFIED_FVK;
    const REGTEST: &'static str = constants::regtest::HRP_UNIFIED_FVK;

    const MAINNET_R2: &'static str = constants::mainnet::HRP_UNIFIED_FVK_R2;
    const TESTNET_R2: &'static str = constants::testnet::HRP_UNIFIED_FVK_R2;
    const REGTEST_R2: &'static str = constants::regtest::HRP_UNIFIED_FVK_R2;

    const MAINNET_R2_TI: &'static str = constants::mainnet::HRP_UNIFIED_FVK_R2;
    const TESTNET_R2_TI: &'static str = constants::testnet::HRP_UNIFIED_FVK_R2;
    const REGTEST_R2_TI: &'static str = constants::regtest::HRP_UNIFIED_FVK_R2;

    const KIND: ContainerKind = ContainerKind::FullViewingKey;

    fn from_inner(revision: Revision, items: Vec<Uitem<Fvk>>) -> Self {
        Self { revision, items }
    }

    fn encoding_hrp(&self, network: &NetworkType) -> &'static str {
        match self.revision {
            Revision::R0 => constants::hrp_unified_fvk(*network),
            Revision::R2 => constants::hrp_unified_fvk_r2(*network),
        }
    }

    fn with_decoded_hrp(self, _hrp: &str) -> Result<Self, ParseError> {
        // A UFVK has one HRP per network and revision. The decoder found the network and
        // revision of this UFVK from `hrp`, so there is nothing further to check or
        // record.
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::vec::Vec;

    use assert_matches::assert_matches;

    use proptest::{array::uniform1, array::uniform32, prelude::*};

    use super::{Fvk, ParseError, Ufvk};
    use crate::kind::unified::{
        Container, DataTypecode, Encoding, MetadataItem, Revision, Typecode, Uitem,
        private::SealedContainer, tests::arb_metadata_items,
    };
    use zcash_protocol::consensus::{NetworkType, testing::arb_network_type};

    prop_compose! {
        fn uniform128()(a in uniform96(), b in uniform32(0u8..)) -> [u8; 128] {
            let mut fvk = [0; 128];
            fvk[..96].copy_from_slice(&a);
            fvk[96..].copy_from_slice(&b);
            fvk
        }
    }

    prop_compose! {
        fn uniform96()(a in uniform32(0u8..), b in uniform32(0u8..), c in uniform32(0u8..)) -> [u8; 96] {
            let mut fvk = [0; 96];
            fvk[..32].copy_from_slice(&a);
            fvk[32..64].copy_from_slice(&b);
            fvk[64..].copy_from_slice(&c);
            fvk
        }
    }

    prop_compose! {
        fn uniform65()(a in uniform32(0u8..), b in uniform32(0u8..), c in uniform1(0u8..)) -> [u8; 65] {
            let mut fvk = [0; 65];
            fvk[..32].copy_from_slice(&a);
            fvk[32..64].copy_from_slice(&b);
            fvk[64..].copy_from_slice(&c);
            fvk
        }
    }

    pub fn arb_orchard_fvk() -> impl Strategy<Value = Fvk> {
        uniform96().prop_map(Fvk::Orchard)
    }

    pub fn arb_sapling_fvk() -> impl Strategy<Value = Fvk> {
        uniform128().prop_map(Fvk::Sapling)
    }

    fn arb_shielded_fvk() -> impl Strategy<Value = Vec<Fvk>> {
        prop_oneof![
            vec![arb_sapling_fvk().boxed()],
            vec![arb_orchard_fvk().boxed()],
            vec![arb_sapling_fvk().boxed(), arb_orchard_fvk().boxed()],
        ]
    }

    fn arb_transparent_fvk() -> BoxedStrategy<Fvk> {
        uniform65().prop_map(Fvk::P2pkh).boxed()
    }

    prop_compose! {
        fn arb_unified_fvk()(
            shielded in arb_shielded_fvk(),
            transparent in prop::option::of(arb_transparent_fvk()),
            birthday_height in prop::option::of(any::<u32>()),
        ) -> Ufvk {
            // Revision 0 permits a birthday height, because it is not MUST-understand.
            let mut items: Vec<Uitem<Fvk>> = transparent
                .into_iter()
                .chain(shielded)
                .map(Uitem::Data)
                .chain(birthday_height.map(|h| Uitem::Metadata(MetadataItem::BirthdayHeight(h))))
                .collect();
            items.sort_unstable_by(Uitem::encoding_order);
            Ufvk {
                revision: Revision::R0,
                items,
            }
        }
    }

    prop_compose! {
        fn arb_r2_unified_fvk()(
            shielded in arb_shielded_fvk(),
            transparent in prop::option::of(arb_transparent_fvk()),
            metadata in arb_metadata_items(),
        ) -> Ufvk {
            let mut items: Vec<Uitem<Fvk>> = transparent
                .into_iter()
                .chain(shielded)
                .map(Uitem::Data)
                .chain(metadata)
                .collect();
            items.sort_unstable_by(Uitem::encoding_order);
            Ufvk {
                revision: Revision::R2,
                items,
            }
        }
    }

    // R2 allows transparent-only UFVKs.
    prop_compose! {
        fn arb_r2_transparent_only_fvk()(
            transparent in arb_transparent_fvk(),
            metadata in arb_metadata_items(),
        ) -> Ufvk {
            let mut items: Vec<Uitem<Fvk>> = core::iter::once(Uitem::Data(transparent))
                .chain(metadata)
                .collect();
            items.sort_unstable_by(Uitem::encoding_order);
            Ufvk {
                revision: Revision::R2,
                items,
            }
        }
    }

    proptest! {
        #[test]
        fn ufvk_roundtrip(
            network in arb_network_type(),
            ufvk in arb_unified_fvk(),
        ) {
            let encoded = ufvk.encode(&network);
            let decoded = Ufvk::decode(&encoded);
            let decoded = decoded.map(|(net, _rev, ufvk)| (net, ufvk));
            prop_assert_eq!(decoded, Ok((network, ufvk)));
        }

        #[test]
        fn r2_ufvk_roundtrip(
            network in arb_network_type(),
            ufvk in arb_r2_unified_fvk(),
        ) {
            let encoded = ufvk.encode(&network);
            let decoded = Ufvk::decode(&encoded);
            let decoded = decoded.map(|(net, _rev, ufvk)| (net, ufvk));
            prop_assert_eq!(decoded, Ok((network, ufvk)));
        }

        #[test]
        fn r2_transparent_only_ufvk_roundtrip(
            network in arb_network_type(),
            ufvk in arb_r2_transparent_only_fvk(),
        ) {
            let encoded = ufvk.encode(&network);
            let decoded = Ufvk::decode(&encoded);
            let decoded = decoded.map(|(net, _rev, ufvk)| (net, ufvk));
            prop_assert_eq!(decoded, Ok((network, ufvk)));
        }
    }

    #[test]
    fn padding() {
        // The test cases below use `Ufvk { revision: R0, items: vec![Uitem::Data(Fvk::Orchard([1; 96]))] }` as base.

        // Invalid padding ([0xff; 16] instead of [b'u', 0x00, 0x00, 0x00...])
        let invalid_padding = [
            0x6b, 0x32, 0x44, 0xf1, 0xb, 0x67, 0xe9, 0x8f, 0x6, 0x57, 0xe3, 0x5, 0x17, 0xa0, 0x7,
            0x5c, 0xb0, 0xc9, 0x23, 0xcc, 0xb7, 0x54, 0xac, 0x55, 0x6a, 0x65, 0x99, 0x95, 0x32,
            0x97, 0xd5, 0x34, 0xa7, 0xc8, 0x6f, 0xc, 0xd7, 0x3b, 0xe0, 0x88, 0x19, 0xf3, 0x3e,
            0x26, 0x19, 0xd6, 0x5f, 0x9a, 0x62, 0xc9, 0x6f, 0xad, 0x3b, 0xe5, 0xdd, 0xf1, 0xff,
            0x5b, 0x4a, 0x13, 0x61, 0xc0, 0xd5, 0xa5, 0x87, 0xc5, 0x69, 0x48, 0xdb, 0x7e, 0xc6,
            0x4e, 0xb0, 0x55, 0x41, 0x3f, 0xc0, 0x53, 0xbb, 0x79, 0x8b, 0x24, 0xa0, 0xfa, 0xd1,
            0x6e, 0xea, 0x9, 0xea, 0xb3, 0xaf, 0x0, 0x7d, 0x86, 0x47, 0xdb, 0x8b, 0x38, 0xdd, 0x7b,
            0xdf, 0x63, 0xe7, 0xef, 0x65, 0x6b, 0x18, 0x23, 0xf7, 0x3e, 0x35, 0x7c, 0xf3, 0xc4,
        ];
        assert_eq!(
            Ufvk::parse_internal(Ufvk::MAINNET, &invalid_padding[..], Revision::R0),
            Err(ParseError::InvalidEncoding(
                "Invalid padding bytes".to_owned()
            ))
        );

        // Short padding (padded to 15 bytes instead of 16)
        let truncated_padding = [
            0xdf, 0xea, 0x84, 0x55, 0xc3, 0x4a, 0x7c, 0x6e, 0x9f, 0x83, 0x3, 0x21, 0x14, 0xb0,
            0xcf, 0xb0, 0x60, 0x84, 0x75, 0x3a, 0xdc, 0xb9, 0x93, 0x16, 0xc0, 0x8f, 0x28, 0x5f,
            0x61, 0x5e, 0xf0, 0x8e, 0x44, 0xae, 0xa6, 0x74, 0xc5, 0x64, 0xad, 0xfa, 0xdc, 0x7d,
            0x64, 0x2a, 0x9, 0x47, 0x16, 0xf6, 0x5d, 0x8e, 0x46, 0xc4, 0xf0, 0x54, 0xfa, 0x5, 0x28,
            0x1e, 0x3d, 0x7d, 0x37, 0xa5, 0x9f, 0x8b, 0x62, 0x78, 0xf6, 0x50, 0x18, 0x63, 0xe4,
            0x51, 0x14, 0xae, 0x89, 0x41, 0x86, 0xd4, 0x9f, 0x10, 0x4b, 0x66, 0x2b, 0xf9, 0x46,
            0x9c, 0xeb, 0xe8, 0x90, 0x8, 0xad, 0xd9, 0x6c, 0x6a, 0xf1, 0xed, 0xeb, 0x72, 0x44,
            0x43, 0x8e, 0xc0, 0x3e, 0x9f, 0xf4, 0xf1, 0x80, 0x32, 0xcf, 0x2f, 0x7e, 0x7f, 0x91,
        ];
        assert_eq!(
            Ufvk::parse_internal(Ufvk::MAINNET, &truncated_padding[..], Revision::R0),
            Err(ParseError::InvalidEncoding(
                "Invalid padding bytes".to_owned()
            ))
        );
    }

    #[test]
    fn truncated() {
        // The test cases below start from an encoding of
        //     `Ufvk { revision: R0, items: vec![Uitem::Data(Fvk::Orchard([1; 96])), Uitem::Data(Fvk::Sapling([2; 96]))] }`
        // with the fvk data truncated, but valid padding.

        // - Missing the last data byte of the Sapling fvk.
        let truncated_sapling_data = vec![
            0x43, 0xbf, 0x17, 0xa2, 0xb7, 0x85, 0xe7, 0x8e, 0xa4, 0x6d, 0x36, 0xa5, 0xf1, 0x1d,
            0x74, 0xd1, 0x40, 0x6e, 0xed, 0xbd, 0x6b, 0x51, 0x6a, 0x36, 0x9c, 0xb3, 0x28, 0xd,
            0x90, 0xa1, 0x1e, 0x3a, 0x67, 0xa2, 0x15, 0xc5, 0xfb, 0x82, 0x96, 0xf4, 0x35, 0x57,
            0x71, 0x5d, 0xbb, 0xac, 0x30, 0x1d, 0x1, 0x6d, 0xdd, 0x2e, 0xf, 0x8, 0x4b, 0xcf, 0x5,
            0xfe, 0x86, 0xd7, 0xa0, 0x9d, 0x94, 0x9f, 0x16, 0x5e, 0xa0, 0x3, 0x58, 0x81, 0x71,
            0x40, 0xe4, 0xb8, 0xfc, 0x64, 0x75, 0x80, 0x46, 0x4f, 0x51, 0x2d, 0xb2, 0x51, 0xf,
            0x22, 0x49, 0x53, 0x95, 0xbd, 0x7b, 0x66, 0xd9, 0x17, 0xda, 0x15, 0x62, 0xe0, 0xc6,
            0xf8, 0x5c, 0xdf, 0x75, 0x6d, 0x7, 0xb, 0xf7, 0xab, 0xfc, 0x20, 0x61, 0xd0, 0xf4, 0x79,
            0xfa, 0x4, 0xd3, 0xac, 0x8b, 0xf, 0x3c, 0x30, 0x23, 0x32, 0x37, 0x51, 0xc5, 0xfc, 0x66,
            0x7e, 0xe1, 0x9c, 0xa8, 0xec, 0x52, 0x57, 0x7e, 0xc0, 0x31, 0x83, 0x1c, 0x31, 0x5,
            0x1b, 0xc3, 0x70, 0xd3, 0x44, 0x74, 0xd2, 0x8a, 0xda, 0x32, 0x4, 0x93, 0xd2, 0xbf,
            0xb4, 0xbb, 0xa, 0x9e, 0x8c, 0xe9, 0x8f, 0xe7, 0x8a, 0x95, 0xc8, 0x21, 0xfa, 0x12,
            0x41, 0x2e, 0x69, 0x54, 0xf0, 0x7a, 0x9e, 0x20, 0x94, 0xa3, 0xaa, 0xc3, 0x50, 0x43,
            0xc5, 0xe2, 0x32, 0x8b, 0x2e, 0x4f, 0xbb, 0xb4, 0xc0, 0x7f, 0x47, 0x35, 0xab, 0x89,
            0x8c, 0x7a, 0xbf, 0x7b, 0x9a, 0xdd, 0xee, 0x18, 0x2c, 0x2d, 0xc2, 0xfc,
        ];
        assert_matches!(
            Ufvk::parse_internal(Ufvk::MAINNET, &truncated_sapling_data[..], Revision::R0),
            Err(ParseError::InvalidEncoding(_))
        );

        // - Truncated after the typecode of the Sapling fvk.
        let truncated_after_sapling_typecode = [
            0xac, 0x26, 0x5b, 0x19, 0x8f, 0x88, 0xb0, 0x7, 0xb3, 0x0, 0x91, 0x19, 0x52, 0xe1, 0x73,
            0x48, 0xff, 0x66, 0x7a, 0xef, 0xcf, 0x57, 0x9c, 0x65, 0xe4, 0x6a, 0x7a, 0x1d, 0x19,
            0x75, 0x6b, 0x43, 0xdd, 0xcf, 0xb9, 0x9a, 0xf3, 0x7a, 0xf8, 0xb, 0x23, 0x96, 0x64,
            0x8c, 0x57, 0x56, 0x67, 0x9, 0x40, 0x35, 0xcb, 0xb1, 0xa4, 0x91, 0x4f, 0xdc, 0x39, 0x0,
            0x98, 0x56, 0xa8, 0xf7, 0x25, 0x1a, 0xc8, 0xbc, 0xd7, 0xb3, 0xb0, 0xfa, 0x78, 0x6,
            0xe8, 0x50, 0xfe, 0x92, 0xec, 0x5b, 0x1f, 0x74, 0xb9, 0xcf, 0x1f, 0x2e, 0x3b, 0x41,
            0x54, 0xd1, 0x9e, 0xec, 0x8b, 0xef, 0x35, 0xb8, 0x44, 0xdd, 0xab, 0x9a, 0x8d,
        ];
        assert_matches!(
            Ufvk::parse_internal(
                Ufvk::MAINNET,
                &truncated_after_sapling_typecode[..],
                Revision::R0
            ),
            Err(ParseError::InvalidEncoding(_))
        );
    }

    #[test]
    fn duplicate_typecode() {
        let ufvk = Ufvk {
            revision: Revision::R0,
            items: vec![
                Uitem::Data(Fvk::Sapling([1; 128])),
                Uitem::Data(Fvk::Sapling([2; 128])),
            ],
        };
        let encoded = ufvk.to_jumbled_bytes(Ufvk::MAINNET);
        assert_eq!(
            Ufvk::parse_internal(Ufvk::MAINNET, &encoded[..], Revision::R0),
            Err(ParseError::DuplicateTypecode(Typecode::Data(
                DataTypecode::Sapling
            )))
        );
    }

    #[test]
    fn only_transparent() {
        // Raw encoding of `Ufvk { items: vec![Uitem::Data(Fvk::P2pkh([0; 65]))] }`.
        let encoded = [
            0xc4, 0x70, 0xc8, 0x7a, 0xcc, 0xe6, 0x6b, 0x1a, 0x62, 0xc7, 0xcd, 0x5f, 0x76, 0xd8,
            0xcc, 0x9c, 0x50, 0xbd, 0xce, 0x85, 0x80, 0xd7, 0x78, 0x25, 0x3e, 0x47, 0x9, 0x57,
            0x7d, 0x6a, 0xdb, 0x10, 0xb4, 0x11, 0x80, 0x13, 0x4c, 0x83, 0x76, 0xb4, 0x6b, 0xbd,
            0xef, 0x83, 0x5c, 0xa7, 0x68, 0xe6, 0xba, 0x41, 0x12, 0xbd, 0x43, 0x24, 0xf5, 0xaa,
            0xa0, 0xf5, 0xf8, 0xe1, 0x59, 0xa0, 0x95, 0x85, 0x86, 0xf1, 0x9e, 0xcf, 0x8f, 0x94,
            0xf4, 0xf5, 0x16, 0xef, 0x5c, 0xe0, 0x26, 0xbc, 0x23, 0x73, 0x76, 0x3f, 0x4b,
        ];

        assert_eq!(
            Ufvk::parse_internal(Ufvk::MAINNET, &encoded[..], Revision::R0),
            Err(ParseError::OnlyTransparent)
        );
    }

    #[test]
    fn r0_ufvk_with_only_transparent_and_unknown_items_is_rejected() {
        // ZIP 316 requires a Revision 0 UFVK to contain a Sapling or Orchard item, and
        // an unrecognised item does not satisfy that requirement.
        // A data typecode from the range ZIP 316 reserves for experiments.
        const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

        let items = vec![
            Uitem::Data(Fvk::P2pkh([0; 65])),
            Uitem::Data(Fvk::Unknown {
                typecode: EXPERIMENTAL_TYPECODE,
                data: vec![0; 32],
            }),
        ];
        assert_eq!(
            Ufvk::try_from_items(Revision::R0, items),
            Err(ParseError::OnlyTransparent)
        );
    }

    #[test]
    fn fvks_are_sorted() {
        let ufvk = Ufvk {
            revision: Revision::R0,
            items: vec![
                Uitem::Data(Fvk::P2pkh([0; 65])),
                Uitem::Data(Fvk::Orchard([0; 96])),
                Uitem::Data(Fvk::Unknown {
                    typecode: 0x50,
                    data: vec![],
                }),
                Uitem::Data(Fvk::Sapling([0; 128])),
            ],
        };

        assert_eq!(
            ufvk.items(),
            vec![
                Fvk::Orchard([0; 96]),
                Fvk::Sapling([0; 128]),
                Fvk::P2pkh([0; 65]),
                Fvk::Unknown {
                    typecode: 0x50,
                    data: vec![],
                },
            ]
        )
    }

    #[test]
    fn fvk_debug_redaction() {
        assert_eq!(
            format!("{:?}", Fvk::Orchard([0; 96])),
            "Fvk::Orchard(\"...\")"
        );
        assert_eq!(
            format!("{:?}", Fvk::Sapling([0; 128])),
            "Fvk::Sapling(\"...\")"
        );
        assert_eq!(format!("{:?}", Fvk::P2pkh([0; 65])), "Fvk::P2pkh(\"...\")");
        assert_eq!(
            format!(
                "{:?}",
                Fvk::Unknown {
                    typecode: 4242,
                    data: vec![1, 2, 3],
                }
            ),
            "Fvk::Unknown { typecode: 4242, data: \"...\" }"
        );
    }

    #[test]
    fn ufvk_debug_redaction() {
        let ufvk = Ufvk {
            revision: Revision::R0,
            items: vec![
                Uitem::Data(Fvk::P2pkh([0; 65])),
                Uitem::Data(Fvk::Unknown {
                    typecode: 7,
                    data: vec![9, 9, 9],
                }),
            ],
        };

        assert_eq!(
            format!("{ufvk:?}"),
            "Ufvk { revision: R0, items: [Data(Fvk::P2pkh(\"...\")), Data(Fvk::Unknown { typecode: 7, data: \"...\" })] }"
        );
    }

    #[test]
    fn r2_transparent_only_ufvk() {
        // R2 UVKs allow transparent-only.
        let items = vec![Uitem::Data(Fvk::P2pkh([1; 65]))];
        let ufvk = Ufvk::try_from_items(Revision::R2, items).unwrap();
        assert_eq!(ufvk.revision(), Revision::R2);

        // Round-trip.
        let encoded = ufvk.encode(&NetworkType::Main);
        assert!(encoded.starts_with("uvf"));
        let (net, rev, decoded) = Ufvk::decode(&encoded).unwrap();
        assert_eq!(net, NetworkType::Main);
        assert_eq!(rev, Revision::R2);
        assert_eq!(decoded, ufvk);
    }

    #[test]
    fn r2_ufvk_with_expiry() {
        let items = vec![
            Uitem::Data(Fvk::Orchard([2; 96])),
            Uitem::Metadata(MetadataItem::ExpiryHeight(500_000)),
            Uitem::Metadata(MetadataItem::ExpiryTime(1_700_000_000)),
        ];
        let ufvk = Ufvk::try_from_items(Revision::R2, items).unwrap();

        let encoded = ufvk.encode(&NetworkType::Test);
        let (net, rev, decoded) = Ufvk::decode(&encoded).unwrap();
        assert_eq!(net, NetworkType::Test);
        assert_eq!(rev, Revision::R2);
        assert_eq!(decoded, ufvk);

        let meta = decoded.metadata_items();
        assert_eq!(meta.len(), 2);
        assert_eq!(*meta[0], MetadataItem::ExpiryHeight(500_000));
        assert_eq!(*meta[1], MetadataItem::ExpiryTime(1_700_000_000));
    }

    /// Builds a P2SH viewing key item payload from a descriptor template and a number of
    /// zeroed key information entries.
    fn p2sh_item_payload(template: &str, n_keys: usize) -> Vec<u8> {
        /// Chain code plus compressed pubkey.
        const KEY_INFO_LEN: usize = 65;
        let mut payload = vec![];
        zcash_encoding::CompactSize::write(&mut payload, template.len()).unwrap();
        payload.extend_from_slice(template.as_bytes());
        zcash_encoding::CompactSize::write(&mut payload, n_keys).unwrap();
        payload.extend_from_slice(&vec![0u8; n_keys * KEY_INFO_LEN]);
        payload
    }

    #[test]
    fn r0_construction_rejects_p2sh_item() {
        // Revision 0 assigns no meaning to a P2SH viewing key item.
        let p2sh = p2sh_item_payload("sh(sortedmulti(2,@0/**,@1/**,@2/**))", 3);
        let items = vec![
            Uitem::Data(Fvk::Sapling([0; 128])),
            Uitem::Data(Fvk::P2sh(p2sh)),
        ];
        assert_eq!(
            Ufvk::try_from_items(Revision::R0, items.clone()),
            Err(ParseError::NotDefinedInRevision {
                typecode: Typecode::P2SH,
                revision: Revision::R0,
            })
        );
        assert!(Ufvk::try_from_items(Revision::R2, items).is_ok());
    }

    #[test]
    fn r2_construction_rejects_typed_p2sh_item_with_malformed_payload() {
        // The decoder rejects the encoding of an empty P2SH payload, so construction
        // rejects the typed item too.
        let items = vec![
            Uitem::Data(Fvk::Orchard([0; 96])),
            Uitem::Data(Fvk::P2sh(vec![])),
        ];
        assert_matches!(
            Ufvk::try_from_items(Revision::R2, items),
            Err(ParseError::InvalidP2shItem(_))
        );
    }

    #[test]
    fn p2sh_fvk_item_parsing() {
        use crate::kind::unified::{P2shItemError, ParseError, private::SealedItem};

        let valid = p2sh_item_payload("sh(sortedmulti(2,@0/**,@1/**,@2/**))", 3);
        assert_eq!(
            Fvk::parse(DataTypecode::P2sh, &valid),
            Ok(Fvk::P2sh(valid.clone()))
        );

        // A UFVK template must use `/**` multipath notation, not `/*`.
        let ivk_notation = p2sh_item_payload("sh(sortedmulti(2,@0/*,@1/*,@2/*))", 3);
        assert_eq!(
            Fvk::parse(DataTypecode::P2sh, &ivk_notation),
            Err(ParseError::InvalidP2shItem(P2shItemError::Multipath))
        );

        // The number of placeholders must equal the number of key entries.
        let missing_key = p2sh_item_payload("sh(sortedmulti(2,@0/**,@1/**))", 3);
        assert_eq!(
            Fvk::parse(DataTypecode::P2sh, &missing_key),
            Err(ParseError::InvalidP2shItem(
                P2shItemError::PlaceholderCount {
                    placeholders: 2,
                    keys: 3,
                }
            ))
        );

        // Each key entry must be referenced exactly once.
        let duplicate_placeholder = p2sh_item_payload("sh(sortedmulti(2,@0/**,@0/**))", 2);
        assert_eq!(
            Fvk::parse(DataTypecode::P2sh, &duplicate_placeholder),
            Err(ParseError::InvalidP2shItem(
                P2shItemError::PlaceholderCount {
                    placeholders: 2,
                    keys: 2,
                }
            ))
        );

        // Trailing bytes after the key information vector are rejected.
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            Fvk::parse(DataTypecode::P2sh, &trailing),
            Err(ParseError::InvalidP2shItem(P2shItemError::Malformed))
        );

        // The descriptor template must be US-ASCII.
        let mut non_ascii = vec![];
        zcash_encoding::CompactSize::write(&mut non_ascii, 1usize).unwrap();
        non_ascii.push(0xFF);
        zcash_encoding::CompactSize::write(&mut non_ascii, 0usize).unwrap();
        assert_eq!(
            Fvk::parse(DataTypecode::P2sh, &non_ascii),
            Err(ParseError::InvalidP2shItem(P2shItemError::TemplateEncoding))
        );
    }

    #[test]
    fn r0_ufvk_treats_p2sh_item_as_unrecognised() {
        // ZIP 316 gives Typecode 0x01 no meaning in a Revision 0 UFVK, so a consumer
        // must retain it as an unrecognised item rather than interpret it as a P2SH
        // viewing key item. This holds whether or not the payload happens to be a
        // well-formed BIP 388 wallet policy.
        const P2SH_TYPECODE: u32 = 0x01;

        for payload in [
            p2sh_item_payload("sh(sortedmulti(2,@0/**,@1/**,@2/**))", 3),
            b"not a wallet policy".to_vec(),
        ] {
            let ufvk = Ufvk::try_from_items(
                Revision::R0,
                vec![
                    Uitem::Data(Fvk::Unknown {
                        typecode: P2SH_TYPECODE,
                        data: payload.clone(),
                    }),
                    Uitem::Data(Fvk::Sapling([0; 128])),
                ],
            )
            .unwrap();

            let (_, revision, decoded) = Ufvk::decode(&ufvk.encode(&NetworkType::Main)).unwrap();
            assert_eq!(revision, Revision::R0);
            assert!(decoded.items().contains(&Fvk::Unknown {
                typecode: P2SH_TYPECODE,
                data: payload,
            }));
            assert!(
                !decoded
                    .items()
                    .iter()
                    .any(|fvk| matches!(fvk, Fvk::P2sh(_)))
            );
        }
    }

    mod pq_p2sh {
        use alloc::vec::Vec;

        use proptest::prelude::*;
        use zcash_protocol::consensus::{NetworkType, testing::arb_network_type};

        use super::super::{Fvk, ParseError, Ufvk};
        use super::{p2sh_item_payload, uniform65, uniform96};
        use crate::kind::unified::{
            Container, DataTypecode, Encoding, Item, MetadataItem, Revision, Typecode, Uitem,
            Zip273Fvk, Zip273FvkError, Zip273IndexMapping, Zip273IndexMappingError,
            Zip273IndexRecord, Zip273Scheme, Zip273ScriptPattern,
            address::testing::{arb_zip273_fvk, arb_zip273_index_mapping},
            tests::arb_metadata_items,
        };

        /// The complete policy in the section "Encoded wallet policy on Testnet" of ZIP 48,
        /// which discloses the origins of both cosigners.
        const ZIP48_POLICY: &str = "\
            5a34385001000000\
            010001010002\
            01\
            0707070707070707070707070707070707070707070707070707070707070707\
            3005010399910800000100\
            02\
            03030303030303030303030303030303030303030303030303030303030303030303030303030303\
            02020202020202020202020202020202020202020202020202020202020202020202020202020202\
            01\
            0606060606060606060606060606060606060606060606060606060606060606\
            3005010399910800000101\
            01\
            01010101010101010101010101010101010101010101010101010101010101010101010101010101";

        /// The export in the section "Export with one origin omitted" of ZIP 48.
        const ZIP48_POLICY_WITH_ONE_ORIGIN: &str = "\
            5a34385001000000\
            010001010002\
            01\
            0707070707070707070707070707070707070707070707070707070707070707\
            3005010399910800000100\
            02\
            03030303030303030303030303030303030303030303030303030303030303030303030303030303\
            02020202020202020202020202020202020202020202020202020202020202020202020202020202\
            00\
            01\
            01010101010101010101010101010101010101010101010101010101010101010101010101010101";

        /// The export in the section "Partial policy export on Testnet" of ZIP 48, which
        /// covers only child 9.
        const ZIP48_PARTIAL_POLICY: &str = "\
            5a34385001000000\
            010001010902\
            01\
            0808080808080808080808080808080808080808080808080808080808080808\
            3005010399910800090100\
            01\
            04040404040404040404040404040404040404040404040404040404040404040404040404040404\
            00\
            01\
            05050505050505050505050505050505050505050505050505050505050505050505050505050505";

        fn decode_hex(hex: &str) -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        }

        /// Constructs a single-key item with `entry_count` keys.
        fn single_key_item(entry_count: u32) -> Fvk {
            const KEY_LEN: usize = 40;
            let key_data = vec![7; KEY_LEN * usize::try_from(entry_count).unwrap()];
            Fvk::Zip273(
                Zip273Fvk::from_parts(
                    Zip273Scheme::BONSAI,
                    Zip273ScriptPattern::SINGLE_KEY,
                    entry_count,
                    &key_data,
                )
                .unwrap(),
            )
        }

        /// Constructs a threshold item with one entry from the hex encoding of a policy.
        fn threshold_item(policy: &str) -> Fvk {
            Fvk::Zip273(
                Zip273Fvk::from_parts(
                    Zip273Scheme::BONSAI,
                    Zip273ScriptPattern::ZIP48_THRESHOLD,
                    1,
                    &decode_hex(policy),
                )
                .unwrap(),
            )
        }

        fn mapping_item<T>(mapping: Zip273IndexMapping) -> Uitem<T> {
            Uitem::Metadata(MetadataItem::Zip273IndexMapping(mapping))
        }

        /// Checks that both `try_from_items` and `decode` return `exp_error` for a UFVK with
        /// the given items.
        fn check_rejected(revision: Revision, mut items: Vec<Uitem<Fvk>>, exp_error: ParseError) {
            let constructed = Ufvk::try_from_items(revision, items.clone());

            items.sort_unstable_by(Uitem::encoding_order);
            // Construct the container directly, because `try_from_items` rejects it.
            let encoded = Ufvk { revision, items }.encode(&NetworkType::Main);
            let decoded = Ufvk::decode(&encoded).map(|(_, _, ufvk)| ufvk);

            let exp_result = Err(exp_error);
            assert_eq!(constructed, exp_result);
            assert_eq!(decoded, exp_result);
        }

        prop_compose! {
            fn arb_pq_item_and_mapping()(item in arb_zip273_fvk())(
                mapping in arb_zip273_index_mapping(item.entry_count()),
                item in Just(item),
            ) -> (Zip273Fvk, Zip273IndexMapping) {
                (item, mapping)
            }
        }

        proptest! {
            #[test]
            fn a_ufvk_with_a_pq_item_survives_its_encoding(
                network in arb_network_type(),
                (pq_item, mapping) in arb_pq_item_and_mapping(),
                orchard in prop::option::of(uniform96()),
                p2pkh in prop::option::of(uniform65()),
                omit_mapping in any::<bool>(),
                metadata in arb_metadata_items(),
            ) {
                // Only a key without a P2PKH item can omit the mapping.
                let mapping = (p2pkh.is_some() || !omit_mapping).then_some(mapping);
                let items = p2pkh
                    .map(Fvk::P2pkh)
                    .into_iter()
                    .chain(orchard.map(Fvk::Orchard))
                    .chain(Some(Fvk::Zip273(pq_item)))
                    .map(Uitem::Data)
                    .chain(metadata)
                    .chain(mapping.map(mapping_item))
                    .collect();
                let exp_ufvk = Ufvk::try_from_items(Revision::R2, items).unwrap();

                let decoded = Ufvk::decode(&exp_ufvk.encode(&network));

                prop_assert_eq!(decoded, Ok((network, Revision::R2, exp_ufvk)));
            }
        }

        #[test]
        fn a_threshold_item_has_the_encoding_of_the_zip_316_examples() {
            for policy in [
                ZIP48_POLICY,
                ZIP48_POLICY_WITH_ONE_ORIGIN,
                ZIP48_PARTIAL_POLICY,
            ] {
                let item = threshold_item(policy);
                let policy = decode_hex(policy);
                assert_eq!(item.typed_encoding()[..], {
                    let data = [&[1, 1, 1][..], &policy].concat();
                    [&[0x04, u8::try_from(data.len()).unwrap()][..], &data].concat()
                });

                let ufvk = Ufvk::try_from_items(
                    Revision::R2,
                    vec![Uitem::Data(item), mapping_item(Zip273IndexMapping::empty())],
                )
                .unwrap();
                assert_eq!(
                    Ufvk::decode(&ufvk.encode(&NetworkType::Test)),
                    Ok((NetworkType::Test, Revision::R2, ufvk))
                );
            }
        }

        #[test]
        fn an_absent_mapping_and_an_empty_mapping_decode_to_different_keys() {
            let absent =
                Ufvk::try_from_items(Revision::R2, vec![Uitem::Data(single_key_item(2))]).unwrap();
            let empty = Ufvk::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(single_key_item(2)),
                    mapping_item(Zip273IndexMapping::empty()),
                ],
            )
            .unwrap();

            let decode = |ufvk: &Ufvk| Ufvk::decode(&ufvk.encode(&NetworkType::Main)).unwrap().2;
            let (absent, empty) = (decode(&absent), decode(&empty));

            assert!(absent.metadata_items().is_empty());
            assert_eq!(
                empty.metadata_items(),
                [&MetadataItem::Zip273IndexMapping(
                    Zip273IndexMapping::empty()
                )]
            );
        }

        #[test]
        fn an_unknown_item_with_the_pq_typecode_is_interpreted_on_construction() {
            let exp_item = single_key_item(1);
            let alias = Fvk::Unknown {
                typecode: u32::from(DataTypecode::Zip273),
                data: match &exp_item {
                    Fvk::Zip273(item) => item.as_bytes().to_vec(),
                    other => panic!("{other:?} is not a post-quantum item"),
                },
            };
            let ufvk = Ufvk::try_from_items(Revision::R2, vec![Uitem::Data(alias)]).unwrap();
            assert_eq!(ufvk.items(), [exp_item]);
        }

        #[test]
        fn a_malformed_pq_item_is_rejected() {
            check_rejected(
                Revision::R2,
                vec![
                    Uitem::Data(Fvk::Orchard([1; 96])),
                    Uitem::Data(Fvk::Unknown {
                        typecode: u32::from(DataTypecode::Zip273),
                        data: vec![1, 0, 0, 7],
                    }),
                ],
                ParseError::InvalidZip273Fvk(Zip273FvkError::EntryCount(0)),
            );
        }

        #[test]
        fn a_revision_0_ufvk_with_a_pq_item_is_rejected() {
            check_rejected(
                Revision::R0,
                vec![
                    Uitem::Data(Fvk::Orchard([1; 96])),
                    Uitem::Data(single_key_item(1)),
                ],
                ParseError::NotDefinedInRevision {
                    typecode: Typecode::ZIP273,
                    revision: Revision::R0,
                },
            );
        }

        #[test]
        fn a_ufvk_with_sapling_and_pq_items_round_trips() {
            for pq_item in [single_key_item(1), threshold_item(ZIP48_POLICY)] {
                let ufvk = Ufvk::try_from_items(
                    Revision::R2,
                    vec![
                        Uitem::Data(Fvk::Sapling([1; 128])),
                        Uitem::Data(pq_item),
                        mapping_item(Zip273IndexMapping::empty()),
                    ],
                )
                .unwrap();
                let encoded = ufvk.encode(&NetworkType::Main);
                assert_eq!(
                    Ufvk::decode(&encoded),
                    Ok((NetworkType::Main, Revision::R2, ufvk))
                );
            }
        }

        #[test]
        fn an_orchard_item_is_rejected_only_beside_a_threshold_item() {
            let with_orchard = |pq_item| {
                vec![
                    Uitem::Data(Fvk::Orchard([1; 96])),
                    Uitem::Data(pq_item),
                    mapping_item(Zip273IndexMapping::empty()),
                ]
            };
            assert!(Ufvk::try_from_items(Revision::R2, with_orchard(single_key_item(1))).is_ok());
            check_rejected(
                Revision::R2,
                with_orchard(threshold_item(ZIP48_POLICY)),
                ParseError::NotPermittedBesideZip273(DataTypecode::Orchard),
            );
        }

        #[test]
        fn a_legacy_transparent_item_beside_a_pq_item_requires_a_mapping() {
            let policy = p2sh_item_payload("sh(sortedmulti(2,@0/**,@1/**,@2/**))", 3);
            for legacy in [Fvk::P2pkh([2; 65]), Fvk::P2sh(policy)] {
                let items = vec![Uitem::Data(legacy), Uitem::Data(single_key_item(1))];
                check_rejected(
                    Revision::R2,
                    items.clone(),
                    ParseError::MissingZip273IndexMapping,
                );

                let with_mapping = items
                    .into_iter()
                    .chain(Some(mapping_item(Zip273IndexMapping::empty())))
                    .collect();
                assert!(Ufvk::try_from_items(Revision::R2, with_mapping).is_ok());
            }
        }

        #[test]
        fn a_mapping_without_a_pq_item_is_rejected() {
            check_rejected(
                Revision::R2,
                vec![
                    Uitem::Data(Fvk::Orchard([1; 96])),
                    mapping_item(Zip273IndexMapping::empty()),
                ],
                ParseError::UnexpectedZip273IndexMapping,
            );
        }

        #[test]
        fn a_mapping_beyond_the_entry_count_is_rejected_for_every_script_pattern() {
            const ENTRY_COUNT: u32 = 2;

            let mapping =
                Zip273IndexMapping::from_records(&[
                    Zip273IndexRecord::from_parts(0, ENTRY_COUNT).unwrap()
                ])
                .unwrap();
            let unknown_pattern = Zip273Fvk::from_parts(
                Zip273Scheme::BONSAI,
                Zip273ScriptPattern::from_u8(0xFF),
                ENTRY_COUNT,
                &[7; 32],
            )
            .unwrap();
            for item in [single_key_item(ENTRY_COUNT), Fvk::Zip273(unknown_pattern)] {
                check_rejected(
                    Revision::R2,
                    vec![Uitem::Data(item), mapping_item(mapping.clone())],
                    ParseError::InvalidZip273IndexMapping(
                        Zip273IndexMappingError::ArrayIndexOutOfRange {
                            array_index: ENTRY_COUNT,
                            entry_count: u64::from(ENTRY_COUNT),
                        },
                    ),
                );
            }
        }

        #[test]
        fn a_mapping_with_a_partial_record_is_rejected() {
            const PARTIAL_LEN: usize = 7;
            check_rejected(
                Revision::R2,
                vec![
                    Uitem::Data(single_key_item(1)),
                    Uitem::Metadata(MetadataItem::Unknown {
                        typecode: 0xE2,
                        data: vec![0; PARTIAL_LEN],
                    }),
                ],
                ParseError::InvalidZip273IndexMapping(Zip273IndexMappingError::Length(PARTIAL_LEN)),
            );
        }

        #[test]
        fn pq_item_debug_output_is_redacted() {
            assert_eq!(format!("{:?}", single_key_item(1)), "Fvk::Zip273(\"...\")");
        }
    }

    /// A Revision 0 UFVK can hold a birthday height, because the item is not
    /// MUST-understand.
    #[test]
    fn r0_ufvk_birthday_height_roundtrip() {
        let items = vec![
            Uitem::Data(Fvk::Orchard([1; 96])),
            Uitem::Metadata(MetadataItem::BirthdayHeight(419_200)),
        ];
        let ufvk = Ufvk::try_from_items(Revision::R0, items).unwrap();
        assert_eq!(
            Ufvk::decode(&ufvk.encode(&NetworkType::Main)),
            Ok((NetworkType::Main, Revision::R0, ufvk))
        );
    }

    #[test]
    fn decode_rejects_birthday_height_of_wrong_length() {
        use crate::unified::MetadataTypecode;

        /// A data length that a valid birthday height item cannot have.
        const INVALID_BIRTHDAY_LEN: usize = 3;

        let typecode = u32::from(MetadataTypecode::BirthdayHeight);
        // Construct directly to bypass validation of the malformed birthday height.
        let ufvk = Ufvk {
            revision: Revision::R0,
            items: vec![
                Uitem::Data(Fvk::Orchard([1; 96])),
                Uitem::Metadata(MetadataItem::Unknown {
                    typecode,
                    data: vec![0; INVALID_BIRTHDAY_LEN],
                }),
            ],
        };
        assert_eq!(
            Ufvk::decode(&ufvk.encode(&NetworkType::Main)),
            Err(ParseError::InvalidMetadataLength {
                typecode,
                expected: 4,
                actual: INVALID_BIRTHDAY_LEN,
            })
        );
    }

    /// A birthday height can equal the expiry height, but cannot be greater than it.
    #[test]
    fn birthday_height_not_after_expiry_height() {
        const EXPIRY_HEIGHT: u32 = 2_000_000;

        let items = |birthday_height| {
            vec![
                Uitem::Data(Fvk::Orchard([1; 96])),
                Uitem::Metadata(MetadataItem::BirthdayHeight(birthday_height)),
                Uitem::Metadata(MetadataItem::ExpiryHeight(EXPIRY_HEIGHT)),
            ]
        };

        assert!(Ufvk::try_from_items(Revision::R2, items(EXPIRY_HEIGHT)).is_ok());

        let expected = Err(ParseError::BirthdayAfterExpiry {
            birthday_height: EXPIRY_HEIGHT + 1,
            expiry_height: EXPIRY_HEIGHT,
        });
        assert_eq!(
            Ufvk::try_from_items(Revision::R2, items(EXPIRY_HEIGHT + 1)),
            expected
        );

        // A decoder also rejects such a key.
        let invalid = Ufvk {
            revision: Revision::R2,
            items: items(EXPIRY_HEIGHT + 1),
        };
        assert_eq!(
            Ufvk::decode(&invalid.encode(&NetworkType::Main)).map(|(_, _, ufvk)| ufvk),
            expected
        );
    }
}
