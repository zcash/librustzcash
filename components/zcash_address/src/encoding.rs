use alloc::string::String;
use alloc::vec::Vec;
use core::convert::TryInto;
use core::fmt;
use core::str::FromStr;

#[cfg(feature = "std")]
use std::error::Error;

use bech32::{Bech32, Bech32m, Checksum, Hrp, primitives::decode::CheckedHrpstring};
use zcash_protocol::consensus::NetworkType;

use crate::constants::{self, mainnet, regtest, testnet};
use crate::kind::unified::Encoding;
use crate::{AddressKind, ZcashAddress, kind::*};

/// An error while attempting to parse a string as a Zcash address.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The string is an invalid encoding.
    InvalidEncoding,
    /// The string is not a Zcash address.
    NotZcash,
    /// Errors specific to unified addresses.
    Unified(unified::ParseError),
}

impl From<unified::ParseError> for ParseError {
    fn from(e: unified::ParseError) -> Self {
        match e {
            unified::ParseError::InvalidEncoding(_) => Self::InvalidEncoding,
            unified::ParseError::UnknownPrefix(_) => Self::NotZcash,
            _ => Self::Unified(e),
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::InvalidEncoding => write!(f, "Invalid encoding"),
            ParseError::NotZcash => write!(f, "Not a Zcash address"),
            ParseError::Unified(e) => e.fmt(f),
        }
    }
}

#[cfg(feature = "std")]
impl Error for ParseError {}

/// Converts the data part of a checked Bech32 or Bech32m string to bytes.
///
/// Returns `None` if the conversion leaves more than 4 bits over, or leaves bits that are
/// not zero. [ZIP 173] specifies this rule for Bech32, [ZIP 320] applies it to TEX
/// addresses, and [ZIP 316] applies it to Unified Addresses and viewing keys.
///
/// [ZIP 173]: https://zips.z.cash/zip-0173#decoding
/// [ZIP 320]: https://zips.z.cash/zip-0320#specification
/// [ZIP 316]: https://zips.z.cash/zip-0316#encoding-of-unified-addresses
pub(crate) fn data_to_bytes(parsed: &CheckedHrpstring<'_>) -> Option<Vec<u8>> {
    parsed.validate_segwit_padding().ok()?;
    Some(parsed.byte_iter().collect())
}

impl FromStr for ZcashAddress {
    type Err = ParseError;

    /// Attempts to parse the given string as a Zcash address.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Remove leading and trailing whitespace, to handle copy-paste errors.
        let s = s.trim();

        // Try decoding as a unified address
        match unified::Address::decode(s) {
            Ok((net, _revision, data)) => {
                return Ok(ZcashAddress {
                    net,
                    kind: AddressKind::Unified(data),
                });
            }
            Err(unified::ParseError::NotUnified | unified::ParseError::UnknownPrefix(_)) => {
                // allow decoding to fall through to Sapling/TEX/Transparent
            }
            Err(e) => {
                return Err(ParseError::from(e));
            }
        }

        // Try decoding as a Sapling address (Bech32)
        if let Ok(parsed) = CheckedHrpstring::new::<Bech32>(s) {
            // If we reached this point, the encoding is found to be valid Bech32.
            let net = match parsed.hrp().to_lowercase().as_str() {
                mainnet::HRP_SAPLING_PAYMENT_ADDRESS => NetworkType::Main,
                testnet::HRP_SAPLING_PAYMENT_ADDRESS => NetworkType::Test,
                regtest::HRP_SAPLING_PAYMENT_ADDRESS => NetworkType::Regtest,
                // We will not define new Bech32 address encodings.
                _ => {
                    return Err(ParseError::NotZcash);
                }
            };

            let data = data_to_bytes(&parsed).ok_or(ParseError::InvalidEncoding)?;

            return data
                .try_into()
                .map(AddressKind::Sapling)
                .map_err(|_| ParseError::InvalidEncoding)
                .map(|kind| ZcashAddress { net, kind });
        }

        // Try decoding as a TEX address (Bech32m)
        if let Ok(parsed) = CheckedHrpstring::new::<Bech32m>(s) {
            // If we reached this point, the encoding is found to be valid Bech32m.
            let net = match parsed.hrp().to_lowercase().as_str() {
                mainnet::HRP_TEX_ADDRESS => NetworkType::Main,
                testnet::HRP_TEX_ADDRESS => NetworkType::Test,
                regtest::HRP_TEX_ADDRESS => NetworkType::Regtest,
                // Not recognized as a Zcash address type
                _ => {
                    return Err(ParseError::NotZcash);
                }
            };

            let data = data_to_bytes(&parsed).ok_or(ParseError::InvalidEncoding)?;

            return data
                .try_into()
                .map(AddressKind::Tex)
                .map_err(|_| ParseError::InvalidEncoding)
                .map(|kind| ZcashAddress { net, kind });
        }

        // The rest use Base58Check.
        if let Ok(decoded) = bs58::decode(s).with_check(None).into_vec()
            && decoded.len() >= 2
        {
            let (prefix, net) = match decoded[..2].try_into().unwrap() {
                prefix @ (mainnet::B58_PUBKEY_ADDRESS_PREFIX
                | mainnet::B58_SCRIPT_ADDRESS_PREFIX
                | mainnet::B58_SPROUT_ADDRESS_PREFIX) => (prefix, NetworkType::Main),
                prefix @ (testnet::B58_PUBKEY_ADDRESS_PREFIX
                | testnet::B58_SCRIPT_ADDRESS_PREFIX
                | testnet::B58_SPROUT_ADDRESS_PREFIX) => (prefix, NetworkType::Test),
                // We will not define new Base58Check address encodings.
                _ => return Err(ParseError::NotZcash),
            };

            return match prefix {
                mainnet::B58_SPROUT_ADDRESS_PREFIX | testnet::B58_SPROUT_ADDRESS_PREFIX => {
                    decoded[2..].try_into().map(AddressKind::Sprout)
                }
                mainnet::B58_PUBKEY_ADDRESS_PREFIX | testnet::B58_PUBKEY_ADDRESS_PREFIX => {
                    decoded[2..].try_into().map(AddressKind::P2pkh)
                }
                mainnet::B58_SCRIPT_ADDRESS_PREFIX | testnet::B58_SCRIPT_ADDRESS_PREFIX => {
                    decoded[2..].try_into().map(AddressKind::P2sh)
                }
                _ => unreachable!(),
            }
            .map_err(|_| ParseError::InvalidEncoding)
            .map(|kind| ZcashAddress { kind, net });
        };

        // If it's not valid Bech32, Bech32m, or Base58Check, it's not a Zcash address.
        Err(ParseError::NotZcash)
    }
}

fn encode_bech32<Ck: Checksum>(hrp: &str, data: &[u8]) -> String {
    bech32::encode::<Ck>(Hrp::parse_unchecked(hrp), data).expect("encoding is short enough")
}

fn encode_b58(prefix: [u8; 2], data: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(2 + data.len());
    bytes.extend_from_slice(&prefix);
    bytes.extend_from_slice(data);
    bs58::encode(bytes).with_check().into_string()
}

impl fmt::Display for ZcashAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let encoded = match &self.kind {
            AddressKind::Sprout(data) => {
                encode_b58(constants::b58_sprout_address_prefix(self.net), data)
            }
            AddressKind::Sapling(data) => {
                encode_bech32::<Bech32>(constants::hrp_sapling_payment_address(self.net), data)
            }
            AddressKind::Unified(addr) => addr.encode(&self.net),
            AddressKind::P2pkh(data) => {
                encode_b58(constants::b58_pubkey_address_prefix(self.net), data)
            }
            AddressKind::P2sh(data) => {
                encode_b58(constants::b58_script_address_prefix(self.net), data)
            }
            AddressKind::Tex(data) => {
                encode_bech32::<Bech32m>(constants::hrp_tex_address(self.net), data)
            }
        };
        write!(f, "{encoded}")
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use assert_matches::assert_matches;

    use super::*;
    use crate::kind::unified;
    use zcash_protocol::consensus::NetworkType;

    fn encoding(encoded: &str, decoded: ZcashAddress) {
        assert_eq!(decoded.to_string(), encoded);
        assert_eq!(encoded.parse(), Ok(decoded));
    }

    #[test]
    fn sprout() {
        encoding(
            "zc8E5gYid86n4bo2Usdq1cpr7PpfoJGzttwBHEEgGhGkLUg7SPPVFNB2AkRFXZ7usfphup5426dt1buMmY3fkYeRrQGLa8y",
            ZcashAddress {
                net: NetworkType::Main,
                kind: AddressKind::Sprout([0; 64]),
            },
        );
        encoding(
            "ztJ1EWLKcGwF2S4NA17pAJVdco8Sdkz4AQPxt1cLTEfNuyNswJJc2BbBqYrsRZsp31xbVZwhF7c7a2L9jsF3p3ZwRWpqqyS",
            ZcashAddress {
                net: NetworkType::Test,
                kind: AddressKind::Sprout([0; 64]),
            },
        );
    }

    #[test]
    fn sapling() {
        encoding(
            "zs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpq6d8g",
            ZcashAddress {
                net: NetworkType::Main,
                kind: AddressKind::Sapling([0; 43]),
            },
        );
        encoding(
            "ztestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqfhgwqu",
            ZcashAddress {
                net: NetworkType::Test,
                kind: AddressKind::Sapling([0; 43]),
            },
        );
        encoding(
            "zregtestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqknpr3m",
            ZcashAddress {
                net: NetworkType::Regtest,
                kind: AddressKind::Sapling([0; 43]),
            },
        );
    }

    #[test]
    fn unified() {
        encoding(
            "u1qpatys4zruk99pg59gcscrt7y6akvl9vrhcfyhm9yxvxz7h87q6n8cgrzzpe9zru68uq39uhmlpp5uefxu0su5uqyqfe5zp3tycn0ecl",
            ZcashAddress {
                net: NetworkType::Main,
                kind: AddressKind::Unified(unified::Address {
                    hrp: unified::address::AddressHrp::R0,
                    items: vec![unified::Uitem::Data(unified::address::Receiver::Sapling(
                        [0; 43],
                    ))],
                }),
            },
        );
        encoding(
            "utest10c5kutapazdnf8ztl3pu43nkfsjx89fy3uuff8tsmxm6s86j37pe7uz94z5jhkl49pqe8yz75rlsaygexk6jpaxwx0esjr8wm5ut7d5s",
            ZcashAddress {
                net: NetworkType::Test,
                kind: AddressKind::Unified(unified::Address {
                    hrp: unified::address::AddressHrp::R0,
                    items: vec![unified::Uitem::Data(unified::address::Receiver::Sapling(
                        [0; 43],
                    ))],
                }),
            },
        );
        encoding(
            "uregtest15xk7vj4grjkay6mnfl93dhsflc2yeunhxwdh38rul0rq3dfhzzxgm5szjuvtqdha4t4p2q02ks0jgzrhjkrav70z9xlvq0plpcjkd5z3",
            ZcashAddress {
                net: NetworkType::Regtest,
                kind: AddressKind::Unified(unified::Address {
                    hrp: unified::address::AddressHrp::R0,
                    items: vec![unified::Uitem::Data(unified::address::Receiver::Sapling(
                        [0; 43],
                    ))],
                }),
            },
        );

        let badencoded = "uinvalid1ck5navqwcng43gvsxwrxsplc22p7uzlcag6qfa0zh09e87efq6rq8wsnv25umqjjravw70rl994n5ueuhza2fghge5gl7zrl2qp6cwmp";
        assert_eq!(
            badencoded.parse::<ZcashAddress>(),
            Err(ParseError::NotZcash)
        );
    }

    #[test]
    fn transparent() {
        encoding(
            "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs",
            ZcashAddress {
                net: NetworkType::Main,
                kind: AddressKind::P2pkh([0; 20]),
            },
        );
        encoding(
            "tm9iMLAuYMzJ6jtFLcA7rzUmfreGuKvr7Ma",
            ZcashAddress {
                net: NetworkType::Test,
                kind: AddressKind::P2pkh([0; 20]),
            },
        );
        encoding(
            "t3JZcvsuaXE6ygokL4XUiZSTrQBUoPYFnXJ",
            ZcashAddress {
                net: NetworkType::Main,
                kind: AddressKind::P2sh([0; 20]),
            },
        );
        encoding(
            "t26YoyZ1iPgiMEWL4zGUm74eVWfhyDMXzY2",
            ZcashAddress {
                net: NetworkType::Test,
                kind: AddressKind::P2sh([0; 20]),
            },
        );
    }

    #[test]
    fn tex() {
        let p2pkh_str = "t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC";
        let tex_str = "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte";

        // Transcode P2PKH to TEX
        let p2pkh_zaddr: ZcashAddress = p2pkh_str.parse().unwrap();
        assert_matches!(p2pkh_zaddr.net, NetworkType::Main);
        if let AddressKind::P2pkh(zaddr_data) = p2pkh_zaddr.kind {
            let tex_zaddr = ZcashAddress {
                net: p2pkh_zaddr.net,
                kind: AddressKind::Tex(zaddr_data),
            };

            assert_eq!(tex_zaddr.to_string(), tex_str);
        } else {
            panic!("Decoded address should have been a P2PKH address.");
        }

        // Transcode TEX to P2PKH
        let tex_zaddr: ZcashAddress = tex_str.parse().unwrap();
        assert_matches!(tex_zaddr.net, NetworkType::Main);
        if let AddressKind::Tex(zaddr_data) = tex_zaddr.kind {
            let p2pkh_zaddr = ZcashAddress {
                net: tex_zaddr.net,
                kind: AddressKind::P2pkh(zaddr_data),
            };

            assert_eq!(p2pkh_zaddr.to_string(), p2pkh_str);
        } else {
            panic!("Decoded address should have been a TEX address.");
        }
    }

    #[test]
    fn tex_testnet() {
        let p2pkh_str = "tm9ofD7kHR7AF8MsJomEzLqGcrLCBkD9gDj";
        let tex_str = "textest1qyqszqgpqyqszqgpqyqszqgpqyqszqgpfcjgfy";

        // Transcode P2PKH to TEX
        let p2pkh_zaddr: ZcashAddress = p2pkh_str.parse().unwrap();
        assert_matches!(p2pkh_zaddr.net, NetworkType::Test);
        if let AddressKind::P2pkh(zaddr_data) = p2pkh_zaddr.kind {
            let tex_zaddr = ZcashAddress {
                net: p2pkh_zaddr.net,
                kind: AddressKind::Tex(zaddr_data),
            };

            assert_eq!(tex_zaddr.to_string(), tex_str);
        } else {
            panic!("Decoded address should have been a P2PKH address.");
        }

        // Transcode TEX to P2PKH
        let tex_zaddr: ZcashAddress = tex_str.parse().unwrap();
        assert_matches!(tex_zaddr.net, NetworkType::Test);
        if let AddressKind::Tex(zaddr_data) = tex_zaddr.kind {
            let p2pkh_zaddr = ZcashAddress {
                net: tex_zaddr.net,
                kind: AddressKind::P2pkh(zaddr_data),
            };

            assert_eq!(p2pkh_zaddr.to_string(), p2pkh_str);
        } else {
            panic!("Decoded address should have been a TEX address.");
        }
    }

    #[test]
    fn whitespace() {
        assert_eq!(
            " t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs".parse(),
            Ok(ZcashAddress {
                net: NetworkType::Main,
                kind: AddressKind::P2pkh([0; 20])
            }),
        );
        assert_eq!(
            "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs ".parse(),
            Ok(ZcashAddress {
                net: NetworkType::Main,
                kind: AddressKind::P2pkh([0; 20])
            }),
        );
        assert_eq!(
            "something t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs".parse::<ZcashAddress>(),
            Err(ParseError::NotZcash),
        );
    }
}

#[cfg(test)]
mod bech32_tests {
    use alloc::{
        string::{String, ToString},
        vec::Vec,
    };

    use bech32::{
        Bech32, Bech32m, Checksum, Fe32, Fe32IterExt, Hrp, primitives::decode::CheckedHrpstring,
    };
    use zcash_protocol::consensus::NetworkType;

    use super::ParseError;
    use crate::{
        ZcashAddress,
        kind::unified::{
            self, Bech32mZip316, Encoding, Fvk, Ivk, Receiver, Revision, Ufvk, Uitem, Uivk,
        },
    };

    const SAPLING: &str =
        "zs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpq6d8g";
    const TEX: &str = "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte";

    fn mixed_case(s: &str) -> String {
        let mut out = s.to_string();
        out[..1].make_ascii_uppercase();
        out
    }

    fn with_groups<Ck: Checksum>(encoded: &str, change: impl FnOnce(&mut Vec<Fe32>)) -> String {
        let parsed = CheckedHrpstring::new::<Ck>(encoded).unwrap();
        let mut groups = parsed
            .data_part_ascii_no_checksum()
            .iter()
            .map(|&c| Fe32::from_char(c.into()).unwrap())
            .collect::<Vec<_>>();
        change(&mut groups);
        groups
            .into_iter()
            .with_checksum::<Ck>(&parsed.hrp())
            .chars()
            .collect()
    }

    fn nonzero_padding<Ck: Checksum>(encoded: &str) -> String {
        with_groups::<Ck>(encoded, |groups| {
            assert_ne!(groups.len() * 5 % 8, 0);
            let last = groups.last_mut().unwrap();
            *last = Fe32::try_from(last.to_u8() | 1).unwrap();
        })
    }

    fn excess_padding<Ck: Checksum>(encoded: &str) -> String {
        with_groups::<Ck>(encoded, |groups| {
            groups.push(Fe32::Q);
            assert!(groups.len() * 5 % 8 > 4);
        })
    }

    fn unified_strings() -> Vec<(&'static str, String)> {
        let main = NetworkType::Main;
        let address = |revision, receiver| {
            unified::Address::try_from_items(revision, vec![Uitem::Data(receiver)])
                .unwrap()
                .encode(&main)
        };
        vec![
            ("u", address(Revision::R0, Receiver::Orchard([1; 43]))),
            ("zu", address(Revision::R2, Receiver::Orchard([1; 43]))),
            ("tu", address(Revision::R2, Receiver::P2pkh([1; 20]))),
            (
                "uview",
                Ufvk::try_from_items(Revision::R0, vec![Uitem::Data(Fvk::Orchard([2; 96]))])
                    .unwrap()
                    .encode(&main),
            ),
            (
                "uvf",
                Ufvk::try_from_items(Revision::R2, vec![Uitem::Data(Fvk::Orchard([2; 96]))])
                    .unwrap()
                    .encode(&main),
            ),
            (
                "uivk",
                Uivk::try_from_items(Revision::R0, vec![Uitem::Data(Ivk::Orchard([3; 64]))])
                    .unwrap()
                    .encode(&main),
            ),
            (
                "uvi",
                Uivk::try_from_items(Revision::R2, vec![Uitem::Data(Ivk::Orchard([3; 64]))])
                    .unwrap()
                    .encode(&main),
            ),
        ]
    }

    fn decode_and_reencode_unified(hrp: &str, s: &str) -> Result<String, unified::ParseError> {
        fn go<C: Encoding>(s: &str) -> Result<String, unified::ParseError> {
            C::decode(s).map(|(net, _, container)| container.encode(&net))
        }
        match hrp {
            "u" | "zu" | "tu" => go::<unified::Address>(s),
            "uview" | "uvf" => go::<Ufvk>(s),
            _ => go::<Uivk>(s),
        }
    }

    #[test]
    fn uppercase_bech32_and_bech32m_decode_as_lowercase() {
        for s in [SAPLING, TEX] {
            let upper = s.to_ascii_uppercase();
            let decoded = upper.parse::<ZcashAddress>();
            assert_eq!(decoded, s.parse::<ZcashAddress>());
            assert_eq!(decoded.unwrap().to_string(), s);
        }

        for (hrp, s) in unified_strings() {
            let upper = s.to_ascii_uppercase();
            assert_eq!(
                decode_and_reencode_unified(hrp, &upper),
                Ok(s.clone()),
                "{hrp}"
            );
            if matches!(hrp, "u" | "zu" | "tu") {
                let decoded = upper.parse::<ZcashAddress>();
                assert_eq!(decoded, s.parse::<ZcashAddress>(), "{hrp}");
                assert_eq!(decoded.unwrap().to_string(), s, "{hrp}");
            }
        }
    }

    #[test]
    fn mixed_case_bech32_and_bech32m_are_rejected() {
        for s in [SAPLING, TEX] {
            assert_eq!(
                mixed_case(s).parse::<ZcashAddress>(),
                Err(ParseError::NotZcash)
            );
        }

        for (hrp, s) in unified_strings() {
            let mixed = mixed_case(&s);
            assert_eq!(
                decode_and_reencode_unified(hrp, &mixed),
                Err(unified::ParseError::NotUnified),
                "{hrp}"
            );
            if matches!(hrp, "u" | "zu" | "tu") {
                assert_eq!(
                    mixed.parse::<ZcashAddress>(),
                    Err(ParseError::NotZcash),
                    "{hrp}"
                );
            }
        }
    }

    #[test]
    fn uppercase_wrong_hrp_is_rejected() {
        let unknown_unified = "UINVALID1CK5NAVQWCNG43GVSXWRXSPLC22P7UZLCAG6QFA0ZH09E87EFQ6RQ8WSNV25UMQJJRAVW70RL994N5UEUHZA2FGHGE5GL7ZRL2QP6CWMP";
        assert_eq!(
            unified::Address::decode(unknown_unified),
            Err(unified::ParseError::UnknownPrefix("UINVALID".to_string()))
        );
        assert_eq!(
            unknown_unified.parse::<ZcashAddress>(),
            Err(ParseError::NotZcash)
        );
        assert_eq!(
            unified::Address::decode(&TEX.to_ascii_uppercase()),
            Err(unified::ParseError::UnknownPrefix("TEX".to_string()))
        );
    }

    #[test]
    fn canonical_and_nonzero_padding() {
        assert!(SAPLING.parse::<ZcashAddress>().is_ok());
        assert_eq!(
            nonzero_padding::<Bech32>(SAPLING).parse::<ZcashAddress>(),
            Err(ParseError::InvalidEncoding)
        );

        for (hrp, s) in unified_strings() {
            assert_eq!(decode_and_reencode_unified(hrp, &s), Ok(s.clone()), "{hrp}");
            let changed = nonzero_padding::<Bech32mZip316>(&s);
            assert!(
                matches!(
                    decode_and_reencode_unified(hrp, &changed),
                    Err(unified::ParseError::InvalidEncoding(_))
                ),
                "{hrp}"
            );
            if matches!(hrp, "u" | "zu" | "tu") {
                assert_eq!(
                    changed.parse::<ZcashAddress>(),
                    Err(ParseError::InvalidEncoding),
                    "{hrp}"
                );
            }
        }
    }

    #[test]
    fn excess_padding_and_prefix_fallthrough() {
        assert!(TEX.parse::<ZcashAddress>().is_ok());
        assert_eq!(
            excess_padding::<Bech32>(SAPLING).parse::<ZcashAddress>(),
            Err(ParseError::InvalidEncoding)
        );
        assert_eq!(
            excess_padding::<Bech32m>(TEX).parse::<ZcashAddress>(),
            Err(ParseError::InvalidEncoding)
        );
        // ZIP 320 invalid vectors: 5 zero padding bits, and 5 padding bits with a nonzero bit.
        for s in [
            "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9qsjp53u",
            "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9pdy4pvw",
        ] {
            assert_eq!(s.parse::<ZcashAddress>(), Err(ParseError::InvalidEncoding));
        }

        // A non-Zcash Bech32m string with invalid padding still returns NotZcash.
        let non_zcash = [Fe32::P]
            .into_iter()
            .with_checksum::<Bech32m>(&Hrp::parse_unchecked("other"))
            .chars()
            .collect::<String>();
        assert_eq!(non_zcash.parse::<ZcashAddress>(), Err(ParseError::NotZcash));

        let mut tested = 0;
        for (hrp, s) in unified_strings() {
            let groups = CheckedHrpstring::new::<Bech32mZip316>(&s)
                .unwrap()
                .data_part_ascii_no_checksum()
                .len();
            if groups * 5 % 8 <= 2 {
                let changed = excess_padding::<Bech32mZip316>(&s);
                assert!(
                    matches!(
                        decode_and_reencode_unified(hrp, &changed),
                        Err(unified::ParseError::InvalidEncoding(_))
                    ),
                    "{hrp}"
                );
                tested += 1;
            }
        }
        assert!(tested > 0);
    }
}
