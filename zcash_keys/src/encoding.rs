//! Encoding and decoding functions for Zcash key and address structs.
//!
//! The prefixes of these encodings are defined in [`crate::constants`] for keys, and in
//! [`zcash_address::constants`] for addresses.

use alloc::string::{String, ToString};
use bs58::{self, decode::Error as Bs58Error};
use core::fmt;

use transparent::address::TransparentAddress;
use zcash_address::constants as address_constants;
use zcash_address::unified::{self, Revision};
use zcash_protocol::consensus;

#[cfg(any(
    feature = "orchard",
    feature = "sapling",
    feature = "transparent-inputs"
))]
use crate::keys::zip273;

#[cfg(feature = "sapling")]
use {
    crate::constants::{mainnet, regtest, testnet},
    alloc::{borrow::ToOwned, vec::Vec},
    bech32::{
        Bech32, Hrp,
        primitives::decode::{CheckedHrpstring, CheckedHrpstringError, PaddingError},
    },
    corez::io::{self, Write},
    sapling::zip32::{ExtendedFullViewingKey, ExtendedSpendingKey},
    zcash_protocol::consensus::NetworkType,
};

#[cfg(feature = "sapling")]
fn bech32_encode<F>(hrp: &str, write: F) -> String
where
    F: Fn(&mut dyn Write) -> io::Result<()>,
{
    let mut data: Vec<u8> = vec![];
    write(&mut data).expect("Should be able to write to a Vec");
    bech32::encode::<Bech32>(Hrp::parse_unchecked(hrp), &data).expect("encoding is short enough")
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(feature = "sapling")]
pub enum Bech32DecodeError {
    Bech32Error(bech32::DecodeError),
    Hrp(CheckedHrpstringError),
    /// The data part has more than 4 bits of padding, or nonzero padding bits.
    Padding(PaddingError),
    ReadError,
    HrpMismatch {
        expected: String,
        actual: String,
    },
}

#[cfg(feature = "sapling")]
impl From<bech32::DecodeError> for Bech32DecodeError {
    fn from(err: bech32::DecodeError) -> Self {
        Bech32DecodeError::Bech32Error(err)
    }
}

#[cfg(feature = "sapling")]
impl From<CheckedHrpstringError> for Bech32DecodeError {
    fn from(err: CheckedHrpstringError) -> Self {
        Bech32DecodeError::Hrp(err)
    }
}

#[cfg(feature = "sapling")]
impl From<PaddingError> for Bech32DecodeError {
    fn from(err: PaddingError) -> Self {
        Bech32DecodeError::Padding(err)
    }
}

#[cfg(feature = "sapling")]
impl fmt::Display for Bech32DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self {
            Bech32DecodeError::Bech32Error(e) => write!(f, "{e}"),
            Bech32DecodeError::Hrp(e) => write!(f, "Incorrect HRP encoding: {e}"),
            Bech32DecodeError::Padding(e) => write!(f, "Invalid Bech32 padding: {e}"),
            Bech32DecodeError::ReadError => {
                write!(f, "Failed to decode key from its binary representation.")
            }
            Bech32DecodeError::HrpMismatch { expected, actual } => write!(
                f,
                "Key was encoded for a different network: expected {expected}, got {actual}."
            ),
        }
    }
}

#[cfg(all(feature = "sapling", feature = "std"))]
impl std::error::Error for Bech32DecodeError {}

#[cfg(feature = "sapling")]
fn bech32_decode<T, F>(hrp: &str, s: &str, read: F) -> Result<T, Bech32DecodeError>
where
    F: Fn(Vec<u8>) -> Option<T>,
{
    let parsed = CheckedHrpstring::new::<Bech32>(s)?;
    if !parsed.hrp().as_str().eq_ignore_ascii_case(hrp) {
        Err(Bech32DecodeError::HrpMismatch {
            expected: hrp.to_string(),
            actual: parsed.hrp().as_str().to_owned(),
        })
    } else {
        read(data_to_bytes(&parsed)?).ok_or(Bech32DecodeError::ReadError)
    }
}

/// Converts the data part of a checked Bech32 string to bytes.
///
/// Returns an error if the conversion leaves more than 4 bits over, or leaves bits that
/// are not zero, as [ZIP 173] requires.
///
/// [ZIP 173]: https://zips.z.cash/zip-0173#decoding
#[cfg(feature = "sapling")]
fn data_to_bytes(parsed: &CheckedHrpstring<'_>) -> Result<Vec<u8>, Bech32DecodeError> {
    parsed.validate_segwit_padding()?;
    Ok(parsed.byte_iter().collect())
}

#[cfg(feature = "sapling")]
fn read_exact_eof<T, F>(data: &[u8], read: F) -> Option<T>
where
    F: FnOnce(&mut &[u8]) -> io::Result<T>,
{
    let mut slice = data;
    let value = read(&mut slice).ok()?;
    slice.is_empty().then_some(value)
}

/// A trait for encoding and decoding Zcash addresses.
pub trait AddressCodec<P>
where
    Self: core::marker::Sized,
{
    type Error;

    /// Encode a Zcash address.
    ///
    /// # Arguments
    /// * `params` - The network the address is to be used on.
    fn encode(&self, params: &P) -> String;

    /// Decodes a Zcash address from its string representation.
    ///
    /// # Arguments
    /// * `params` - The network the address is to be used on.
    /// * `address` - The string representation of the address.
    fn decode(params: &P, address: &str) -> Result<Self, Self::Error>;
}

/// An error that prevents encoding a unified address or viewing key at a requested
/// [ZIP 316] revision.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnifiedEncodingError {
    /// The value has no valid encoding at `revision`. For example, Revision 0 cannot
    /// encode expiry metadata, a P2SH viewing key item, or a container whose only data
    /// items are transparent.
    NotRepresentable {
        revision: Revision,
        cause: unified::ParseError,
    },
    /// The post-quantum P2SH item of the viewing key, or the index mapping of the item, breaks a
    /// rule that applies to every revision. For example, the item holds a threshold policy for
    /// another network.
    #[cfg(any(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    InvalidZip273Item(zip273::ViewingKeyError),
}

impl fmt::Display for UnifiedEncodingError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            UnifiedEncodingError::NotRepresentable { revision, cause } => {
                write!(f, "Cannot encode at unified revision {revision:?}: {cause}")
            }
            #[cfg(any(
                feature = "orchard",
                feature = "sapling",
                feature = "transparent-inputs"
            ))]
            UnifiedEncodingError::InvalidZip273Item(e) => write!(f, "{e}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for UnifiedEncodingError {}

/// An error that prevents decoding a [ZIP 316] unified address or viewing key.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnifiedDecodingError {
    /// The string is not a valid unified container of the expected kind.
    Parse(unified::ParseError),
    /// The value is for a network other than the expected one.
    NetworkMismatch {
        expected: consensus::NetworkType,
        actual: consensus::NetworkType,
    },
    /// The data of the item with this typecode is not a valid item of its type.
    ///
    /// For a viewing key, this error also reports an index mapping that contradicts the
    /// post-quantum P2SH item, or that authorizes an address at an index where no address is
    /// permitted. The typecode is then [`unified::MetadataTypecode::Zip273IndexMapping`], also if
    /// the viewing key holds no mapping.
    InvalidItem(unified::Typecode),
}

impl fmt::Display for UnifiedDecodingError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            UnifiedDecodingError::Parse(e) => write!(f, "{e}"),
            UnifiedDecodingError::NetworkMismatch { expected, actual } => write!(
                f,
                "Unified encoding is for network {actual:?} but {expected:?} was expected"
            ),
            UnifiedDecodingError::InvalidItem(typecode) => write!(
                f,
                "Unified encoding contains invalid data for typecode {}",
                typecode.typecode_value()
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for UnifiedDecodingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UnifiedDecodingError::Parse(e) => Some(e),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum TransparentCodecError {
    UnsupportedAddressType(String),
    Base58(Bs58Error),
}

impl fmt::Display for TransparentCodecError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self {
            TransparentCodecError::UnsupportedAddressType(s) => write!(
                f,
                "Could not recognize {s} as a supported p2sh or p2pkh address."
            ),
            TransparentCodecError::Base58(e) => write!(f, "{e}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for TransparentCodecError {}

impl<P: consensus::Parameters> AddressCodec<P> for TransparentAddress {
    type Error = TransparentCodecError;

    fn encode(&self, params: &P) -> String {
        encode_transparent_address(
            &address_constants::b58_pubkey_address_prefix(params.network_type()),
            &address_constants::b58_script_address_prefix(params.network_type()),
            self,
        )
    }

    fn decode(params: &P, address: &str) -> Result<TransparentAddress, TransparentCodecError> {
        decode_transparent_address(
            &address_constants::b58_pubkey_address_prefix(params.network_type()),
            &address_constants::b58_script_address_prefix(params.network_type()),
            address,
        )
        .map_err(TransparentCodecError::Base58)
        .and_then(|opt| {
            opt.ok_or_else(|| TransparentCodecError::UnsupportedAddressType(address.to_string()))
        })
    }
}

#[cfg(feature = "sapling")]
impl<P: consensus::Parameters> AddressCodec<P> for sapling::PaymentAddress {
    type Error = Bech32DecodeError;

    fn encode(&self, params: &P) -> String {
        encode_payment_address(
            address_constants::hrp_sapling_payment_address(params.network_type()),
            self,
        )
    }

    fn decode(params: &P, address: &str) -> Result<Self, Bech32DecodeError> {
        decode_payment_address(
            address_constants::hrp_sapling_payment_address(params.network_type()),
            address,
        )
    }
}

/// Writes an [`ExtendedSpendingKey`] as a Bech32-encoded string.
///
/// # Examples
///
/// ```
/// use zcash_keys::constants::testnet::HRP_SAPLING_EXTENDED_SPENDING_KEY;
/// use zcash_protocol::constants::testnet::COIN_TYPE;
/// use zip32::AccountId;
///
/// use zcash_keys::{
///     encoding::encode_extended_spending_key,
///     keys::sapling,
/// };
///
/// let extsk = sapling::spending_key(&[0; 32][..], COIN_TYPE, AccountId::ZERO).expect("the derivation path yields a valid key");
/// let encoded = encode_extended_spending_key(HRP_SAPLING_EXTENDED_SPENDING_KEY, &extsk);
/// ```
/// [`ExtendedSpendingKey`]: sapling::zip32::ExtendedSpendingKey
#[cfg(feature = "sapling")]
pub fn encode_extended_spending_key(hrp: &str, extsk: &ExtendedSpendingKey) -> String {
    bech32_encode(hrp, |w| extsk.write(w))
}

/// Decodes an [`ExtendedSpendingKey`] from a Bech32-encoded string.
///
/// [`ExtendedSpendingKey`]: sapling::zip32::ExtendedSpendingKey
#[cfg(feature = "sapling")]
pub fn decode_extended_spending_key(
    hrp: &str,
    s: &str,
) -> Result<ExtendedSpendingKey, Bech32DecodeError> {
    bech32_decode(hrp, s, |data| {
        read_exact_eof(&data, |r| ExtendedSpendingKey::read(r))
    })
}

/// Writes an [`ExtendedFullViewingKey`] as a Bech32-encoded string.
///
/// # Examples
///
/// ```
/// use ::sapling::zip32::ExtendedFullViewingKey;
/// use zcash_keys::constants::testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY;
/// use zcash_protocol::constants::testnet::COIN_TYPE;
/// use zip32::AccountId;
/// use zcash_keys::{
///     encoding::encode_extended_full_viewing_key,
///     keys::sapling,
/// };
///
/// let extsk = sapling::spending_key(&[0; 32][..], COIN_TYPE, AccountId::ZERO).expect("the derivation path yields a valid key");
/// let extfvk = extsk.to_extended_full_viewing_key();
/// let encoded = encode_extended_full_viewing_key(HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY, &extfvk);
/// ```
/// [`ExtendedFullViewingKey`]: sapling::zip32::ExtendedFullViewingKey
#[cfg(feature = "sapling")]
pub fn encode_extended_full_viewing_key(hrp: &str, extfvk: &ExtendedFullViewingKey) -> String {
    bech32_encode(hrp, |w| extfvk.write(w))
}

/// Decodes an [`ExtendedFullViewingKey`] from a Bech32-encoded string, verifying that it matches
/// the provided human-readable prefix.
#[cfg(feature = "sapling")]
pub fn decode_extended_full_viewing_key(
    hrp: &str,
    s: &str,
) -> Result<ExtendedFullViewingKey, Bech32DecodeError> {
    bech32_decode(hrp, s, |data| {
        read_exact_eof(&data, |r| ExtendedFullViewingKey::read(r))
    })
}

/// Decodes an [`ExtendedFullViewingKey`] and the [`NetworkType`] that it is intended for use with
/// from a Bech32-encoded string.
#[cfg(feature = "sapling")]
pub fn decode_extfvk_with_network(
    s: &str,
) -> Result<(NetworkType, ExtendedFullViewingKey), Bech32DecodeError> {
    let parsed = CheckedHrpstring::new::<Bech32>(s)?;
    let network = match parsed.hrp().to_lowercase().as_str() {
        mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY => Ok(NetworkType::Main),
        testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY => Ok(NetworkType::Test),
        regtest::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY => Ok(NetworkType::Regtest),
        _ => Err(Bech32DecodeError::HrpMismatch {
            expected: format!(
                "One of {}, {}, or {}",
                mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                regtest::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
            ),
            actual: parsed.hrp().as_str().to_owned(),
        }),
    }?;
    let bytes = data_to_bytes(&parsed)?;
    let fvk = read_exact_eof(&bytes, |r| ExtendedFullViewingKey::read(r))
        .ok_or(Bech32DecodeError::ReadError)?;

    Ok((network, fvk))
}

/// Writes a [`PaymentAddress`] as a Bech32-encoded string.
///
/// # Examples
///
/// ```
/// use group::Group;
/// use sapling::{Diversifier, PaymentAddress};
/// use zcash_keys::{
///     encoding::encode_payment_address,
/// };
/// use zcash_address::constants::testnet::HRP_SAPLING_PAYMENT_ADDRESS;
///
/// let pa = PaymentAddress::from_bytes(&[
///     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x8e, 0x11,
///     0x9d, 0x72, 0x99, 0x2b, 0x56, 0x0d, 0x26, 0x50, 0xff, 0xe0, 0xbe, 0x7f, 0x35, 0x42,
///     0xfd, 0x97, 0x00, 0x3c, 0xb7, 0xcc, 0x3a, 0xbf, 0xf8, 0x1a, 0x7f, 0x90, 0x37, 0xf3,
///     0xea,
/// ])
/// .unwrap();
///
/// assert_eq!(
///     encode_payment_address(HRP_SAPLING_PAYMENT_ADDRESS, &pa),
///     "ztestsapling1qqqqqqqqqqqqqqqqqqcguyvaw2vjk4sdyeg0lc970u659lvhqq7t0np6hlup5lusxle75ss7jnk",
/// );
/// ```
/// [`PaymentAddress`]: sapling::PaymentAddress
#[cfg(feature = "sapling")]
pub fn encode_payment_address(hrp: &str, addr: &sapling::PaymentAddress) -> String {
    bech32_encode(hrp, |w| w.write_all(&addr.to_bytes()))
}

/// Writes a [`PaymentAddress`] as a Bech32-encoded string
/// using the human-readable prefix values defined in the specified
/// network parameters.
///
/// [`PaymentAddress`]: sapling::PaymentAddress
#[cfg(feature = "sapling")]
pub fn encode_payment_address_p<P: consensus::Parameters>(
    params: &P,
    addr: &sapling::PaymentAddress,
) -> String {
    encode_payment_address(
        address_constants::hrp_sapling_payment_address(params.network_type()),
        addr,
    )
}

/// Decodes a [`PaymentAddress`] from a Bech32-encoded string.
///
/// # Examples
///
/// ```
/// use group::Group;
/// use sapling::{Diversifier, PaymentAddress};
/// use zcash_keys::{
///     encoding::decode_payment_address,
/// };
/// use zcash_address::constants::testnet::HRP_SAPLING_PAYMENT_ADDRESS;
///
/// let pa = PaymentAddress::from_bytes(&[
///     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x8e, 0x11,
///     0x9d, 0x72, 0x99, 0x2b, 0x56, 0x0d, 0x26, 0x50, 0xff, 0xe0, 0xbe, 0x7f, 0x35, 0x42,
///     0xfd, 0x97, 0x00, 0x3c, 0xb7, 0xcc, 0x3a, 0xbf, 0xf8, 0x1a, 0x7f, 0x90, 0x37, 0xf3,
///     0xea,
/// ])
/// .unwrap();
///
/// assert_eq!(
///     decode_payment_address(
///         HRP_SAPLING_PAYMENT_ADDRESS,
///         "ztestsapling1qqqqqqqqqqqqqqqqqqcguyvaw2vjk4sdyeg0lc970u659lvhqq7t0np6hlup5lusxle75ss7jnk",
///     ),
///     Ok(pa),
/// );
/// ```
/// [`PaymentAddress`]: sapling::PaymentAddress
#[cfg(feature = "sapling")]
pub fn decode_payment_address(
    hrp: &str,
    s: &str,
) -> Result<sapling::PaymentAddress, Bech32DecodeError> {
    bech32_decode(hrp, s, |data| {
        if data.len() != 43 {
            return None;
        }

        let mut bytes = [0; 43];
        bytes.copy_from_slice(&data);
        sapling::PaymentAddress::from_bytes(&bytes)
    })
}

/// Writes a [`TransparentAddress`] as a Base58Check-encoded string.
///
/// # Examples
///
/// ```
/// use zcash_keys::encoding::encode_transparent_address;
/// use zcash_address::constants::testnet;
/// use transparent::address::TransparentAddress;
///
/// assert_eq!(
///     encode_transparent_address(
///         &testnet::B58_PUBKEY_ADDRESS_PREFIX,
///         &testnet::B58_SCRIPT_ADDRESS_PREFIX,
///         &TransparentAddress::PublicKeyHash([0; 20]),
///     ),
///     "tm9iMLAuYMzJ6jtFLcA7rzUmfreGuKvr7Ma",
/// );
///
/// assert_eq!(
///     encode_transparent_address(
///         &testnet::B58_PUBKEY_ADDRESS_PREFIX,
///         &testnet::B58_SCRIPT_ADDRESS_PREFIX,
///         &TransparentAddress::ScriptHash([0; 20]),
///     ),
///     "t26YoyZ1iPgiMEWL4zGUm74eVWfhyDMXzY2",
/// );
pub fn encode_transparent_address(
    pubkey_version: &[u8],
    script_version: &[u8],
    addr: &TransparentAddress,
) -> String {
    let decoded = match addr {
        TransparentAddress::PublicKeyHash(key_id) => {
            let mut decoded = vec![0; pubkey_version.len() + 20];
            decoded[..pubkey_version.len()].copy_from_slice(pubkey_version);
            decoded[pubkey_version.len()..].copy_from_slice(key_id);
            decoded
        }
        TransparentAddress::ScriptHash(script_id) => {
            let mut decoded = vec![0; script_version.len() + 20];
            decoded[..script_version.len()].copy_from_slice(script_version);
            decoded[script_version.len()..].copy_from_slice(script_id);
            decoded
        }
    };
    bs58::encode(decoded).with_check().into_string()
}

/// Writes a [`TransparentAddress`] as a Base58Check-encoded string.
/// using the human-readable prefix values defined in the specified
/// network parameters.
pub fn encode_transparent_address_p<P: consensus::Parameters>(
    params: &P,
    addr: &TransparentAddress,
) -> String {
    encode_transparent_address(
        &address_constants::b58_pubkey_address_prefix(params.network_type()),
        &address_constants::b58_script_address_prefix(params.network_type()),
        addr,
    )
}

/// Decodes a [`TransparentAddress`] from a Base58Check-encoded string.
///
/// # Examples
///
/// ```
/// use zcash_address::constants::testnet;
/// use transparent::address::TransparentAddress;
/// use zcash_keys::{
///     encoding::decode_transparent_address,
/// };
///
/// assert_eq!(
///     decode_transparent_address(
///         &testnet::B58_PUBKEY_ADDRESS_PREFIX,
///         &testnet::B58_SCRIPT_ADDRESS_PREFIX,
///         "tm9iMLAuYMzJ6jtFLcA7rzUmfreGuKvr7Ma",
///     ),
///     Ok(Some(TransparentAddress::PublicKeyHash([0; 20]))),
/// );
///
/// assert_eq!(
///     decode_transparent_address(
///         &testnet::B58_PUBKEY_ADDRESS_PREFIX,
///         &testnet::B58_SCRIPT_ADDRESS_PREFIX,
///         "t26YoyZ1iPgiMEWL4zGUm74eVWfhyDMXzY2",
///     ),
///     Ok(Some(TransparentAddress::ScriptHash([0; 20]))),
/// );
pub fn decode_transparent_address(
    pubkey_version: &[u8],
    script_version: &[u8],
    s: &str,
) -> Result<Option<TransparentAddress>, Bs58Error> {
    bs58::decode(s).with_check(None).into_vec().map(|decoded| {
        if decoded.starts_with(pubkey_version) {
            decoded[pubkey_version.len()..]
                .try_into()
                .ok()
                .map(TransparentAddress::PublicKeyHash)
        } else if decoded.starts_with(script_version) {
            decoded[script_version.len()..]
                .try_into()
                .ok()
                .map(TransparentAddress::ScriptHash)
        } else {
            None
        }
    })
}

#[cfg(test)]
#[cfg(feature = "sapling")]
mod tests_sapling {
    use alloc::string::ToString;

    use sapling::{PaymentAddress, zip32::ExtendedSpendingKey};
    use zcash_address::constants as address_constants;
    use zcash_protocol::consensus::NetworkType;

    use super::{
        Bech32DecodeError, decode_extended_full_viewing_key, decode_extended_spending_key,
        decode_extfvk_with_network, decode_payment_address, encode_extended_full_viewing_key,
        encode_extended_spending_key, encode_payment_address,
    };
    use crate::constants;

    #[test]
    fn extended_spending_key() {
        let extsk = ExtendedSpendingKey::master(&[0; 32][..])
            .expect("the derivation path yields a valid key");

        let encoded_main = "secret-extended-key-main1qqqqqqqqqqqqqq8n3zjjmvhhr854uy3qhpda3ml34haf0x388z5r7h4st4kpsf6qysqws3xh6qmha7gna72fs2n4clnc9zgyd22s658f65pex4exe56qjk5pqj9vfdq7dfdhjc2rs9jdwq0zl99uwycyrxzp86705rk687spn44e2uhm7h0hsagfvkk4n7n6nfer6u57v9cac84t7nl2zth0xpyfeg0w2p2wv2yn6jn923aaz0vdaml07l60ahapk6efchyxwysrvjs87qvlj";
        let encoded_test = "secret-extended-key-test1qqqqqqqqqqqqqq8n3zjjmvhhr854uy3qhpda3ml34haf0x388z5r7h4st4kpsf6qysqws3xh6qmha7gna72fs2n4clnc9zgyd22s658f65pex4exe56qjk5pqj9vfdq7dfdhjc2rs9jdwq0zl99uwycyrxzp86705rk687spn44e2uhm7h0hsagfvkk4n7n6nfer6u57v9cac84t7nl2zth0xpyfeg0w2p2wv2yn6jn923aaz0vdaml07l60ahapk6efchyxwysrvjsvzyw8j";

        assert_eq!(
            encode_extended_spending_key(
                constants::mainnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
                &extsk
            ),
            encoded_main
        );
        assert_eq!(
            decode_extended_spending_key(
                constants::mainnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
                encoded_main
            )
            .unwrap(),
            extsk
        );

        assert_eq!(
            encode_extended_spending_key(
                constants::testnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
                &extsk
            ),
            encoded_test
        );
        assert_eq!(
            decode_extended_spending_key(
                constants::testnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
                encoded_test
            )
            .unwrap(),
            extsk
        );
    }

    #[test]
    #[allow(deprecated)]
    fn extended_full_viewing_key() {
        let extfvk = ExtendedSpendingKey::master(&[0; 32][..])
            .expect("the derivation path yields a valid key")
            .to_extended_full_viewing_key();

        let encoded_main = "zxviews1qqqqqqqqqqqqqq8n3zjjmvhhr854uy3qhpda3ml34haf0x388z5r7h4st4kpsf6qy3zw4wc246aw9rlfyg5ndlwvne7mwdq0qe6vxl42pqmcf8pvmmd5slmjxduqa9evgej6wa3th2505xq4nggrxdm93rxk4rpdjt5nmq2vn44e2uhm7h0hsagfvkk4n7n6nfer6u57v9cac84t7nl2zth0xpyfeg0w2p2wv2yn6jn923aaz0vdaml07l60ahapk6efchyxwysrvjsxmansf";
        let encoded_test = "zxviewtestsapling1qqqqqqqqqqqqqq8n3zjjmvhhr854uy3qhpda3ml34haf0x388z5r7h4st4kpsf6qy3zw4wc246aw9rlfyg5ndlwvne7mwdq0qe6vxl42pqmcf8pvmmd5slmjxduqa9evgej6wa3th2505xq4nggrxdm93rxk4rpdjt5nmq2vn44e2uhm7h0hsagfvkk4n7n6nfer6u57v9cac84t7nl2zth0xpyfeg0w2p2wv2yn6jn923aaz0vdaml07l60ahapk6efchyxwysrvjs8evfkz";
        let encoded_regtest = "zxviewregtestsapling1qqqqqqqqqqqqqq8n3zjjmvhhr854uy3qhpda3ml34haf0x388z5r7h4st4kpsf6qy3zw4wc246aw9rlfyg5ndlwvne7mwdq0qe6vxl42pqmcf8pvmmd5slmjxduqa9evgej6wa3th2505xq4nggrxdm93rxk4rpdjt5nmq2vn44e2uhm7h0hsagfvkk4n7n6nfer6u57v9cac84t7nl2zth0xpyfeg0w2p2wv2yn6jn923aaz0vdaml07l60ahapk6efchyxwysrvjskjkzax";
        assert_eq!(
            encode_extended_full_viewing_key(
                constants::mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                &extfvk
            ),
            encoded_main
        );
        assert_eq!(
            decode_extended_full_viewing_key(
                constants::mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                encoded_main
            )
            .unwrap(),
            extfvk
        );

        assert_eq!(
            encode_extended_full_viewing_key(
                constants::testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                &extfvk
            ),
            encoded_test
        );

        assert_eq!(
            encode_extended_full_viewing_key(
                constants::regtest::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                &extfvk
            ),
            encoded_regtest
        );

        assert_eq!(
            decode_extended_full_viewing_key(
                constants::regtest::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                encoded_regtest
            )
            .unwrap(),
            extfvk
        );
    }

    #[test]
    fn payment_address() {
        let addr = PaymentAddress::from_bytes(&[
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x8e, 0x11,
            0x9d, 0x72, 0x99, 0x2b, 0x56, 0x0d, 0x26, 0x50, 0xff, 0xe0, 0xbe, 0x7f, 0x35, 0x42,
            0xfd, 0x97, 0x00, 0x3c, 0xb7, 0xcc, 0x3a, 0xbf, 0xf8, 0x1a, 0x7f, 0x90, 0x37, 0xf3,
            0xea,
        ])
        .unwrap();

        let encoded_main =
            "zs1qqqqqqqqqqqqqqqqqqcguyvaw2vjk4sdyeg0lc970u659lvhqq7t0np6hlup5lusxle75c8v35z";
        let encoded_test = "ztestsapling1qqqqqqqqqqqqqqqqqqcguyvaw2vjk4sdyeg0lc970u659lvhqq7t0np6hlup5lusxle75ss7jnk";
        let encoded_regtest = "zregtestsapling1qqqqqqqqqqqqqqqqqqcguyvaw2vjk4sdyeg0lc970u659lvhqq7t0np6hlup5lusxle7505hlz3";

        assert_eq!(
            encode_payment_address(
                address_constants::mainnet::HRP_SAPLING_PAYMENT_ADDRESS,
                &addr
            ),
            encoded_main
        );

        assert_eq!(
            decode_payment_address(
                address_constants::mainnet::HRP_SAPLING_PAYMENT_ADDRESS,
                encoded_main
            )
            .unwrap(),
            addr
        );

        assert_eq!(
            encode_payment_address(
                address_constants::testnet::HRP_SAPLING_PAYMENT_ADDRESS,
                &addr
            ),
            encoded_test
        );

        assert_eq!(
            encode_payment_address(
                address_constants::regtest::HRP_SAPLING_PAYMENT_ADDRESS,
                &addr
            ),
            encoded_regtest
        );

        assert_eq!(
            decode_payment_address(
                address_constants::testnet::HRP_SAPLING_PAYMENT_ADDRESS,
                encoded_test
            )
            .unwrap(),
            addr
        );

        assert_eq!(
            decode_payment_address(
                address_constants::regtest::HRP_SAPLING_PAYMENT_ADDRESS,
                encoded_regtest
            )
            .unwrap(),
            addr
        );
    }

    #[test]
    fn invalid_diversifier() {
        // Has a diversifier of `[1u8; 11]`.
        let encoded_main =
            "zs1qyqszqgpqyqszqgpqycguyvaw2vjk4sdyeg0lc970u659lvhqq7t0np6hlup5lusxle75ugum9p";

        assert_eq!(
            decode_payment_address(
                address_constants::mainnet::HRP_SAPLING_PAYMENT_ADDRESS,
                encoded_main,
            ),
            Err(Bech32DecodeError::ReadError)
        );
    }

    #[test]
    fn uppercase_bech32_decoding() {
        let extsk = ExtendedSpendingKey::master(&[0; 32][..])
            .expect("the derivation path yields a valid key");
        #[allow(deprecated)]
        let extfvk = extsk.to_extended_full_viewing_key();
        let addr = extsk.default_address().1;

        let sk = encode_extended_spending_key(
            constants::mainnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
            &extsk,
        );
        let fvk = encode_extended_full_viewing_key(
            constants::mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
            &extfvk,
        );
        let pa = encode_payment_address(
            address_constants::mainnet::HRP_SAPLING_PAYMENT_ADDRESS,
            &addr,
        );

        let sk_upper = sk.to_ascii_uppercase();
        let fvk_upper = fvk.to_ascii_uppercase();
        let pa_upper = pa.to_ascii_uppercase();

        let decoded_sk = decode_extended_spending_key(
            constants::mainnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
            &sk_upper,
        )
        .unwrap();
        assert_eq!(decoded_sk, extsk);
        assert_eq!(
            encode_extended_spending_key(
                constants::mainnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
                &decoded_sk,
            ),
            sk
        );

        let decoded_fvk = decode_extended_full_viewing_key(
            constants::mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
            &fvk_upper,
        )
        .unwrap();
        assert_eq!(decoded_fvk, extfvk);
        assert_eq!(
            encode_extended_full_viewing_key(
                constants::mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                &decoded_fvk,
            ),
            fvk
        );

        assert_eq!(
            decode_extfvk_with_network(&fvk_upper),
            Ok((NetworkType::Main, extfvk))
        );

        let decoded_pa = decode_payment_address(
            address_constants::mainnet::HRP_SAPLING_PAYMENT_ADDRESS,
            &pa_upper,
        )
        .unwrap();
        assert_eq!(decoded_pa, addr);
        assert_eq!(
            encode_payment_address(
                address_constants::mainnet::HRP_SAPLING_PAYMENT_ADDRESS,
                &decoded_pa,
            ),
            pa
        );

        // Mixed case is rejected.
        let mut mixed_fvk = fvk.clone();
        mixed_fvk[..1].make_ascii_uppercase();
        assert!(matches!(
            decode_extended_full_viewing_key(
                constants::mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                &mixed_fvk,
            ),
            Err(Bech32DecodeError::Hrp(_))
        ));
        assert!(matches!(
            decode_extfvk_with_network(&mixed_fvk),
            Err(Bech32DecodeError::Hrp(_))
        ));

        // Wrong HRP is rejected with the original uppercase HRP.
        assert_eq!(
            decode_extended_full_viewing_key(
                constants::testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                &fvk_upper,
            ),
            Err(Bech32DecodeError::HrpMismatch {
                expected: constants::testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY.to_string(),
                actual: constants::mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY
                    .to_ascii_uppercase(),
            })
        );
        assert!(matches!(
            decode_extfvk_with_network(&pa_upper),
            Err(Bech32DecodeError::HrpMismatch { actual, .. })
                if actual == address_constants::mainnet::HRP_SAPLING_PAYMENT_ADDRESS.to_ascii_uppercase()
        ));
    }
}

#[cfg(test)]
#[cfg(feature = "sapling")]
mod padding_tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use bech32::{
        Bech32, Hrp,
        primitives::decode::{CheckedHrpstring, PaddingError},
    };
    use sapling::zip32::ExtendedSpendingKey;
    use zcash_address::{
        constants::mainnet::HRP_SAPLING_PAYMENT_ADDRESS,
        testing::{bech32_with_excess_padding, bech32_with_nonzero_padding},
    };
    use zcash_protocol::consensus::NetworkType;

    use super::{
        Bech32DecodeError, decode_extended_full_viewing_key, decode_extended_spending_key,
        decode_extfvk_with_network, decode_payment_address, encode_extended_full_viewing_key,
        encode_extended_spending_key, encode_payment_address,
    };
    use crate::constants::mainnet::{
        HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY, HRP_SAPLING_EXTENDED_SPENDING_KEY,
    };

    fn with_trailing_byte(hrp: &str, encoded: &str) -> String {
        let parsed = CheckedHrpstring::new::<Bech32>(encoded).unwrap();
        let mut bytes: Vec<u8> = parsed.byte_iter().collect();
        bytes.push(0);
        bech32::encode::<Bech32>(Hrp::parse_unchecked(hrp), &bytes).unwrap()
    }

    #[test]
    fn sapling_padding_and_trailing_bytes() {
        let extsk = ExtendedSpendingKey::master(&[0; 32][..]).unwrap();
        #[allow(deprecated)]
        let extfvk = extsk.to_extended_full_viewing_key();
        let address = extsk.default_address().1;

        let sk = encode_extended_spending_key(HRP_SAPLING_EXTENDED_SPENDING_KEY, &extsk);
        let fvk = encode_extended_full_viewing_key(HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY, &extfvk);
        let addr = encode_payment_address(HRP_SAPLING_PAYMENT_ADDRESS, &address);

        assert_eq!(
            decode_extended_spending_key(HRP_SAPLING_EXTENDED_SPENDING_KEY, &sk),
            Ok(extsk)
        );
        assert_eq!(
            decode_extended_full_viewing_key(HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY, &fvk),
            Ok(extfvk.clone())
        );
        assert_eq!(
            decode_extfvk_with_network(&fvk),
            Ok((NetworkType::Main, extfvk))
        );
        assert_eq!(
            decode_payment_address(HRP_SAPLING_PAYMENT_ADDRESS, &addr),
            Ok(address)
        );

        // Nonzero padding bits (3 bits on 169-byte keys, 1 bit on 43-byte payment address).
        assert_eq!(
            decode_extended_spending_key(
                HRP_SAPLING_EXTENDED_SPENDING_KEY,
                &bech32_with_nonzero_padding(&sk)
            ),
            Err(Bech32DecodeError::Padding(PaddingError::NonZero))
        );
        let bad_fvk = bech32_with_nonzero_padding(&fvk);
        assert_eq!(
            decode_extended_full_viewing_key(HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY, &bad_fvk),
            Err(Bech32DecodeError::Padding(PaddingError::NonZero))
        );
        assert_eq!(
            decode_extfvk_with_network(&bad_fvk),
            Err(Bech32DecodeError::Padding(PaddingError::NonZero))
        );
        assert_eq!(
            decode_payment_address(
                HRP_SAPLING_PAYMENT_ADDRESS,
                &bech32_with_nonzero_padding(&addr)
            ),
            Err(Bech32DecodeError::Padding(PaddingError::NonZero))
        );

        // Excess padding bits (1 + 5 = 6 leftover bits on 43-byte payment address).
        assert_eq!(
            decode_payment_address(
                HRP_SAPLING_PAYMENT_ADDRESS,
                &bech32_with_excess_padding(&addr)
            ),
            Err(Bech32DecodeError::Padding(PaddingError::TooMuch))
        );

        // Trailing whole byte on 169-byte extended keys (canonically padded 170-byte payload).
        let sk_trailing = with_trailing_byte(HRP_SAPLING_EXTENDED_SPENDING_KEY, &sk);
        assert_eq!(
            decode_extended_spending_key(HRP_SAPLING_EXTENDED_SPENDING_KEY, &sk_trailing),
            Err(Bech32DecodeError::ReadError)
        );
        let fvk_trailing = with_trailing_byte(HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY, &fvk);
        assert_eq!(
            decode_extended_full_viewing_key(HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY, &fvk_trailing),
            Err(Bech32DecodeError::ReadError)
        );
        assert_eq!(
            decode_extfvk_with_network(&fvk_trailing),
            Err(Bech32DecodeError::ReadError)
        );
    }
}
