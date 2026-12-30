//! *Parser for all defined Zcash address types.*
//!
//! This crate implements address parsing as a two-phase process, built around the opaque
//! [`ZcashAddress`] type.
//!
//! - [`ZcashAddress`] can be parsed from, and encoded to, strings.
//! - [`ZcashAddress::convert`] or [`ZcashAddress::convert_if_network`] can be used to
//!   convert a parsed address into custom types that implement the [`TryFromAddress`] trait.
//! - Custom types can be converted into a [`ZcashAddress`] via its implementation of the
//!   [`ToAddress`] trait.
//!
//! ```text
//!         s.parse()              .convert()
//!         -------->              --------->
//! Strings           ZcashAddress            Custom types
//!         <--------              <---------
//!         .encode()              ToAddress
//! ```
//!
//! # Scope
//!
//! This crate provides:
//!
//! - the type [`ZcashAddress`], which holds a Zcash address of any kind: Sprout, Sapling,
//!   transparent P2PKH, transparent P2SH, [ZIP 320] TEX, or Unified;
//! - conversion between a [`ZcashAddress`] and its string encoding;
//! - the Unified containers that [ZIP 316] specifies ([`unified`]): Unified Addresses,
//!   Unified Full Viewing Keys, and Unified Incoming Viewing Keys. A container holds each
//!   item as a typecode and bytes;
//! - the conversion traits. Another crate implements [`TryFromAddress`] to convert a
//!   [`ZcashAddress`] into the address types of the implementing crate. The [`ToAddress`]
//!   functions build a [`ZcashAddress`] from address bytes;
//! - the string-encoding prefixes for addresses and Unified containers ([`constants`]).
//!
//! The following belong in other crates:
//!
//! - the conversion from item bytes to a key or an address of a payment protocol:
//!   `zcash_keys`;
//! - the encodings of other keys, such as Sapling extended keys: `zcash_keys`;
//! - payment request URIs: `zip321`.
//!
//! Among the crates of this workspace, this crate depends on `zcash_protocol`,
//! `zcash_encoding`, and `f4jumble`. This crate depends on no payment protocol crate
//! (`zcash_transparent`, `sapling-crypto`, or `orchard`). An application can therefore
//! check and show addresses without the cryptographic dependencies of those crates.
//!
//! [ZIP 316]: https://zips.z.cash/zip-0316
//! [ZIP 320]: https://zips.z.cash/zip-0320
//!
//! # Using this crate
//!
//! ## I just need to validate Zcash addresses
//!
//! ```
//! # use zcash_address::ZcashAddress;
//! fn is_valid_zcash_address(addr_string: &str) -> bool {
//!     addr_string.parse::<ZcashAddress>().is_ok()
//! }
//! ```
//!
//! ## I want to parse Zcash addresses in a Rust wallet app that uses the `zcash_primitives` transaction builder
//!
//! Use `zcash_keys::address::Address`, which implements the traits in this crate to parse
//! address strings into protocol types that work with the transaction builder in the
//! `zcash_primitives` crate (as well as the wallet functionality in the
//! `zcash_client_backend` crate).
//!
//! ## I want to parse Unified Addresses
//!
//! See the [`unified::Address`] documentation for examples.
//!
//! While the [`unified::Address`] type does have parsing methods, you should still parse
//! your address strings with [`ZcashAddress`] and then convert; this will ensure that for
//! other Zcash address types you get a [`ConversionError::Unsupported`], which is a
//! better error for your users.
//!
//! ## I want to parse mainnet Zcash addresses in a language that supports C FFI
//!
//! As an example, you could use static functions to create the address types in the
//! target language from the parsed data.
//!
//! ```
//! use std::ffi::{CStr, c_char, c_void};
//! use std::ptr;
//!
//! use zcash_address::{ConversionError, TryFromAddress, ZcashAddress};
//! use zcash_protocol::consensus::NetworkType;
//!
//! // Functions that return a pointer to a heap-allocated address of the given kind in
//! // the target language. These should be augmented to return any relevant errors.
//! unsafe extern {
//!     fn addr_from_sapling(data: *const u8) -> *mut c_void;
//!     fn addr_from_transparent_p2pkh(data: *const u8) -> *mut c_void;
//! }
//!
//! struct ParsedAddress(*mut c_void);
//!
//! impl TryFromAddress for ParsedAddress {
//!     type Error = &'static str;
//!
//!     fn try_from_sapling(
//!         _net: NetworkType,
//!         data: [u8; 43],
//!     ) -> Result<Self, ConversionError<Self::Error>> {
//!         let parsed = unsafe { addr_from_sapling(data[..].as_ptr()) };
//!         if parsed.is_null() {
//!             Err("Reason for the failure".into())
//!         } else {
//!             Ok(Self(parsed))
//!         }
//!     }
//!
//!     fn try_from_transparent_p2pkh(
//!         _net: NetworkType,
//!         data: [u8; 20],
//!     ) -> Result<Self, ConversionError<Self::Error>> {
//!         let parsed = unsafe { addr_from_transparent_p2pkh(data[..].as_ptr()) };
//!         if parsed.is_null() {
//!             Err("Reason for the failure".into())
//!         } else {
//!             Ok(Self(parsed))
//!         }
//!     }
//! }
//!
//! pub extern "C" fn parse_zcash_address(encoded: *const c_char) -> *mut c_void {
//!     let encoded = unsafe { CStr::from_ptr(encoded) }.to_str().expect("valid");
//!
//!     let addr = match ZcashAddress::try_from_encoded(encoded) {
//!         Ok(addr) => addr,
//!         Err(e) => {
//!             // This was either an invalid address encoding, or not a Zcash address.
//!             // You should pass this error back across the FFI.
//!             return ptr::null_mut();
//!         }
//!     };
//!
//!     match addr.convert_if_network::<ParsedAddress>(NetworkType::Main) {
//!         Ok(parsed) => parsed.0,
//!         Err(e) => {
//!             // We didn't implement all of the methods of `TryFromAddress`, so if an
//!             // address with one of those kinds is parsed, it will result in an error
//!             // here that should be passed back across the FFI.
//!             ptr::null_mut()
//!         }
//!     }
//! }
//! ```

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]

#[macro_use]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use alloc::string::String;

pub mod constants;
mod convert;
mod encoding;
mod kind;

#[cfg(feature = "test-dependencies")]
pub mod test_vectors;

pub use convert::{ConversionError, Converter, ToAddress, TryFromAddress, UnsupportedAddress};
pub use encoding::ParseError;
pub use kind::unified;
use kind::unified::Receiver;

use zcash_protocol::{PoolType, consensus::NetworkType};

/// A Zcash address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ZcashAddress {
    net: NetworkType,
    kind: AddressKind,
}

/// Known kinds of Zcash addresses.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum AddressKind {
    Sprout([u8; 64]),
    Sapling([u8; 43]),
    Unified(unified::Address),
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
    Tex([u8; 20]),
}

impl ZcashAddress {
    /// Encodes this Zcash address in its canonical string representation.
    ///
    /// This provides the encoded string representation of the address as defined by the
    /// [Zcash protocol specification](https://zips.z.cash/protocol/protocol.pdf) and/or
    /// [ZIP 316](https://zips.z.cash/zip-0316). The [`Display` implementation] can also
    /// be used to produce this encoding using [`address.to_string()`].
    ///
    /// [`Display` implementation]: core::fmt::Display
    /// [`address.to_string()`]: alloc::string::ToString
    pub fn encode(&self) -> String {
        format!("{self}")
    }

    /// Attempts to parse the given string as a Zcash address.
    ///
    /// This simply calls [`s.parse()`], leveraging the [`FromStr` implementation].
    ///
    /// [`s.parse()`]: str::parse
    /// [`FromStr` implementation]: ZcashAddress#impl-FromStr
    ///
    /// # Errors
    ///
    /// - If the parser can detect that the string _must_ contain an address encoding used
    ///   by Zcash, [`ParseError::InvalidEncoding`] will be returned if any subsequent
    ///   part of that encoding is invalid.
    ///
    /// - In all other cases, [`ParseError::NotZcash`] will be returned on failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use zcash_address::ZcashAddress;
    ///
    /// let encoded = "zs1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlkngh9slya";
    /// let addr = ZcashAddress::try_from_encoded(&encoded);
    /// assert_eq!(encoded.parse(), addr);
    /// ```
    pub fn try_from_encoded(s: &str) -> Result<Self, ParseError> {
        s.parse()
    }

    /// Converts this address into another type.
    ///
    /// `convert` can convert into any type that implements the [`TryFromAddress`] trait.
    /// This enables `ZcashAddress` to be used as a common parsing and serialization
    /// interface for Zcash addresses, while delegating operations on those addresses
    /// (such as constructing transactions) to downstream crates.
    ///
    /// If you want to get the encoded string for this address, use the [`encode`]
    /// method or the [`Display` implementation] via [`address.to_string()`] instead.
    ///
    /// [`encode`]: Self::encode
    /// [`Display` implementation]: core::fmt::Display
    /// [`address.to_string()`]: alloc::string::ToString
    pub fn convert<T: TryFromAddress>(self) -> Result<T, ConversionError<T::Error>> {
        match self.kind {
            AddressKind::Sprout(data) => T::try_from_sprout(self.net, data),
            AddressKind::Sapling(data) => T::try_from_sapling(self.net, data),
            AddressKind::Unified(data) => T::try_from_unified(self.net, data),
            AddressKind::P2pkh(data) => T::try_from_transparent_p2pkh(self.net, data),
            AddressKind::P2sh(data) => T::try_from_transparent_p2sh(self.net, data),
            AddressKind::Tex(data) => T::try_from_tex(self.net, data),
        }
    }

    /// Converts this address into another type, if it matches the expected network.
    ///
    /// `convert_if_network` can convert into any type that implements the [`TryFromAddress`]
    /// trait. This enables `ZcashAddress` to be used as a common parsing and serialization
    /// interface for Zcash addresses, while delegating operations on those addresses (such as
    /// constructing transactions) to downstream crates.
    ///
    /// If you want to get the encoded string for this address, use the [`encode`]
    /// method or the [`Display` implementation] via [`address.to_string()`] instead.
    ///
    /// [`encode`]: Self::encode
    /// [`Display` implementation]: core::fmt::Display
    /// [`address.to_string()`]: alloc::string::ToString
    pub fn convert_if_network<T: TryFromAddress>(
        self,
        net: NetworkType,
    ) -> Result<T, ConversionError<T::Error>> {
        if !self.is_on_network(net) {
            return Err(ConversionError::IncorrectNetwork {
                expected: net,
                actual: self.net,
            });
        }

        match self.kind {
            AddressKind::Sprout(data) => T::try_from_sprout(net, data),
            AddressKind::Sapling(data) => T::try_from_sapling(net, data),
            AddressKind::Unified(data) => T::try_from_unified(net, data),
            AddressKind::P2pkh(data) => T::try_from_transparent_p2pkh(net, data),
            AddressKind::P2sh(data) => T::try_from_transparent_p2sh(net, data),
            AddressKind::Tex(data) => T::try_from_tex(net, data),
        }
    }

    /// Returns whether this address is an address of the network `net`.
    ///
    /// The Sprout and transparent address encodings use the same prefixes on Testnet and on
    /// Regtest. An address of one of those kinds whose encoding is a Testnet encoding is
    /// therefore also an address of Regtest.
    fn is_on_network(&self, net: NetworkType) -> bool {
        let network_matches = self.net == net;
        match self.kind {
            AddressKind::Sprout(_) | AddressKind::P2pkh(_) | AddressKind::P2sh(_) => {
                network_matches || (self.net == NetworkType::Test && net == NetworkType::Regtest)
            }
            AddressKind::Sapling(_) | AddressKind::Unified(_) | AddressKind::Tex(_) => {
                network_matches
            }
        }
    }

    /// Converts this address into another type using the specified converter.
    ///
    /// `convert` can convert into any type `T` for which an implementation of the [`Converter<T>`]
    /// trait exists. This enables conversion of [`ZcashAddress`] values into other types to rely
    /// on additional context.
    pub fn convert_with<T, C: Converter<T>>(
        self,
        converter: C,
    ) -> Result<T, ConversionError<C::Error>> {
        match self.kind {
            AddressKind::Sprout(data) => converter.convert_sprout(self.net, data),
            AddressKind::Sapling(data) => converter.convert_sapling(self.net, data),
            AddressKind::Unified(data) => converter.convert_unified(self.net, data),
            AddressKind::P2pkh(data) => converter.convert_transparent_p2pkh(self.net, data),
            AddressKind::P2sh(data) => converter.convert_transparent_p2sh(self.net, data),
            AddressKind::Tex(data) => converter.convert_tex(self.net, data),
        }
    }

    /// Returns whether this address can receive value in the given pool.
    ///
    /// A Sprout address can receive value in no pool. A Sapling address can receive value in
    /// [`PoolType::SAPLING`]. A P2PKH, P2SH or TEX address can receive value in
    /// [`PoolType::LEGACY_TRANSPARENT`]. A unified address can receive value in a pool if one of
    /// its receivers can receive value in that pool; [`unified::Address::has_receiver_of_type`]
    /// lists the pools of each receiver.
    pub fn can_receive_as(&self, pool_type: PoolType) -> bool {
        use AddressKind::*;
        match &self.kind {
            Sprout(_) => false,
            Sapling(_) => pool_type == PoolType::SAPLING,
            Unified(addr) => addr.has_receiver_of_type(pool_type),
            P2pkh(_) | P2sh(_) | Tex(_) => pool_type == PoolType::LEGACY_TRANSPARENT,
        }
    }

    /// Returns whether this address can receive a memo.
    pub fn can_receive_memo(&self) -> bool {
        use AddressKind::*;
        match &self.kind {
            Sprout(_) | Sapling(_) => true,
            Unified(addr) => addr.can_receive_memo(),
            P2pkh(_) | P2sh(_) | Tex(_) => false,
        }
    }

    /// Returns whether the only recognized receivers of this address are transparent protocol
    /// receivers.
    ///
    /// The result is `true` if and only if [`Self::can_receive_as`] returns `true` for
    /// [`PoolType::LEGACY_TRANSPARENT`] or [`PoolType::ZIP273_TRANSPARENT`], and `false` for every
    /// shielded pool. A unified address that holds unknown receivers can therefore be
    /// transparent-only.
    pub fn is_transparent_only(&self) -> bool {
        let can_receive_transparent = self.can_receive_as(PoolType::LEGACY_TRANSPARENT)
            || self.can_receive_as(PoolType::ZIP273_TRANSPARENT);
        let can_receive_shielded = self.can_receive_as(PoolType::SAPLING)
            || self.can_receive_as(PoolType::ORCHARD)
            || self.can_receive_as(PoolType::IRONWOOD);
        can_receive_transparent && !can_receive_shielded
    }

    /// Returns whether this address is a Sprout address.
    pub fn is_sprout(&self) -> bool {
        matches!(self.kind, AddressKind::Sprout(_))
    }

    /// Returns whether or not this address contains or corresponds to the given unified address
    /// receiver.
    ///
    /// This method does not compare the network of the address. To check an address that
    /// another party supplied, use [`Self::matches_receiver_on`].
    pub fn matches_receiver(&self, receiver: &Receiver) -> bool {
        match (&self.kind, receiver) {
            (AddressKind::Unified(ua), r) => ua.contains_receiver(r),
            (AddressKind::Sapling(d), Receiver::Sapling(r)) => r == d,
            (AddressKind::P2pkh(d), Receiver::P2pkh(r)) => r == d,
            (AddressKind::Tex(d), Receiver::P2pkh(r)) => r == d,
            (AddressKind::P2sh(d), Receiver::P2sh(r)) => r == d,
            _ => false,
        }
    }

    /// Returns whether this address is an address of a given network that holds a given
    /// receiver.
    ///
    /// - Preconditions: None.
    /// - Inputs: `net` is the network that the address must belong to. `receiver` is the
    ///   receiver that the address must hold.
    /// - Outputs: `true` if this address is an address of `net`, and the address either is
    ///   `receiver` or is a Unified Address that contains `receiver`. `false` otherwise.
    ///   - The Sprout and transparent address encodings use the same prefixes on Testnet
    ///     and on Regtest, so an address of those kinds with a Testnet encoding is also an
    ///     address of Regtest.
    ///   - A TEX address is the P2PKH receiver with the same public key hash.
    /// - Side effects: None.
    pub fn matches_receiver_on(&self, net: NetworkType, receiver: &Receiver) -> bool {
        self.is_on_network(net) && self.matches_receiver(receiver)
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use alloc::{string::String, vec::Vec};
    use core::convert::TryInto;

    use bech32::{Bech32, Checksum, Fe32, Fe32IterExt, primitives::decode::CheckedHrpstring};
    use proptest::{array::uniform20, collection::vec, prelude::any, prop_compose, prop_oneof};

    use crate::{AddressKind, ZcashAddress, unified::address::testing::arb_unified_address};
    use zcash_protocol::consensus::NetworkType;

    /// Applies `change` to the 5-bit groups of the data part of `encoded`, and encodes the
    /// result with a valid checksum.
    fn with_groups<Ck>(encoded: &str, change: impl FnOnce(&mut Vec<Fe32>)) -> String
    where
        Ck: Checksum,
    {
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

    /// Returns `encoded` with a nonzero padding bit and a valid checksum.
    pub(crate) fn nonzero_padding<Ck>(encoded: &str) -> String
    where
        Ck: Checksum,
    {
        with_groups::<Ck>(encoded, |groups| {
            assert_ne!(groups.len() * 5 % 8, 0);
            let last = groups.last_mut().unwrap();
            *last = Fe32::try_from(last.to_u8() | 1).unwrap();
        })
    }

    /// Returns `encoded` with more than 4 padding bits and a valid checksum.
    pub(crate) fn excess_padding<Ck>(encoded: &str) -> String
    where
        Ck: Checksum,
    {
        with_groups::<Ck>(encoded, |groups| {
            groups.push(Fe32::Q);
            assert!(groups.len() * 5 % 8 > 4);
        })
    }

    /// Returns the Bech32 string `encoded` with a nonzero padding bit and a valid checksum.
    ///
    /// # Panics
    ///
    /// Panics if `encoded` is not a valid Bech32 string, or if its data part has no padding.
    pub fn bech32_with_nonzero_padding(encoded: &str) -> String {
        nonzero_padding::<Bech32>(encoded)
    }

    /// Returns the Bech32 string `encoded` with one more 5-bit group, so that it has more than 4
    /// padding bits, and a valid checksum.
    ///
    /// # Panics
    ///
    /// Panics if `encoded` is not a valid Bech32 string, or if one more group does not give more
    /// than 4 padding bits.
    pub fn bech32_with_excess_padding(encoded: &str) -> String {
        excess_padding::<Bech32>(encoded)
    }

    prop_compose! {
        fn arb_sprout_addr_kind()(
            r_bytes in vec(any::<u8>(), 64)
        ) -> AddressKind {
            AddressKind::Sprout(r_bytes.try_into().unwrap())
        }
    }

    prop_compose! {
        fn arb_sapling_addr_kind()(
            r_bytes in vec(any::<u8>(), 43)
        ) -> AddressKind {
            AddressKind::Sapling(r_bytes.try_into().unwrap())
        }
    }

    prop_compose! {
        fn arb_p2pkh_addr_kind()(
            r_bytes in uniform20(any::<u8>())
        ) -> AddressKind {
            AddressKind::P2pkh(r_bytes)
        }
    }

    prop_compose! {
        fn arb_p2sh_addr_kind()(
            r_bytes in uniform20(any::<u8>())
        ) -> AddressKind {
            AddressKind::P2sh(r_bytes)
        }
    }

    prop_compose! {
        fn arb_unified_addr_kind()(
            uaddr in arb_unified_address()
        ) -> AddressKind {
            AddressKind::Unified(uaddr)
        }
    }

    prop_compose! {
        fn arb_tex_addr_kind()(
            r_bytes in uniform20(any::<u8>())
        ) -> AddressKind {
            AddressKind::Tex(r_bytes)
        }
    }

    prop_compose! {
        /// Create an arbitrary, structurally-valid `ZcashAddress` value.
        ///
        /// Note that the data contained in the generated address does _not_ necessarily correspond
        /// to a valid address according to the Zcash protocol; binary data in the resulting value
        /// is entirely random.
        pub fn arb_address(net: NetworkType)(
            kind in prop_oneof!(
                arb_sprout_addr_kind(),
                arb_sapling_addr_kind(),
                arb_p2pkh_addr_kind(),
                arb_p2sh_addr_kind(),
                arb_unified_addr_kind(),
                arb_tex_addr_kind()
            )
        ) -> ZcashAddress {
            ZcashAddress { net, kind }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use proptest::{
        array::uniform20,
        collection::{btree_set, vec},
        prelude::*,
        sample::select,
    };
    use zcash_protocol::{
        PoolType, ShieldedPool, TransparentPool,
        consensus::{NetworkType, testing::arb_network_type},
        testing::arb_pool_type,
    };

    use crate::{
        AddressKind, ToAddress, ZcashAddress,
        kind::unified::{
            DataTypecode,
            address::{
                Address as UnifiedAddress, AddressHrp,
                testing::{arb_unified_address_for_typecodes, arb_unknown_typecode},
            },
        },
        unified::{Receiver, Uitem},
    };

    /// The length of a raw Sprout payment address.
    const SPROUT_ADDRESS_BYTES: usize = 64;

    /// The length of a raw Sapling payment address.
    const SAPLING_ADDRESS_BYTES: usize = 43;

    /// The length of a raw Orchard receiver.
    const ORCHARD_RECEIVER_BYTES: usize = 43;

    /// The number of receiver kinds that a generated unified address can hold: the five
    /// known kinds, and one unknown kind.
    const MAX_RECEIVER_KINDS: usize = 6;

    /// Returns whether `net` uses the transparent encodings of `address_net`: Testnet and
    /// Regtest share them.
    fn shares_transparent_encoding(address_net: NetworkType, net: NetworkType) -> bool {
        let is_test = |n| matches!(n, NetworkType::Test | NetworkType::Regtest);
        address_net == net || (is_test(address_net) && is_test(net))
    }

    /// Returns the kinds of receiver that can receive value in `pool`.
    fn receiver_kinds_of_pool(pool: PoolType) -> &'static [DataTypecode] {
        match pool {
            PoolType::Transparent(TransparentPool::Legacy) => {
                &[DataTypecode::P2pkh, DataTypecode::P2sh]
            }
            PoolType::Transparent(TransparentPool::Zip273) => &[DataTypecode::Zip273],
            PoolType::Shielded(ShieldedPool::Sapling) => &[DataTypecode::Sapling],
            PoolType::Shielded(ShieldedPool::Orchard | ShieldedPool::Ironwood) => {
                &[DataTypecode::Orchard]
            }
        }
    }

    /// Returns the kind of each receiver that `address` holds.
    fn receiver_kinds_of_address(address: &ZcashAddress) -> Vec<DataTypecode> {
        match &address.kind {
            AddressKind::Sprout(_) => vec![],
            AddressKind::Sapling(_) => vec![DataTypecode::Sapling],
            AddressKind::P2pkh(_) | AddressKind::Tex(_) => vec![DataTypecode::P2pkh],
            AddressKind::P2sh(_) => vec![DataTypecode::P2sh],
            AddressKind::Unified(ua) => ua
                .items
                .iter()
                .filter_map(|item| match item {
                    Uitem::Data(Receiver::P2pkh(_)) => Some(DataTypecode::P2pkh),
                    Uitem::Data(Receiver::P2sh(_)) => Some(DataTypecode::P2sh),
                    Uitem::Data(Receiver::Sapling(_)) => Some(DataTypecode::Sapling),
                    Uitem::Data(Receiver::Orchard(_)) => Some(DataTypecode::Orchard),
                    Uitem::Data(Receiver::Zip273(_)) => Some(DataTypecode::Zip273),
                    Uitem::Data(Receiver::Unknown { typecode, .. }) => {
                        Some(DataTypecode::Unknown(*typecode))
                    }
                    Uitem::Metadata(_) => None,
                })
                .collect(),
        }
    }

    /// A strategy for an address of any kind. A unified address holds receivers of an
    /// arbitrary set of kinds, which can include a post-quantum P2SH receiver; the set need
    /// not satisfy the rules that ZIP 316 sets for the receivers of a unified address.
    fn arb_address_with_any_receivers() -> impl Strategy<Value = ZcashAddress> {
        let arb_typecode = prop_oneof![
            4 => select(vec![
                DataTypecode::P2pkh,
                DataTypecode::P2sh,
                DataTypecode::Sapling,
                DataTypecode::Orchard,
                DataTypecode::Zip273,
            ]),
            1 => arb_unknown_typecode(),
        ];
        let arb_unified = btree_set(arb_typecode, 0..=MAX_RECEIVER_KINDS)
            .prop_flat_map(arb_unified_address_for_typecodes)
            .prop_map(|items| {
                AddressKind::Unified(UnifiedAddress {
                    hrp: AddressHrp::R2TransparentIncluding,
                    items,
                })
            });
        // Unified addresses get half of the weight, because they hold the receivers whose
        // pools differ from the address kind.
        let arb_kind = prop_oneof![
            1 => vec(any::<u8>(), SPROUT_ADDRESS_BYTES)
                .prop_map(|data| AddressKind::Sprout(data.try_into().unwrap())),
            1 => vec(any::<u8>(), SAPLING_ADDRESS_BYTES)
                .prop_map(|data| AddressKind::Sapling(data.try_into().unwrap())),
            1 => uniform20(any::<u8>()).prop_map(AddressKind::P2pkh),
            1 => uniform20(any::<u8>()).prop_map(AddressKind::P2sh),
            1 => uniform20(any::<u8>()).prop_map(AddressKind::Tex),
            5 => arb_unified,
        ];
        (arb_network_type(), arb_kind).prop_map(|(net, kind)| ZcashAddress { net, kind })
    }

    proptest! {
        #[test]
        fn an_address_can_receive_in_a_pool_iff_it_holds_a_receiver_for_the_pool(
            address in arb_address_with_any_receivers(),
            pool in arb_pool_type(),
        ) {
            let can_receive = address.can_receive_as(pool);

            let held = receiver_kinds_of_address(&address);
            let exp_can_receive = receiver_kinds_of_pool(pool)
                .iter()
                .any(|kind| held.contains(kind));
            prop_assert_eq!(can_receive, exp_can_receive);
        }

        #[test]
        fn an_address_is_transparent_only_iff_it_holds_only_transparent_known_receivers(
            address in arb_address_with_any_receivers(),
        ) {
            let transparent_only = address.is_transparent_only();

            let held = receiver_kinds_of_address(&address);
            let holds_transparent = held.iter().any(|kind| {
                matches!(kind, DataTypecode::P2pkh | DataTypecode::P2sh | DataTypecode::Zip273)
            });
            let holds_shielded = held
                .iter()
                .any(|kind| matches!(kind, DataTypecode::Sapling | DataTypecode::Orchard));
            let exp_transparent_only = holds_transparent && !holds_shielded;
            prop_assert_eq!(transparent_only, exp_transparent_only);
        }

        #[test]
        fn an_address_with_an_orchard_receiver_can_receive_ironwood_value(
            net in arb_network_type(),
            raw in vec(any::<u8>(), ORCHARD_RECEIVER_BYTES),
        ) {
            let receiver = Receiver::Orchard(raw.try_into().unwrap());
            let address = ZcashAddress {
                net,
                kind: AddressKind::Unified(UnifiedAddress {
                    hrp: AddressHrp::R2ShieldedOnly,
                    items: vec![Uitem::Data(receiver)],
                }),
            };

            let can_receive_ironwood = address.can_receive_as(PoolType::IRONWOOD);

            prop_assert!(can_receive_ironwood);
        }
    }

    proptest! {
        #[test]
        fn a_transparent_address_matches_its_receiver_on_the_networks_of_its_encoding(
            address_net in arb_network_type(),
            net in arb_network_type(),
            key_hash in uniform20(any::<u8>()),
        ) {
            let address = ZcashAddress::from_transparent_p2pkh(address_net, key_hash);

            let matches = address.matches_receiver_on(net, &Receiver::P2pkh(key_hash));

            let exp_matches = shares_transparent_encoding(address_net, net);
            prop_assert_eq!(matches, exp_matches);
        }

        #[test]
        fn a_sapling_address_matches_its_receiver_only_on_its_own_network(
            address_net in arb_network_type(),
            net in arb_network_type(),
            raw in vec(any::<u8>(), SAPLING_ADDRESS_BYTES),
        ) {
            let raw: [u8; SAPLING_ADDRESS_BYTES] = raw.try_into().unwrap();
            let address = ZcashAddress::from_sapling(address_net, raw);

            let matches = address.matches_receiver_on(net, &Receiver::Sapling(raw));

            let exp_matches = net == address_net;
            prop_assert_eq!(matches, exp_matches);
        }
    }
}
