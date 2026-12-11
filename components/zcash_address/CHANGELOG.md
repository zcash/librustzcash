# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Future releases are
indicated by the `PLANNED` status in order to make it possible to correctly
represent the transitive `semver` implications of changes within the enclosing
workspace.

## [Unreleased]

## [0.15.0-pre.1] - 2026-12-10

### Changed
- Migrated to `zcash_protocol 0.12.0-pre.1`.
- `zcash_address::unified::Encoding::decode` accepts a Revision 0 Unified
  Address that holds a `Receiver::PqP2sh` and an Orchard receiver, if the address
  is otherwise valid. `Encoding::try_from_items` still returns
  `unified::ParseError::NotDefinedInRevision` for a Revision 0 Unified Address
  that holds a `Receiver::PqP2sh`. `ZcashAddress::try_from_encoded` changes in
  the same way as `Encoding::decode`, and returns each error inside
  `zcash_address::ParseError::Unified`. For a Revision 0 Unified Address that
  holds a `Receiver::PqP2sh`, `Encoding::decode` previously returned
  `unified::ParseError::NotDefinedInRevision`. It now returns:
  - `unified::ParseError::NotPermittedBesidePqP2sh` if the address also holds a
    P2PKH, P2SH or Sapling receiver;
  - `unified::ParseError::OnlyTransparent` if the address holds none of these
    receivers and no Orchard receiver.

### Fixed
- `ZcashAddress::from_str` and `zcash_address::unified::Encoding::decode` now
  accept all-uppercase Bech32 and Bech32m Sapling, TEX, and Unified (UA, UFVK,
  UIVK) encodings, treating them as their lowercase form while continuing to
  reject mixed-case strings.

## [0.15.0-pre.0] - 2026-12-09

### Added
- `zcash_address::unified`:
  - `PqScheme`, `PqP2shReceiver` and `PqP2shReceivers`
  - `DataTypecode::PqP2sh`
  - `Typecode::PQ_P2SH`
  - `Receiver::PqP2sh`
  - `Ivk::PqP2sh`
  - `ParseError::{NotPermittedBesidePqP2sh, NotPermittedInContainer}`
  - `testing::{arb_pq_scheme, arb_pq_p2sh_receiver, arb_pq_p2sh_receivers,
    arb_r2_pq_p2sh_address}` (behind the `test-dependencies` feature)

### Changed
- Migrated to `zcash_encoding 0.6.0-pre.0`, `zcash_protocol 0.12.0-pre.0`.
- MSRV is now 1.91.
- Typecode `0x04` denotes a post-quantum P2SH
  item, as specified in ZIP 273, instead of an unknown item.
  A decoded container holds a `Receiver::PqP2sh` or an `Ivk::PqP2sh` where it
  previously held an unknown item of typecode `0x04`. `Encoding::decode` and
  `Encoding::try_from_items` return an error for:
  - a Unified Address or a Unified Incoming Viewing Key that holds an item of
    this typecode and a P2PKH, P2SH or Sapling item, with
    `ParseError::NotPermittedBesidePqP2sh`;
  - a Unified Full Viewing Key that holds an item of this typecode, with
    `ParseError::NotPermittedInContainer`;
  - a Revision 0 Unified Address or a Revision 0 Unified Incoming Viewing Key
    that holds an item of this typecode, with
    `ParseError::NotDefinedInRevision`;
  - an item of this typecode whose data has an invalid length, with
    `ParseError::InvalidEncoding`.
- `zcash_address::unified::DataTypecode::is_transparent` returns `true` for
  `DataTypecode::PqP2sh`. `Encoding::encode` therefore uses the
  transparent-including (`tu`) prefix for a Revision 2 Unified Address that
  holds a `Receiver::PqP2sh`.
- `zcash_address::unified::Address::has_receiver_of_type(PoolType::Transparent)`,
  and therefore `ZcashAddress::can_receive_as` and
  `ZcashAddress::is_transparent_only`, count a `Receiver::PqP2sh`.

## [0.14.1] - 2026-12-07

### Fixed
- `zcash_address::unified::Encoding::encode` now encodes a Revision 2
  `unified::Address` that `Encoding::decode` decoded with the prefix of the
  encoding it was decoded from. Previously, a `tu` address that held no
  transparent receiver of a type this library recognizes was re-encoded with
  the `zu` prefix.
- `zcash_address::unified::Encoding::try_from_items` now constructs a Revision 2
  `unified::Address` that is encoded with the `tu` prefix if it holds a
  receiver of a type this library does not recognize. Previously, such an
  address was encoded with the `zu` prefix unless it also held a P2PKH or P2SH
  receiver.
- A Revision 2 `unified::Address` that `Encoding::decode` decodes from a `zu`
  encoding, and that holds a receiver of a type this library does not
  recognize, is not equal to the `unified::Address` that
  `Encoding::try_from_items` constructs from the same items, because the two
  are encoded with different prefixes. The same holds for a `ZcashAddress`
  that contains such an address.
- `zcash_address::unified::Encoding::try_from_items` now interprets an unknown
  data item or an unknown metadata item that holds a typecode with a defined
  meaning in the same way that `Encoding::decode` interprets the encoding of
  the item, and returns an error if the data of such an item is not valid for
  its typecode. Previously it kept such an item unchanged.
- `zcash_address::unified::Encoding::try_from_items` now returns
  `ParseError::InvalidP2shItem` for a Unified Incoming Viewing Key that holds
  an `Ivk::P2sh` item, or a Unified Full Viewing Key that holds an `Fvk::P2sh`
  item, whose data is not a valid P2SH viewing key item. Previously it
  returned a container whose encoding `Encoding::decode` rejected.

## [0.14.0] - 2026-10-21

### Added
- `ZcashAddress::is_sprout`
- `zcash_address::constants` module, containing:
  - `mainnet`, `testnet`, and `regtest` modules, which define the HRP and
    Base58Check prefix constants of the address and Unified container encodings,
    with the same names as in `zcash_protocol::constants::{mainnet, testnet, regtest}`.
  - `hrp_sapling_payment_address`, `hrp_tex_address`, `hrp_unified_address`,
    `hrp_unified_fvk`, `hrp_unified_ivk`, `hrp_unified_address_r2`,
    `hrp_unified_address_r2_ti`, `hrp_unified_fvk_r2`, `hrp_unified_ivk_r2`,
    `b58_sprout_address_prefix`, `b58_pubkey_address_prefix`, and
    `b58_script_address_prefix`, which take a `NetworkType`.
- `zcash_address::unified::DataTypecode`
- `zcash_address::unified::DataTypecode::{is_transparent, preference_order}`
- `zcash_address::unified::MetadataTypecode`
- `zcash_address::unified::MetadataTypecode::is_must_understand`
- `zcash_address::unified::Typecode::{P2PKH, P2SH, SAPLING, ORCHARD}`
- `zcash_address::unified::Typecode::{typecode_value, is_transparent_data}`
- `zcash_address::unified::MetadataItem`
- `zcash_address::unified::Uitem`
- `zcash_address::unified::Revision`
- `zcash_address::unified::Fvk::P2sh`
- `zcash_address::unified::Ivk::P2sh`
- `zcash_address::unified::P2shItemKind`
- `zcash_address::unified::P2shItemError`
- `zcash_address::unified::ParseError::{InvalidEncodedLength,
  InvalidMetadataLength, InvalidP2shItem, NoDataItems, NotDefinedInRevision,
  NotUnderstood, TransparentReceiverInR2Address}`
- `zcash_address::unified::testing::{arb_known_shielded_typecode,
  arb_metadata_items, arb_r2_shielded_address,
  arb_r2_transparent_including_address}` (behind the `test-dependencies`
  feature)
- ZIP 316 Revision 2 support:
  - Metadata item parsing and serialization (expiry height, expiry time).
  - Revision-aware encoding/decoding with distinct HRPs for R0 and R2.
  - MUST-understand metadata typecodes (0xE0-0xFC) enforced per revision.
  - R2 Unified Addresses use two HRP prefixes per updated ZIP 316:
    `zu` for shielded-only addresses and `tu` for transparent-including
    addresses. Transparent receivers are permitted in R2 `unified::Address`
    containers.
  - R2 Unified Viewing Keys allow transparent-only configurations.
  - P2SH viewing key items (BIP 388 wallet policies) are accepted in R2
    UFVKs and UIVKs, with structural validation of the policy payload.

### Changed
- MSRV is now 1.89
- Migrated to `zcash_protocol 0.11.0`.
- `zcash_address::unified::Typecode` now distinguishes data and metadata items
  via `Typecode::Data(DataTypecode)` and `Typecode::Metadata(MetadataTypecode)`.
  Its former `P2pkh`, `P2sh`, `Sapling`, `Orchard`, and `Unknown` variants are
  now the corresponding `DataTypecode` variants; the known data typecodes are
  also available as the `Typecode::{P2PKH, P2SH, SAPLING, ORCHARD}` constants.
  `Typecode::preference_order` orders every metadata typecode after every data
  typecode.
- `zcash_address::unified::testing::{arb_transparent_typecode,
  arb_shielded_typecode}` now generate `DataTypecode` values, and
  `arb_typecodes` generates a `BTreeSet<DataTypecode>`.
- `zcash_address::unified::Encoding::try_from_items` now takes a `Revision`
  parameter, and returns `ParseError::InvalidTypecodeValue` for an item whose
  typecode exceeds `zcash_encoding::MAX_COMPACT_SIZE`. It rejects the items
  that decoding the resulting container would reject:
  - At `Revision::R0`, an expiry height or expiry time metadata item, and a P2SH
    viewing key item, return `ParseError::NotDefinedInRevision`.
  - At any revision, an unknown metadata item with a MUST-understand typecode
    returns `ParseError::NotUnderstood`.
  - A container whose raw encoding plus padding is outside
    `f4jumble::VALID_LENGTH` returns `ParseError::InvalidEncodedLength`.
    Encoding such a container previously panicked.
- `zcash_address::unified::Encoding::decode` now returns a 3-tuple
  `(NetworkType, Revision, Self)`.
- `zcash_address::unified::Container::items_as_parsed` now returns
  `&[Uitem<Self::Item>]` to represent both data and metadata items.
- The `zcash_address::unified::private::SealedItem` trait no longer requires
  `TryFrom<(u32, &[u8])>`. It now has a `parse(DataTypecode, &[u8])` method
  instead, and its `typecode()` method now returns `DataTypecode`.

### Removed
- `impl TryFrom<(u32, &[u8])>` for `zcash_address::unified::Receiver`,
  `zcash_address::unified::Fvk`, and `zcash_address::unified::Ivk`. These
  types are now parsed via the `SealedItem::parse` trait method instead.

## [0.13.0] - 2026-07-09

### Changed
- Migrated to `zcash_protocol 0.10.0`.

## [0.13.0-pre.0] - 2026-06-30

### Changed
- MSRV is now 1.88
- Migrated to `zcash_protocol 0.10.0-pre.0`.

## [0.12.0] - 2026-06-02

### Changed
- Migrated to `zcash_protocol 0.9.0`.

## [0.11.0] - 2026-04-23

### Added
- `zcash_address::ZcashAddress::is_transparent_only`

### Changed
- MSRV is now 1.85.1
- Migrated to `zcash_encoding 0.4`, `zcash_protocol 0.8`.
- Migrated from the yanked `core2` crate to `corez 0.1.1`.

### Fixed
- `Debug` output for `zcash_address::unified::{Fvk, Ivk}` now
  redacts viewing key material instead of emitting raw key bytes.

### Removed

- Removed deprecated `zcash_address::Network`, use `zcash_protocol::consensus::Network` instead.

## [0.10.1] - 2025-10-18

### Fixed
- Adjusted doc features to fix builds on docs.rs after nightly Rust update.

## [0.10.0] - 2025-10-02

### Changed
- Migrated to `zcash_protocol 0.7`

## [0.9.0] - 2025-07-31
### Changed
- Migrated to `zcash_protocol 0.6`

## [0.8.0] - 2025-05-30
### Changed
- The following methods with generic parameter `T` now require `T: TryFromAddress`
  instead of `T: TryFromRawAddress`:
  - `zcash_address::ZcashAddress::convert_if_network`
  - The blanket `impl zcash_address::TryFromAddress for (NetworkType, T)`

### Removed
- `zcash_address::TryFromRawAddress` has been removed. All of its
  functions can be served by `TryFromAddress` impls, and its presence adds
  complexity and some pitfalls to the API.

## [0.6.3, 0.7.1] - 2025-05-07
### Added
- `zcash_address::Converter`
- `zcash_address::ZcashAddress::convert_with`

## [0.7.0] - 2025-02-21
### Added
- `zcash_address::unified::Item` to expose the opaque typed encoding of unified
  items.

### Changed
- Migrated to `zcash_encoding 0.3`, `zcash_protocol 0.5`.

### Deprecated
- `zcash_address::Network` (use `zcash_protocol::consensus::NetworkType` instead).

## [0.6.2] - 2024-12-13
### Fixed
- Migrated to `f4jumble 0.1.1` to fix `no-std` support.

## [0.6.1] - 2024-12-13
### Added
- `no-std` support, via a default-enabled `std` feature flag.

## [0.6.0] - 2024-10-02
### Changed
- Migrated to `zcash_protocol 0.4`.

## [0.5.0] - 2024-08-26
### Changed
- Updated `zcash_protocol` dependency to version `0.3`

## [0.4.0] - 2024-08-19
### Added
- `zcash_address::ZcashAddress::{can_receive_memo, can_receive_as, matches_receiver}`
- `zcash_address::unified::Address::{can_receive_memo, has_receiver_of_type, contains_receiver}`
- Module `zcash_address::testing` under the `test-dependencies` feature.
- Module `zcash_address::unified::address::testing` under the
  `test-dependencies` feature.

### Changed
- Updated `zcash_protocol` dependency to version `0.2`

## [0.3.2] - 2024-03-06
### Added
- `zcash_address::convert`:
  - `TryFromRawAddress::try_from_raw_tex`
  - `TryFromAddress::try_from_tex`
  - `ToAddress::from_tex`

## [0.3.1] - 2024-01-12
### Fixed
- Stubs for `zcash_address::convert` traits that are created by `rust-analyzer`
  and similar LSPs no longer reference crate-private type aliases.

## [0.3.0] - 2023-06-06
### Changed
- Bumped bs58 dependency to `0.5`.

## [0.2.1] - 2023-04-15
### Changed
- Bumped internal dependency to `bech32 0.9`.

## [0.2.0] - 2022-10-19
### Added
- `zcash_address::ConversionError`
- `zcash_address::TryFromAddress`
- `zcash_address::TryFromRawAddress`
- `zcash_address::ZcashAddress::convert_if_network`
- A `TryFrom<Typecode>` implementation for `usize`.

### Changed
- MSRV is now 1.52

### Removed
- `zcash_address::FromAddress` (use `TryFromAddress` instead).

## [0.1.0] - 2022-05-11
Initial release.
