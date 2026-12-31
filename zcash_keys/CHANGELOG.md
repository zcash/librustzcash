All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Future releases are
indicated by the `PLANNED` status in order to make it possible to correctly
represent the transitive `semver` implications of changes within the enclosing
workspace.

## [Unreleased]

## [0.19.0-pre.0] - 2026-12-31

### Added
- `zcash_keys::address::UnifiedAddress::prune_to_request`
- `zcash_keys::encoding::UnifiedEncodingError::InvalidZip273Item`
- `zcash_keys::keys`:
  - `BirthdayHeightError`
  - `IncomingViewingKeyError`
  - `ReceiverRequirementError::NoUnifiedAddresses`
  - `UnifiedFullViewingKey::{birthday_height, with_birthday_height,
    default_address_at_height, from_zip273, with_zip273, has_zip273, zip273,
    zip273_index_mapping, zip273_receiver_set}`
  - `UnifiedIncomingViewingKey::{birthday_height, with_birthday_height,
    address_in_epoch, default_address_at_height, zip273_index_mapping,
    zip273_receiver_at, zip273_receiver_set}`
- `zcash_keys::keys::transparent::zip48::FullViewingKey::participant_index`
- `zcash_keys::keys::zip273`:
  - `FullViewingKey`, `ReceiverSet`, `ReceiverConflict` and `ViewingKeyError`
  - `testing::arb_receiver_set` (under the `test-dependencies` feature)
- `zcash_keys::keys::zip273::zip48`:
  - `BatchExport`, `PolicyExport`, `ExportError` and `PolicyMismatch`
  - `PolicyId`
  - `WalletPolicy::{network, identifier, address_indices, export_range}`
  - `PolicyError::{DuplicateCosigner, ConflictingKey}`
  - `OwnKeyError::WrongPolicyNetwork`

### Changed
- Migrated to `zcash_protocol 0.13.0-pre.0`, `zcash_address 0.16.0-pre.0`,
  `sapling-crypto 0.10.1`.
- MSRV is now 1.92.
- The module `zcash_keys::keys::transparent::pq` has moved to
  `zcash_keys::keys::zip273`. The items that concern ZIP 273 receivers are renamed:
  - in `zcash_keys::keys::zip273`:
    - `PqKeyTree` -> `KeyTree`
    - `PqKeyOrigin` -> `KeyOrigin`
    - `PqKeyPathError` -> `KeyPathError`
    - `PqDerivationError` -> `DerivationError`
    - `PqSignError` -> `SignError`
    - `SeedPqSigner` -> `SeedSigner`
    - `pq_receiver` -> `public_key_receiver`
    - `zip48::PqWalletPolicy` -> `zip48::WalletPolicy`
    - `zip48::testing::arb_pq_wallet_policy` ->
      `zip48::testing::arb_wallet_policy`
  - in `zcash_keys::address`:
    - `Receiver::PqP2sh` -> `Receiver::Zip273`
    - `TransparentReceiver::PqP2sh` -> `TransparentReceiver::Zip273`
    - `TransparentReceiver::pq_p2sh` -> `TransparentReceiver::zip273`
    - `UnifiedAddress::{from_pq_p2sh_receiver, has_pq_p2sh, pq_p2sh}` ->
      `UnifiedAddress::{from_zip273_receiver, has_zip273, zip273}`
  - in `zcash_keys::keys`:
    - `UnifiedIncomingViewingKey::{with_pq_p2sh_receivers, has_pq_p2sh, pq_p2sh}`
      -> `UnifiedIncomingViewingKey::{with_zip273_receivers, has_zip273, zip273}`
    - `ReceiverRequirements::{PQ_P2SH_ONLY, with_pq_p2sh, pq_p2sh}` ->
      `ReceiverRequirements::{ZIP273_ONLY, with_zip273, zip273}`
    - `UnifiedAddressRequest::PQ_P2SH_ONLY` -> `UnifiedAddressRequest::ZIP273_ONLY`
    - `AddressGenerationError::PqP2shIndexOutOfRange` ->
      `AddressGenerationError::Zip273IndexNotAuthorized`, which also reports an
      index that the index mapping of the key does not define
    - `ReceiverRequirementError::IncompatibleWithPqP2sh` ->
      `ReceiverRequirementError::IncompatibleWithZip273`
- `zcash_keys::keys`:
  - `UnifiedAddressRequest::AllAvailableKeys` now takes a
    `zcash_protocol::zip315::Epoch`. Use `zcash_protocol::zip315::Parameters::epoch`
    to get the epoch at a block height, or pass `Epoch::Zip252` to keep the previous
    behavior.
    - In the epoch `Epoch::Zip219`, the request omits the Sapling receiver of a key
      that can derive an Orchard receiver.
    - In the epoch `Epoch::Zip205`, the request returns an error.
      `zcash_protocol::zip315::Parameters::epoch` returns this epoch for a height
      from Sapling activation to NU5. Use `default_address_at_height` to get the
      default address at such a height.
  - `UnifiedIncomingViewingKey::to_receiver_requirements` now takes an `Epoch`
    argument, and applies the same rules.
- `zcash_keys::keys::UnifiedFullViewingKey`:
  - `to_unified_incoming_viewing_key` now returns
    `Result<UnifiedIncomingViewingKey, IncomingViewingKeyError>`. The derived key
    holds the birthday height of the full viewing key, and the receivers of its
    post-quantum P2SH item (typecode `0x04`). The error is
    `IncomingViewingKeyError::UnsupportedItem` for an item with a scheme or script
    pattern that this crate does not support. The method previously returned an
    incoming viewing key without the item.
  - `address`, `find_address` and `default_address` return addresses with the
    post-quantum P2SH receivers of such a key, and
    `AddressGenerationError::ReceiverTypeNotSupported` for an item that this crate
    does not support.
  - `subsumes_ufvk` and `is_equivalent_to` compare the keys and the authorized
    addresses of post-quantum P2SH items.
- `zcash_keys::keys::{UnifiedFullViewingKey, UnifiedIncomingViewingKey}::decode`:
  - A metadata item with typecode `0xC0` is the birthday height of the key instead
    of unknown metadata.
  - A key with an index mapping for post-quantum P2SH receivers (typecode `0xE2`) is
    accepted. Read the mapping with `zip273_index_mapping`. The absence of a mapping
    authorizes an address for every receiver.
  - A Revision 0 key that holds an item of typecode `0x04` is rejected.
- `zcash_keys::keys::UnifiedFullViewingKey::{decode, parse}` return an error for a
  Revision 2 key whose item of typecode `0x04` is structurally invalid or holds an
  invalid ZIP 48 policy, and for a key that authorizes a post-quantum address at a
  diversifier index other than 0.
- `zcash_keys::keys::UnifiedIncomingViewingKey`:
  - `with_zip273_receivers` (previously `with_pq_p2sh_receivers`) takes an
    `Option<Zip273IndexMapping>` as its second argument. Pass `None` to keep the
    previous behavior. If the receivers come from another viewing key, pass the
    `zip273_index_mapping` of that key, because `None` authorizes an address for
    every receiver.
  - `with_zip273_receivers` accepts a key that holds a Sapling item, or a data item
    with an unrecognized typecode. It previously returned an error.
  - `decode` accepts a key that holds a Sapling item beside a list of post-quantum
    P2SH receivers, and returns an error if a key authorizes one post-quantum P2SH
    receiver at two diversifier indices.
  - `subsumes` and `==` compare the set of post-quantum P2SH receivers and the
    authorized addresses. The order of the receivers in the list does not matter.
  - For a key with post-quantum P2SH receivers, `to_receiver_requirements`, and
    therefore `UnifiedAddressRequest::AllAvailableKeys`, omit the Sapling receiver.
    To derive an address with a Sapling receiver, use a request that omits the
    post-quantum P2SH receiver, such as `UnifiedAddressRequest::SHIELDED`. If the
    index mapping of the key is empty, they omit the post-quantum P2SH receiver
    instead.
  - `receiver_requirements`, `address`, `find_address` and `default_address` omit the
    legacy transparent receiver of a key with post-quantum P2SH receivers, unless the
    request requires it. `ReceiverRequirement::Allow` is not sufficient.
- In `zcash_keys::keys::zip273::zip48`:
  - Construct a policy with
    `WalletPolicy::new(network, required, &ordered_cosigner_ids)`, then call `extend`
    with the initial batches. Updates accept gaps and identical overlaps.
  - `WalletPolicy::check_own_keys` rejects a policy with a different coin type than
    the wallet.
  - `Cosigner::keys` returns an iterator of absolute child indices and key references
    instead of a slice.
- `zcash_keys::address::UnifiedAddress` decoding omits a metadata item with typecode
  `0xC0` (ZIP 316 Viewing Key Birthday Height), so the decoded address no longer
  holds it and does not re-encode it.
- `zcash_keys::address::Address::can_receive_as` returns `true` for
  `PoolType::LEGACY_TRANSPARENT` only for an address that holds a P2PKH or P2SH
  receiver, and `true` for `PoolType::ZIP273_TRANSPARENT` only for an address that
  holds a post-quantum P2SH receiver.

### Removed
- `zcash_keys::keys::transparent::pq::zip48`:
  - `PqWalletPolicy::address_count`. Iterate `WalletPolicy::address_indices` to find
    the children for which the policy defines an address.
  - `PolicyError::BatchStart`. Conflicts at an occupied child now return
    `PolicyError::ConflictingKey`.
## [0.18.1] - 2026-12-16

### Added
- `zcash_keys::address`:
  - `Receiver::corresponds_on`
  - `TransparentReceiver::{is_legacy, pq_p2sh}`
- `zcash_keys::keys::transparent::pq`:
  - `zip48` module
  - `ZIP_48_PQ_SCRIPT_TYPE`
  - `PqKeyOrigin::from_pczt_origin`
  - `SeedPqSigner::{register_pczt_origins, seed_fingerprint}`
  - `SeedPqSigner` implements `PqSigner::held_keys`, returning the candidate keys that
    have a registered origin.
  - `output_receiver`, `pczt_output_receiver`, `receiver_output`, `spend_body_receiver`
## [0.18.0] - 2026-12-14

### Added
- A `pq-transparent` feature flag, which enables the derivation of
  post-quantum transparent keys from a wallet seed, as ZIP 333 specifies, and a
  signer for post-quantum transparent inputs. The flag also enables
  `transparent-inputs`.
- `zcash_keys::address`:
  - `TransparentReceiver` and `TransparentReceiver::{legacy, typecode}`
  - `impl From<TransparentAddress> for TransparentReceiver` and
    `impl From<zcash_address::unified::PqP2shReceiver> for TransparentReceiver`
  - `impl From<TransparentReceiver> for Address`
  - `UnifiedAddress::{from_pq_p2sh_receiver, has_pq_p2sh, pq_p2sh}`
- `zcash_keys::keys`:
  - `UnifiedSpendingKey::from_parts`
  - `UnifiedIncomingViewingKey::{with_pq_p2sh_receivers, has_pq_p2sh, pq_p2sh,
    is_transparent_only, derives_at_transparent_index}`
  - `ReceiverRequirements::{PQ_P2SH_ONLY, with_pq_p2sh, pq_p2sh}`
  - `UnifiedAddressRequest::PQ_P2SH_ONLY`
  - `testing::{arb_partial_unified_spending_key,
    arb_transparent_allowing_request}` (behind the `test-dependencies`
    feature flag)
- `zcash_keys::keys::transparent`:
  - The items of `zcash_transparent::keys` of `zcash_transparent 0.11.0`, under
    the same names: `TransparentKeyScope`, `NonHardenedChildIndex`,
    `NonHardenedChildIter`, `NonHardenedChildRange`, `InternalOvk`,
    `ExternalOvk` and `ShieldingOvks`; and, behind the `transparent-inputs`
    feature flag, `AccountPrivKey`, `AccountPubKey`, `IncomingViewingKey`,
    `ExternalIvk`, `InternalIvk` and `EphemeralIvk`.
  - `extract_bip_44_fields` and `extract_zip_48_fields`
  - `testing::arb_non_hardened_child_index` (behind the `test-dependencies`
    feature flag)
- `zcash_keys::keys::transparent::gap_limits::{ReconcileOutcome,
  GapLimits::pq_external}`
- `zcash_keys::keys::transparent::window`, which holds `BoundedIndex`,
  `Window` and `SETTLEMENT_DEPTH`. Its `testing` module is behind the
  `test-dependencies` feature flag.
- `zcash_keys::keys::transparent::pq`, which holds the key indices, key
  origins and receivers of post-quantum transparent keys. Within it:
  - `PqKeyIndex`, a re-export of `zcash_transparent::bundle::pq::PqKeyIndex`,
    and `impl window::BoundedIndex for PqKeyIndex`
  - `PqKeyTree`, `PqKeyOrigin`, `PqKeyPathError` and `pq_receiver`
  - `MIN_SEED_BYTES`, `MAX_SEED_BYTES`, `PqDerivationError`, `SeedPqSigner`,
    `PqSignError` and `impl zcash_transparent::builder::PqSigner for
    SeedPqSigner` are behind the `pq-transparent` feature flag.
  - `testing::arb_pq_key_index` is behind the `test-dependencies` feature
    flag.
- `zcash_keys::keys::transparent::zip48` (behind the `transparent-inputs`
  feature flag). The module holds the items of `zcash_transparent::zip48` of
  `zcash_transparent 0.11.0`, under the same names, and also:
  - `FullViewingKey::{parse_multipath_descriptor, is_equivalent,
    to_p2sh_full_viewing_key, threshold, key_info, cosigner_bip32_derivation}`
  - `impl {Clone, Debug} for FullViewingKey`
  - `AccountPubKey::derive_address_pubkey`
  - `P2shFullViewingKey::derive_address`
  - `MultipathDescriptorError` and `CosignerDerivationError`

### Changed
- Migrated to `orchard 0.17.0`, `sapling-crypto 0.10.0`, `zcash_address 0.15.0`,
  `zcash_encoding 0.6.0`, `zcash_protocol 0.12.0`, `zcash_script 0.7.0`,
  `zcash_transparent 0.13.0`.
- MSRV is now 1.91.
- Public items of `zcash_keys` that take or return a transparent key type now
  use the type of the same name in `zcash_keys::keys::transparent`, instead of
  the type in `zcash_transparent::keys`. Update imports from
  `zcash_transparent::keys::X` to `zcash_keys::keys::transparent::X`. The
  affected items include `UnifiedSpendingKey::transparent`,
  `UnifiedFullViewingKey::{new, p2pkh, transparent}`,
  `UnifiedIncomingViewingKey::{new, p2pkh, transparent}`,
  `AddressGenerationError::UnsupportedTransparentKeyScope`, and the items of
  `zcash_keys::keys::transparent::gap_limits`.
- `zcash_keys::keys::UnifiedFullViewingKey::{from_p2sh, p2sh}` and
  `zcash_keys::keys::UnifiedIncomingViewingKey::p2sh` take or return the P2SH
  viewing key types of `zcash_keys::keys::transparent::zip48` instead of those
  of `zcash_transparent::zip48`. Import `P2shFullViewingKey`,
  `P2shIncomingViewingKey` and `P2shKey` from the new module.
- The types of `zcash_keys::keys::transparent::zip48` differ from the types of
  the same names in `zcash_transparent::zip48` of `zcash_transparent 0.11.0`:
  - `FullViewingKeyError` and `P2shViewingKeyError` are `#[non_exhaustive]`,
    and each has the new variant `DuplicatePubKeys`.
  - `FullViewingKey::standard` returns `FullViewingKeyError::DuplicatePubKeys`
    when two of the given public keys are equal.
  - `P2shFullViewingKey::{new, parse}` and `P2shIncomingViewingKey::{new,
    parse}` return `P2shViewingKeyError::DuplicatePubKeys` when a public key
    appears twice. They sort the keys into the canonical order of ZIP 316, so
    that the value encodes in canonical order.
  - `UnifiedFullViewingKey::decode` and `UnifiedIncomingViewingKey::decode`
    therefore return an error for a key whose P2SH viewing key item holds a
    public key twice. For a key whose P2SH viewing key item holds its public
    keys in another order, `UnifiedFullViewingKey::encode` and
    `UnifiedIncomingViewingKey::encode` return an encoding with the keys in
    canonical order.
- `zcash_keys::keys::UnifiedSpendingKey` may now hold keys for any non-empty
  subset of the supported protocols:
  - `UnifiedSpendingKey::{transparent, sapling, orchard}` now return an
    `Option` of a reference to the key, which is `None` when the spending key
    holds no key for that protocol. Keys derived with `from_seed` hold every
    component.
  - `UnifiedSpendingKey::to_unified_full_viewing_key` returns a viewing key
    that holds exactly the protocols that the spending key holds.
  - `UnifiedSpendingKey::{to_bytes, from_bytes}` (behind the `unstable`
    feature flag): `to_bytes` encodes only the components that are present,
    and `from_bytes` accepts an encoding with any non-empty subset of the
    components. `from_bytes` now reads the entire input. It returns an error
    for trailing data, `DecodingError::DuplicateTypecode` for a repeated
    typecode, and `DecodingError::Empty` for an encoding without a component
    that the enabled features support.
- The following enums, which are not `#[non_exhaustive]`, have new variants.
  Add arms for them to exhaustive matches.
  - `zcash_keys::address::Receiver::PqP2sh`
  - `zcash_keys::keys::AddressGenerationError::PqP2shIndexOutOfRange`
  - `zcash_keys::keys::DecodingError::{DuplicateTypecode, Empty}` (behind the
    `unstable` feature flag)
  - `zcash_keys::keys::DerivationError::Empty`
  - `zcash_keys::keys::ReceiverRequirementError::IncompatibleWithPqP2sh`
  - `zcash_keys::encoding::Bech32DecodeError::Padding`, which holds a
    `bech32::primitives::decode::PaddingError`, with a corresponding
    `From<PaddingError>` implementation
- `zcash_keys::address::UnifiedAddress` holds a post-quantum P2SH receiver
  (typecode `0x04`) as its transparent receiver, instead of as an unknown
  receiver:
  - `UnifiedAddress::transparent` returns `Option<&TransparentReceiver>`
    instead of `Option<&TransparentAddress>`. Call `TransparentReceiver::legacy`
    for the P2PKH or P2SH address.
  - `UnifiedAddress::unknown` does not return the post-quantum P2SH receiver.
  - `UnifiedAddress::as_understood_receivers` and
    `Address::as_understood_unified_receivers` return the post-quantum P2SH
    receiver as `Receiver::PqP2sh`.
  - `UnifiedAddress::has_transparent` and
    `Address::can_receive_as(PoolType::Transparent)` return `true` for an
    address that holds a post-quantum P2SH receiver.
    `Address::to_transparent_address` returns `None` for such an address.
  - `UnifiedAddress::encode` and `Address::encode` encode an address that
    holds a post-quantum P2SH receiver at ZIP 316 Revision 2, also when the
    address was decoded from a Revision 0 encoding.
    `UnifiedAddress::encode_revision` and `Address::encode_revision` return
    `UnifiedEncodingError::NotRepresentable` for such an address at
    Revision 0.
- `zcash_keys::address::{UnifiedAddress, Address}::decode` return an error for
  a Unified Address whose item of typecode `0x04` is not a valid post-quantum
  P2SH receiver, or sits beside a P2PKH, P2SH or Sapling receiver. They also
  return an error for a Revision 0 Unified Address that holds such an item and
  no Orchard receiver. `zcash_keys::keys::UnifiedIncomingViewingKey::decode`
  returns an error for a Revision 2 key whose item of typecode `0x04` is not a
  valid list of post-quantum P2SH receivers, or sits beside a P2PKH, P2SH or
  Sapling item. These functions previously accepted each such item as an
  unknown item.
- `zcash_keys::keys::UnifiedIncomingViewingKey` holds the list of post-quantum
  P2SH receivers (typecode `0x04`) of a Revision 2 key in its own field,
  instead of as an unknown item. `UnifiedIncomingViewingKey::subsumes` treats
  a key whose list extends the list of the other key, with each receiver of
  the other key at the same index, as subsuming the other key.
- For a `zcash_keys::keys::UnifiedIncomingViewingKey` that holds a list of
  post-quantum P2SH receivers, `UnifiedIncomingViewingKey::address` places the
  receiver at index `j` of the list in the address at diversifier index `j`:
  - `UnifiedIncomingViewingKey::to_receiver_requirements`, and therefore
    `UnifiedAddressRequest::AllAvailableKeys`, require the post-quantum P2SH
    receiver for such a key, and ignore data items with unrecognized typecodes
    beside the list. For a key whose only data item is the list, the result is
    `ReceiverRequirements::PQ_P2SH_ONLY`; previously the result was
    `ReceiverRequirementError::NoShieldedReceiver`.
  - `UnifiedIncomingViewingKey::{address, find_address}` return
    `AddressGenerationError::PqP2shIndexOutOfRange` for a request that requires
    the post-quantum P2SH receiver at an index at or beyond the end of the
    list.
- `zcash_keys::keys::transparent::gap_limits::GapLimits`:
  - `external`, `internal` and `ephemeral` return `NonZeroU32` instead of
    `u32`, and `limit_for` returns `Option<NonZeroU32>`. Call `.get()` for the
    integer value.
  - `new` (behind the `unstable` or `test-dependencies` feature flag) takes
    `NonZeroU32` window sizes instead of `u32` values, and a new fourth
    argument: the window size of the external scope of post-quantum keys.
- `zcash_keys::keys::transparent::gap_limits::AddressStore`:
  - `find_gap_start` is replaced by `watch_window`, which takes a `NonZeroU32`
    window size and returns `Option<Window<NonHardenedChildIndex>>`. An
    implementation returns `Window::compute` applied to the set of used child
    indices of the scope. A child index is used when a mined transaction pays
    an output, transparent or shielded, to the address at that index.
    `Window::start` of the result is the gap start that `find_gap_start`
    returned.
  - The new required method `reconcile_stored_addresses` takes the addresses
    that `store_address_range` has just stored. An implementation checks them
    against the transactions that the wallet already stores, and returns
    `ReconcileOutcome::AddressesUsed` with the highest child index of an
    address that it finds used.
- `zcash_keys::keys::transparent::gap_limits::generate_address_list`:
  - takes a `RangeInclusive<NonHardenedChildIndex>` instead of a
    `Range<NonHardenedChildIndex>`.
  - generates the ZIP 48 P2SH addresses of a key whose transparent item is a
    P2SH viewing key item: external addresses from the unified incoming viewing
    key, and internal addresses from the unified full viewing key. It
    previously generated no addresses for such a key. For the ephemeral scope
    of such a key, it generates no addresses, or returns
    `AddressGenerationError::UnsupportedTransparentKeyScope` when `require_key`
    is `true`.
  - returns `AddressGenerationError::KeyNotAvailable` for the external scope
    when `require_key` is `true` and the unified incoming viewing key has no
    transparent item. It previously returned an empty list when the unified
    full viewing key had no P2PKH item.
- `zcash_keys::keys::transparent::gap_limits::generate_gap_addresses`:
  - derives the whole window that `AddressStore::watch_window` returns,
    including the address at `NonHardenedChildIndex::MAX` when the window
    reaches it.
  - calls `AddressStore::reconcile_stored_addresses` on the addresses that it
    stores, and derives a further window while that call reports an address as
    used.
  - generates the ZIP 48 P2SH addresses of a key whose transparent item is a
    P2SH viewing key item. It previously generated no addresses for such a
    key.

### Fixed
- `zcash_keys` now compiles with the `transparent-key-encoding` feature
  enabled and the `transparent-inputs` feature disabled. Previously this
  failed unless another crate in the build enabled `bip32/secp256k1-ffi`.
- `zcash_keys::keys::transparent::gap_limits::generate_address_list` now
  generates external-scope addresses for an account whose UIVK has a P2PKH
  component but which has no UFVK, such as a view-only account imported from
  a UIVK. Previously it returned no addresses for such an account.
- The following functions now accept all-uppercase Bech32 and Bech32m
  encodings, and continue to reject mixed-case strings:
  - `zcash_keys::encoding::{decode_extended_spending_key,
    decode_extended_full_viewing_key, decode_extfvk_with_network,
    decode_payment_address}`
  - `zcash_keys::address::{UnifiedAddress, Address}::decode`
  - `zcash_keys::keys::{UnifiedFullViewingKey, UnifiedIncomingViewingKey}::decode`
- `zcash_keys::encoding::{decode_extended_spending_key,
  decode_extended_full_viewing_key, decode_extfvk_with_network,
  decode_payment_address}` now reject Bech32 encodings with nonzero or excess
  (> 4 bits) trailing padding bits with `Bech32DecodeError::Padding`.
- `zcash_keys::encoding::{decode_extended_spending_key,
  decode_extended_full_viewing_key, decode_extfvk_with_network}` now reject
  encodings containing trailing bytes beyond the 169-byte key payload with
  `Bech32DecodeError::ReadError`.
- `zcash_keys::address::{UnifiedAddress, Address}::decode` and
  `zcash_keys::keys::{UnifiedFullViewingKey, UnifiedIncomingViewingKey}::decode`
  now reject Bech32m encodings with nonzero or excess (> 4 bits) trailing
  padding bits.

## [0.17.0] - 2026-10-21

### Added
- `zeroize` feature, enabled by default, which erases the Sapling, Orchard,
  and ZIP 32 secret key material held by `UnifiedSpendingKey` when it is dropped.
- `zcash_keys::constants` module, containing:
  - `mainnet`, `testnet`, and `regtest` modules, which define
    `HRP_SAPLING_EXTENDED_SPENDING_KEY`, `HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY`,
    and `B58_SECRET_KEY_PREFIX`, with the same names as in
    `zcash_protocol::constants::{mainnet, testnet, regtest}`.
  - `hrp_sapling_extended_spending_key`, `hrp_sapling_extended_full_viewing_key`,
    and `b58_secret_key_prefix`, which take a `NetworkType`.
- `zcash_keys::address::UnifiedAddress::{decode, prune_retaining,
  to_zcash_address_revision, encode_revision}`
- `zcash_keys::address::Address::{to_zcash_address_revision, encode_revision}`
- `zcash_keys::address::Receiver::to_zcash_address_revision`
- `zcash_keys::address::PruneError`
- `zcash_keys::encoding::{UnifiedDecodingError, UnifiedEncodingError}`
- `zcash_keys::keys::DerivationError::Sapling`
- `zcash_keys::keys::UnifiedFullViewingKey::{encode_revision,
  is_equivalent_to, from_p2sh, has_sapling, has_orchard, expiry_height,
  expiry_time, p2pkh, p2sh}`
- `zcash_keys::keys::UnifiedIncomingViewingKey::{encode_revision,
  expiry_height, expiry_time, p2pkh, p2sh}`
- `zcash_keys::address::UnifiedAddress::{expiry_height, expiry_time}`
- `zcash_keys::keys::ReceiverRequirements::TRANSPARENT_ONLY`
- `zcash_keys::keys::UnifiedAddressRequest::TRANSPARENT_ONLY`
- ZIP 316 Revision 2 metadata support in `UnifiedFullViewingKey`,
  `UnifiedIncomingViewingKey`, and `UnifiedAddress`:
  - Address expiry height and expiry time metadata fields.
  - Expiry metadata is propagated from UFVK → UIVK → UA per spec.
  - Automatic R2 revision selection when metadata items are present.

### Changed
- Migrated to `bip0039 0.14`, `bip32 0.6`, `bls12_381 0.9`, `group 0.14`,
  `orchard 0.16`, `rand_core 0.10`, `sapling-crypto 0.9`, `secp256k1 0.33`,
  `zcash_address 0.14.0`, `zcash_protocol 0.11.0`, `zcash_script 0.6`,
  `zcash_transparent 0.11.0`, and `zip32 0.3`.
- MSRV is now 1.89
- `zcash_keys::keys::UnifiedSpendingKey::to_bytes` (behind `unstable`) now
  returns `secrecy::SecretVec<u8>` in place of `Vec<u8>`; use
  `ExposeSecret::expose_secret` to read the bytes.
- `zcash_keys::keys::sapling::spending_key` now returns
  `Option<ExtendedSpendingKey>`, and returns `None` if derivation produces an
  invalid Sapling spending key. `UnifiedSpendingKey::from_seed` returns
  `DerivationError::Sapling` in that case.
- `zcash_keys::keys::UnifiedFullViewingKey::transparent` and
  `zcash_keys::keys::UnifiedIncomingViewingKey::transparent` now return
  `Option<&_>`. A unified viewing key carries at most one transparent item, so a
  key that carries a P2SH viewing key item returns `None` from `p2pkh`, and one
  that carries a P2PKH viewing key returns `None` from `p2sh`.
- Without the `transparent-inputs` feature, a P2SH viewing key item is retained as an
  unknown item instead of being parsed. A `UnifiedIncomingViewingKey` derived from a
  `UnifiedFullViewingKey` that carries one now records that it does not describe the
  account completely, so `to_receiver_requirements` no longer reports such a key as
  describing a shielded-only or transparent-only account.
- Unified Addresses derived from a `UnifiedFullViewingKey` or
  `UnifiedIncomingViewingKey` that carries a P2SH viewing key item now contain the
  corresponding P2SH receiver, and `has_transparent` returns `true` for such a key.
  A P2SH viewing key item is represented by `zcash_transparent::zip48::P2shFullViewingKey`
  or `P2shIncomingViewingKey`, which accept only the standard ZIP 48 descriptor template;
  a key carrying any other template fails to decode.
- The `orchard` and `sapling` features are now enabled by default. Consumers
  that require a smaller feature set should disable default features and enable
  only the features they need.
- `zcash_keys::address::UnifiedAddress::from_receivers` now accepts optional
  expiry height and expiry time parameters, and no longer requires a shielded
  receiver; at least one receiver (transparent or shielded) suffices.
- `zcash_keys::keys::UnifiedIncomingViewingKey::new` (behind
  `test-dependencies`) now accepts unknown data, expiry height, expiry time,
  and unknown metadata parameters.
- The `Sapling` and `Unified` variants of `zcash_keys::address::Address` now
  wrap their payloads in `Box` to reduce the enum's stack footprint.
- `zcash_keys::keys::UnifiedIncomingViewingKey::to_receiver_requirements`
  returns `ReceiverRequirements::TRANSPARENT_ONLY` for a key having a transparent
  item, no shielded item, and no data item that the build cannot interpret,
  instead of `Err(ReceiverRequirementError::NoShieldedReceiver)`. Address
  generation from such a key, including via
  `UnifiedAddressRequest::AllAvailableKeys`, now produces a transparent-only
  ZIP 316 Revision 2 (`tu`) Unified Address. A key having a data item that the
  build cannot interpret, such as an item of a pool whose feature is disabled,
  still returns `Err(ReceiverRequirementError::NoShieldedReceiver)`.
- `zcash_keys::keys::ReceiverRequirements::intersect` permits a result having no
  shielded receiver when an operand already had none.
- `zcash_keys::keys::transparent::gap_limits::generate_address_list` propagates
  `Err(AddressGenerationError::NoSatisfiableReceiver)` for an external-scope
  address, instead of returning a bare transparent address for that error.
- `zcash_keys::keys::AddressGenerationError::ShieldedReceiverRequired` has been
  renamed to `zcash_keys::keys::AddressGenerationError::NoSatisfiableReceiver`.
- Unified addresses and viewing keys now support ZIP 316 Revision 2. They are
  encoded at Revision 0 when Revision 0 can represent them, and at Revision 2
  otherwise. Use the `_revision` variants to encode at a specific revision.
  This affects:
  - `zcash_keys::address::UnifiedAddress::{to_zcash_address, encode}`
  - `zcash_keys::address::Address::{to_zcash_address, encode}`
  - `zcash_keys::address::Receiver::to_zcash_address`
  - `zcash_keys::keys::UnifiedFullViewingKey::encode` and
    `zcash_keys::keys::UnifiedIncomingViewingKey::encode`, which now return
    `Result<String, UnifiedEncodingError>`.
- `zcash_keys::keys::UnifiedFullViewingKey::decode` and
  `zcash_keys::keys::UnifiedIncomingViewingKey::decode` now return
  `Result<Self, UnifiedDecodingError>` in place of `Result<Self, String>`.
- `zcash_keys::keys::transparent::Key::{decode_base58, encode_base58}` now take
  a `NetworkType` instead of `&N` where `N: NetworkConstants`. Callers holding
  consensus parameters pass `params.network_type()`.
- `zcash_keys::address::{UnifiedAddress, Address}` encoding methods now encode
  every receiver of a `UnifiedAddress`. Previously they omitted the transparent
  receiver of an address that also had a shielded receiver. To encode an address
  without its transparent receiver, first remove that receiver with
  `UnifiedAddress::prune_retaining`.

### Deprecated
- `zcash_keys::keys::UnifiedFullViewingKey::transparent` and
  `zcash_keys::keys::UnifiedIncomingViewingKey::transparent`; use `p2pkh`
  instead.

### Removed
- `zcash_keys::keys::transparent::Key::{pubkey_with_context,
  der_encode_with_context}`. Use `Key::pubkey` and `Key::der_encode` instead.
- `impl AddressCodec<P> for zcash_keys::address::UnifiedAddress`. Use
  `UnifiedAddress::decode` and `UnifiedAddress::encode` instead.

### Fixed
- `zcash_keys::keys::zcashd::ZcashdHdDerivation::parse_hd_path` no longer
  panics when the `regex` crate is built without the `unicode-perl` feature,
  which this crate does not require. This affected consumers whose dependency
  graphs enabled no `regex` Unicode features.

## [0.17.0-keystone.0] - 2026-11-10

This is a backport release to enable downstream users that cannot yet
upgrade from `secp256k1 0.29` to adapt to NU7 and otherwise take advantage of
features supported by `zcash_keys 0.17.0`.

### Added
- `zcash_keys::keys::transparent::Key::{pubkey_with_context,
  der_encode_with_context}`, which `zcash_keys 0.17.0` does not provide.

### Changed
- This release has the following differences from `zcash_keys 0.17.0`:
  - It depends on `bip32 =0.6.0-pre.1`, `secp256k1 0.29`, and
    `zcash_transparent 0.11.0-keystone.0`, in place of `bip32 0.6`,
    `secp256k1 0.33`, and `zcash_transparent 0.11.0`.

## [0.16.1] - 2026-07-28

### Added
- `impl Debug for zcash_keys::keys::transparent::gap_limits::GapAddressesError`

## [0.16.0] - 2026-07-24

### Changed
- Migrated to `zcash_transparent 0.10.0`.

## [0.15.0] - 2026-07-09

### Changed
- Migrated to `zcash_protocol 0.10.0`, `zcash_address 0.13.0`, `zcash_transparent 0.9.0`.
- Migrated to `orchard 0.15`.

## [0.15.0-pre.0] - 2026-06-30

### Changed
- MSRV is now 1.88
- Migrated to `zcash_protocol 0.10.0-pre.0`, `zcash_address 0.13.0-pre.0`,
  `zcash_transparent 0.9.0-pre.0`.

## [0.14.0] - 2026-06-02

### Changed
- Migrated to `zcash_protocol 0.9`, `zcash_address 0.12`, `zcash_transparent 0.8`, `orchard 0.14`

### Fixed
- Updated to crate versions that fix an Orchard soundness vulnerability
  (GHSA-ww9q-8r59-xv46) and Orchard non-canonical proof size issue
  (GHSA-2x4w-pxqw-58v9).

## [0.13.0] - 2026-04-27

### Added
- `zcash_keys::keys::OutgoingViewingKey`
- `zcash_keys::keys::UnifiedFullViewingKey::select_ovk`
- `zcash_keys::keys::UnifiedFullViewingKey::subsumes_ufvk`
- `zcash_keys::keys::UnifiedFullViewingKey::subsumes_uivk`
- `zcash_keys::keys::UnifiedIncomingViewingKey::subsumes`
- `zcash_keys::keys::UnifiedIncomingViewingKey::decrypt_diversifiers`
- `impl {PartialEq, Eq} for zcash_keys::keys::UnifiedIncomingViewingKey`
- `zcash_keys::keys::ReceiverRequirementError`
- `zcash_keys::keys::transparent::DerDecodeError` (behind the
  `transparent-key-encoding` feature flag)
- `zcash_keys::keys::transparent::gap_limits` module (behind the
  `transparent-inputs` feature flag), containing:
  - `GapLimits` type (moved from `zcash_client_backend::wallet::transparent`).
  - `GapLimits::limit_for`
  - `AddressStore` trait
  - `generate_gap_addresses`
  - `generate_address_list`
  - `GapAddressesError`

### Changed
- MSRV is now 1.85.1.
- Migrated to `orchard 0.13`, `sapling-crypto 0.7`, `zcash_encoding 0.4`, `zcash_protocol 0.8`, `zcash_address 0.11`, `zcash_transparent 0.7`.
- Migrated from the yanked `core2` crate to `corez 0.1.1`.
- `zcash_keys::keys::ReceiverRequirement::intersect`,
  `UnifiedAddressRequest::new`, `ReceiverRequirements::new`,
  `ReceiverRequirements::intersect`, and
  `UnifiedIncomingViewingKey::to_receiver_requirements` now return
  `Result<_, ReceiverRequirementError>` instead of `Result<_, ()>`.
- `zcash_keys::keys::transparent::Key::der_decode` now returns
  `Result<Self, DerDecodeError>` instead of `Result<Self, ()>` (behind the
  `transparent-key-encoding` feature flag).
- The `std` feature flag now enables the equivalent flag on the dependencies
  `orchard`, `sapling-crypto`, `zcash_transparent`, and `zcash_address`.

### Fixed
- `Debug` output for `zcash_keys::keys::transparent::Key` now redacts its
  secret key material.
- `Debug` output for `zcash_keys::keys::{UnifiedSpendingKey,
  OutgoingViewingKey, UnifiedFullViewingKey, UnifiedIncomingViewingKey}` now
  redacts sensitive key material. `UnifiedFullViewingKey` and `UnifiedIncomingViewingKey`
  no longer delegates shielded components to external `Debug` implementations
  or emits raw unknown-item bytes.

## [0.12.0] - 2025-10-13

### Changed
- Migrated to `zcash_protocol 0.7`, `zcash_address 0.10`, `zcash_transparent 0.6`

## [0.11.0] - 2025-09-25

### Added
- `zcash_keys::address::UnifiedAddress::to_zcash_address`

### Changed
- Migrated to `zcash_transparent 0.5`.
- `zcash_keys::keys::AddressGenerationError` has added variants `UnsupportedTransparentKeyScope`
  and `Bip32DerivationError` when the `transparent-inputs` feature flag is enabled.

## [0.10.1] - 2025-08-06

### Fixed
- Use of an incorrect prefix for transparent secret key Base58 encoding
  (available under the `transparent-key-encoding` feature) has been fixed.

## [0.10.0] - 2025-08-06

### Added
- `zcash_keys::keys::zcashd`, a module containing utilities that are useful
  for interacting with key data from legacy zcashd wallets, has been added
  under a newly-added `zcashd-compat` feature flag.
- `zcash_keys::keys::transparent`, a module providing zcashd-flavored DER
  encoding for transparent keys under a new `transparent-key-encoding` feature
  flag.
- `zcash_keys::address::UnifiedAddress::receivers`
- `zcash_keys::address::Address::receivers`

### Changed
- Migrated to `zcash_protocol 0.6`, `zcash_address 0.9`, `zcash_transparent 0.4`

## [0.9.0] - 2025-05-30

### Added
- `zcash_keys::keys::UnifiedAddressRequest::{SHIELDED, ORCHARD}`
- `zcash_keys::keys::ReceiverRequirements::{SHIELDED, ORCHARD}`

### Changed
- Migrated to `zcash_address 0.8`, `zcash_transparent 0.3`.

## [0.8.2] - 2025-07-18

### Added
- `zcash_keys::keys::{UnifiedFullViewingKey, UnifiedIncomingViewingKey}::default_transparent_address`
  have been added under the `test-dependencies` feature.

## [0.4.1, 0.5.1, 0.6.1, 0.7.1, 0.8.1] - 2025-05-09

### Added
- `zcash_keys::Address::to_sapling_address`

## [0.8.0] - 2025-03-19

### Added
- `zcash_keys::keys::UnifiedIncomingViewingKey::{has_sapling, has_orchard,
  has_transparent, receiver_requirements, to_receiver_requirements}`
- `zcash_keys::keys::ReceiverRequirements`

### Changed
- `zcash_keys::keys::UnifiedAddressRequest` is now an enum instead of a struct.
  The `new` and `unsafe_new` methods have been replaced by `custom` and
  `unsafe_custom` respectively.
- Arguments to `zcash_keys::keys::UnifiedIncomingViewingKey::address` have been
  modified; the `request` argument to this method now has type
  `UnifiedAddressRequest` instead of `Option<UnifiedAddressRequest>`. Use
  `UnifiedAddressRequest::AllAvailableKeys` where `None` was previously
  used to obtain the same semantics.

### Removed
- `UnifiedAddressRequest::{new, unsafe_new}`: use `{custom, unsafe_custom}`
  respectively instead.
- `UnifiedAddressRequest::intersect`: a replacement for this method is now
  provided with the newly-added `ReceiverRequirements` type.

## [0.7.0] - 2025-02-21

### Added
- `no-std` compatibility (`alloc` is required). A default-enabled `std` feature
  flag has been added gating the `std::error::Error` usage.
- `zcash_keys::keys::ReceiverRequirement`
- `zcash_keys::Address::to_transparent_address`

### Changed
- MSRV is now 1.81.0.
- Migrated to `bip32 =0.6.0-pre.1`, `nonempty 0.11`, `orchard 0.11`,
  `sapling-crypto 0.5`, `zcash_encoding 0.3`, `zcash_protocol 0.5`,
  `zcash_address 0.7`, `zcash_transparent 0.2`.
- `zcash_keys::keys::UnifiedAddressRequest` has been substantially modified;
  instead of a collection of boolean flags, it is now a collection of
  `ReceiverRequirement` values that describe how addresses may be constructed
  in the case that keys for a particular protocol are absent or it is not
  possible to generate a specific receiver at a given diversifier index.
  Behavior of methods that accept a `UnifiedAddressRequest` have been modified
  accordingly. In addition, request construction methods that previously
  returned `None` to indicate an attempt to generate an invalid request now
  return `Err(())`

### Removed
- `zcash_keys::keys::UnifiedAddressRequest::all` (use
  `UnifiedAddressRequest::ALLOW_ALL` or
  `UnifiedFullViewingKey::to_address_request` instead)

## [0.4.1, 0.5.1, 0.6.1] - 2025-05-09

### Added
- `zcash_keys::Address::to_transparent_address`

## [0.6.0] - 2024-12-16

### Changed
- Migrated to `bech32 0.11`, `sapling-crypto 0.4`.
- Added dependency on `zcash_transparent 0.1` to replace dependency
  on `zcash_primitives`.
- The `UnifiedAddressRequest` argument to the following methods is now optional:
  - `zcash_keys::keys::UnifiedSpendingKey::address`
  - `zcash_keys::keys::UnifiedSpendingKey::default_address`
  - `zcash_keys::keys::UnifiedFullViewingKey::find_address`
  - `zcash_keys::keys::UnifiedFullViewingKey::default_address`
  - `zcash_keys::keys::UnifiedIncomingViewingKey::address`
  - `zcash_keys::keys::UnifiedIncomingViewingKey::find_address`
  - `zcash_keys::keys::UnifiedIncomingViewingKey::default_address`

## [0.5.0] - 2024-11-14

### Changed
- Migrated to `zcash_primitives 0.20.0`
- MSRV is now 1.77.0.

## [0.4.0] - 2024-10-04

### Added
- `zcash_keys::encoding::decode_extfvk_with_network`
- `impl std::error::Error for Bech32DecodeError`
- `impl std::error::Error for DecodingError`
- `impl std::error::Error for DerivationError`

### Changed
- Migrated to `orchard 0.10`, `sapling-crypto 0.3`, `zcash_address 0.6`,
  `zcash_primitives 0.19`, `zcash_protocol 0.4`.

## [0.3.0] - 2024-08-19
### Notable changes
- `zcash_keys`:
  - Now supports TEX (transparent-source-only) addresses as specified
    in [ZIP 320](https://zips.z.cash/zip-0320).
  - An `unstable-frost` feature has been added in order to be able to
    temporarily expose API features that are needed specifically when creating
    FROST threshold signatures. The features under this flag will be removed
    once key derivation for FROST has been fully specified and implemented.

### Added
- `zcash_keys::address::Address::try_from_zcash_address`
- `zcash_keys::address::Receiver`
- `zcash_keys::keys::UnifiedAddressRequest`
  - `intersect`
  - `to_address_request`

### Changed
- MSRV is now 1.70.0.
- Updated dependencies:
  - `zcash_address-0.4`
  - `zcash_encoding-0.2.1`
  - `zcash_primitives-0.16`
  - `zcash_protocol-0.2`
- `zcash_keys::Address` has a new variant `Tex`.
- `zcash_keys::address::Address::has_receiver` has been renamed to `can_receive_as`.
- `zcash_keys::keys`:
  - The (unstable) encoding of `UnifiedSpendingKey` has changed.
  - `DerivationError::Transparent` now contains `bip32::Error`.

## [0.2.0] - 2024-03-25

### Added
- `zcash_keys::address::Address::has_receiver`
- `impl Display for zcash_keys::keys::AddressGenerationError`
- `impl std::error::Error for zcash_keys::keys::AddressGenerationError`
- `impl From<hdwallet::error::Error> for zcash_keys::keys::DerivationError`
  when the `transparent-inputs` feature is enabled.
- `zcash_keys::keys::DecodingError`
- `zcash_keys::keys::UnifiedFullViewingKey::{parse, to_unified_incoming_viewing_key}`
- `zcash_keys::keys::UnifiedIncomingViewingKey`

### Changed
- `zcash_keys::keys::UnifiedFullViewingKey::{find_address, default_address}`
  now return `Result<(UnifiedAddress, DiversifierIndex), AddressGenerationError>`
  (instead of `Option<(UnifiedAddress, DiversifierIndex)>` for `find_address`).
- `zcash_keys::keys::AddressGenerationError`
  - Added `DiversifierSpaceExhausted` variant.
- At least one of the `orchard`, `sapling`, or `transparent-inputs` features
  must be enabled for the `keys` module to be accessible.
- Updated to `zcash_primitives-0.15.0`

### Removed
- `UnifiedFullViewingKey::new` has been placed behind the `test-dependencies`
  feature flag. UFVKs should only be produced by derivation from the USK, or
  parsed from their string representation.

### Fixed
- `UnifiedFullViewingKey::find_address` can now find an address for a diversifier
  index outside the valid transparent range if you aren't requesting a
  transparent receiver.

## [0.1.1] - 2024-03-04

### Added
- `zcash_keys::keys::UnifiedAddressRequest::all`

### Fixed
- A missing application of the `sapling` feature flag was remedied;
  prior to this fix it was not possible to use this crate without the
  `sapling` feature enabled.

## [0.1.0] - 2024-03-01
The entries below are relative to the `zcash_client_backend` crate as of
`zcash_client_backend 0.10.0`.

### Added
- `zcash_keys::address` (moved from `zcash_client_backend::address`). Further
  additions to this module:
  - `UnifiedAddress::{has_orchard, has_sapling, has_transparent}`
  - `UnifiedAddress::receiver_types`
  - `UnifiedAddress::unknown`
- `zcash_keys::encoding` (moved from `zcash_client_backend::encoding`).
- `zcash_keys::keys` (moved from `zcash_client_backend::keys`). Further
  additions to this module:
  - `AddressGenerationError`
  - `UnifiedAddressRequest`
- A new `orchard` feature flag has been added to make it possible to
  build client code without `orchard` dependendencies.
- `zcash_keys::address::Address::to_zcash_address`

### Changed
- The following methods and enum variants have been placed behind an `orchard`
  feature flag:
  - `zcash_keys::address::UnifiedAddress::orchard`
  - `zcash_keys::keys::DerivationError::Orchard`
  - `zcash_keys::keys::UnifiedSpendingKey::orchard`
- `zcash_keys::address`:
  - `RecipientAddress` has been renamed to `Address`.
  - `Address::Shielded` has been renamed to `Address::Sapling`.
  - `UnifiedAddress::from_receivers` no longer takes an Orchard receiver
    argument unless the `orchard` feature is enabled.
- `zcash_keys::keys`:
  - `UnifiedSpendingKey::address` now takes an argument that specifies the
    receivers to be generated in the resulting address. Also, it now returns
    `Result<UnifiedAddress, AddressGenerationError>` instead of
    `Option<UnifiedAddress>` so that we may better report to the user how
    address generation has failed.
  - `UnifiedSpendingKey::transparent` is now only available when the
    `transparent-inputs` feature is enabled.
  - `UnifiedFullViewingKey::new` no longer takes an Orchard full viewing key
    argument unless the `orchard` feature is enabled.

### Removed
- `zcash_keys::address::AddressMetadata`
  (use `zcash_client_backend::data_api::TransparentAddressMetadata` instead).
