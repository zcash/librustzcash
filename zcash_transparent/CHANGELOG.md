# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Future releases are
indicated by the `PLANNED` status in order to make it possible to correctly
represent the transitive `semver` implications of changes within the enclosing
workspace.

## [Unreleased]

## [0.13.1] - 2026-12-16

### Added
- `zcash_transparent::builder::PqSigner::held_keys`
- `zcash_transparent::bundle::pq`:
  - `SpendBody`
  - `threshold::{ThresholdBody, ThresholdBodyError, NotEnoughSignatures, MAX_KEYS, MIN_KEYS}`
- `zcash_transparent::pczt`:
  - `PqInput::{append_signature_by, signature_status, signer_body, spend_body}`
  - `PqSignatureStatus`
  - `ParseError::WrongPqBody`
  - `SpendFinalizerError::{InvalidPqSignature, MissingPqSignatures}`
  - `VerifyError::{InvalidThresholdBody, PqBodyHasSeveralKeys, UnsortedThresholdKeys}`
  - `impl core::fmt::Display` and `impl core::error::Error` for `SignerError`,
    `SpendFinalizerError` and `VerifyError`
- Behind the `test-dependencies` feature flag:
  - `zcash_transparent::bundle::pq::testing::arb_input_script_error`
  - `zcash_transparent::bundle::pq::threshold::testing::{arb_threshold_body, arb_threshold_body_error, threshold_body_in_order}`

### Changed
- Migrated to `zcash_script 0.7.1`.
- `zcash_transparent::bundle::pq::InputScriptError` is now a re-export of
  `zcash_script::pq::InputScriptError`, which has the same variants.
- `zcash_transparent::pczt::PqInput`:
  - `single_key` now returns `VerifyError::PqBodyHasSeveralKeys` for an input whose body is a threshold body. Before, it returned `VerifyError::UnsupportedPqBody`.
  - `single_key` now returns `VerifyError::InvalidThresholdBody` for an input whose body is a script of the threshold template with an invalid key count, a repeated key or an invalid threshold. Before, it returned `VerifyError::UnsupportedPqBody`.
  - `append_signature` now returns `SignerError::InvalidInput(VerifyError::PqBodyHasSeveralKeys)` for a threshold body, and `SignerError::InvalidInput(VerifyError::InvalidThresholdBody(_))` for an invalid script of the threshold template. Before, it returned `SignerError::InvalidInput(VerifyError::UnsupportedPqBody)` for both.
- `zcash_transparent::pczt::Bundle::finalize_pq_spends` now returns
  `SpendFinalizerError::InvalidPqSignature` for a stored signature that does not verify,
  and `SpendFinalizerError::MissingPqSignatures` for an input with too few signatures.
  Each error names the PQ input. Before, the method returned
  `SpendFinalizerError::InvalidSignature` and `SpendFinalizerError::MissingSignature`.
- `zcash_transparent::pczt::SignatureStatusError` now prints the `SignerError` of
  `Unsignable` and the `SpendFinalizerError` of `Unfinalizable` with `Display`
  instead of `Debug`, and `Error::source` returns them. Before, `source` returned
  `None` for every variant.

### Fixed
- `zcash_transparent::sighash::SighashPolicy::permits` now returns `false` for a `SighashType` from `SighashType::from_raw` whose byte is not a ZIP 244 sighash type, instead of panicking (in debug builds) or reading the bit of a defined type (in release builds). `SighashPolicy::permitting` ignores such a type.
- `zcash_transparent::pczt::Bundle::finalize_pq_spends` now leaves every PQ input
  unchanged when it returns an error. Before, each PQ input before the failing input
  had its `input_script` set.
- `zcash_transparent::pczt::{PqInput::parse, PqOutput::parse}` now return `ParseError::WrongPqBody` when the body is present and the commitment of the coin is not the commitment to the body. They accepted such a coin before.
## [0.13.1-keystone.0] - 2026-12-17

This is a backport of `zcash_transparent 0.13.1` for Keystone.

### Changed
- Migrated to `secp256k1 0.29`, `bip32 =0.6.0-pre.1`,
  and `zcash_script =0.7.1-keystone.0`.
- `builder::TransparentSignatureContext` borrows the verification context.
  Pass a `&secp256k1::Secp256k1<secp256k1::VerifyOnly>` as the final argument
  to `Bundle::prepare_transparent_signatures`.
- `pczt::Input::{sign, sign_with_sighash_policy, try_sign_with_sighash_policy}`
  take a signing context after the secret key. The corresponding
  `append_signature`, `append_signature_with_sighash_policy`, and
  `try_append_signature_with_sighash_policy` methods take a verification
  context after the signature. Each method has a new first type parameter
  for the context.
## [0.13.0] - 2026-12-14

### Added
- `zcash_transparent::bundle::pq`, which holds post-quantum (PQ) transparent
  inputs and outputs. Within it:
  - `Output::{verify_spend, spend_sigop_count}`, the `verification` module and
    `bonsai::PublicKey::verify` are behind the `pq-verification` feature flag.
  - `bonsai::{SigningKey, SigningSecret}` are behind the `pq-signing` feature
    flag.
  - The `testing` and `bonsai::testing` modules are behind the
    `test-dependencies` feature flag.
- A `pq-verification` feature flag, which enables verification of spends of
  PQ transparent outputs with the draft Bonsai signature scheme of ZIP 274.
- A `pq-signing` feature flag, which enables `pq-verification` and a signer
  for the draft Bonsai signature scheme of ZIP 274.
- A `multicore` feature flag, which generates high-volume Bonsai keys on every
  available thread.
- `zcash_transparent::bundle`:
  - `Bundle::{from_parts, from_legacy_parts, vin, vout, authorization,
    pq_inputs, pq_outputs, prevouts, output_values, outputs_with_index, output,
    input_count, output_count, has_inputs, is_empty, has_pq, pq_output_index,
    map_authorization_with}`
  - `Bundle::try_apply_signatures`, for unauthorized transparent bundles.
  - `OutputRef`
  - `TxIn::map_script_sig`
  - `testing::arb_v7_bundle`
- `zcash_transparent::builder`:
  - `PqInputInfo`, `PqInputError`, `SingleKeyBody` and
    `TransparentBuilder::{add_pq_input, pq_inputs}` (behind the
    `transparent-inputs` feature flag)
  - `TransparentBuilder::{add_pq_output, pq_outputs, has_pq}`
  - `PqSigner`, `PqSigningRequest`, `PqSigningOutcome` and `NoPqKeys`
  - `impl<S: PqSigner + ?Sized> PqSigner for &S` and
    `impl<S: PqSigner + ?Sized> PqSigner for Box<S>`
  - `impl From<core::convert::Infallible> for Error`
- `zcash_transparent::sighash`:
  - `TransparentSigningContext`
  - `SignablePqInput` and `SignableTransparentInput`
  - `SignableInput::{from_inputs, prevout, sequence}`
- `zcash_transparent::pczt`:
  - `PqInput`, `PqOutput` and `PqKeyOrigin`
  - `MIN_PQ_KEY_PATH_ELEMENTS` and `MAX_PQ_KEY_PATH_ELEMENTS`
  - `Bundle::{signing_context, pq_inputs, pq_outputs, pq_inputs_mut,
    pq_outputs_mut, parse_with_pq}`
  - `Input::{try_sign_with_sighash_policy,
    try_append_signature_with_sighash_policy, try_signature_status}`
  - `Input::signature_status`, `SignatureStatus` and `SignatureStatusError`
    (behind the `transparent-inputs` feature flag)
  - `Input::{partial_signatures_mut, set_sighash_type}` (behind the
    `test-dependencies` feature flag)
  - `ParseError::{InvalidPqFormat, InvalidPqScheme}`
  - `core::fmt::Display` and `core::error::Error` implementations for
    `ParseError`
  - `UpdaterError::{UnsupportedPqCoin, WrongPqBody, PqKeyNotInBody,
    InvalidPqOrigin}`
  - `TxExtractorError::{MissingPqScriptSig, NullPqPrevout,
    UnsupportedPqProtocol}`
  - Behind the `pq-verification` feature flag:
    - `Bundle::finalize_pq_spends`
    - `Updater::{update_pq_input_with, update_pq_output_with}`,
      `PqInputUpdater` and `PqOutputUpdater`
    - `PqKeyOrigin::check`, `pq_key_in_body`, `supported_pq_coin`,
      `verify_pq_metadata` and `PqMetadataError`
    - `VerifyError::{UnsupportedPqCoin, WrongPqBody, MissingPqBody,
      UnsupportedPqBody}`
    - `SpendFinalizerError::{InvalidPqDigestCount, InvalidPqBody,
      InvalidPqInputScript}`

### Changed
- Migrated to `zcash_script 0.7.0`.
- MSRV is now 1.91.
- `zcash_transparent::bundle::Bundle` has separate PQ input and output lists,
  and its fields are crate-private. Use `Bundle::from_parts` with all four
  lists, or `Bundle::from_legacy_parts` for legacy-only data. Use the accessors
  to read fields, and `Bundle::map_authorization_with` to replace the
  authorization without dropping effects.
- `zcash_transparent::bundle::EffectsOnly` is a unit marker. It has no type
  parameter, holds no previous outputs, and no longer implements
  `sighash::TransparentAuthorizingContext`. Use
  `sighash::TransparentSigningContext` to supply previous outputs separately.
  `pczt::Bundle::extract_effects` now returns a `Bundle<EffectsOnly, V>`.
- `zcash_transparent::sighash::TransparentAuthorizingContext`:
  - no longer requires `bundle::Authorization`;
  - replace `input_amounts` and `input_scriptpubkeys` with `spent_outputs`,
    which borrows each legacy outpoint and its complete previous output, in
    input order. Implement `spent_pq_outputs` to supply each PQ outpoint and
    its previous output, in PQ input order; its default supplies none.
  - Both methods return `impl ExactSizeIterator`, so the trait is no longer
    dyn-compatible. Replace trait objects with generic parameters or
    `impl TransparentAuthorizingContext`.
- `zcash_transparent::builder::Error` is now `#[non_exhaustive]`, and has the
  new variants `UnsupportedPq`, `UnsupportedPcztPqScheme`,
  `InputOutpointMismatch`, `PqInputOutpointMismatch`, `InvalidPqSignature` and
  `PqSignatureCountMismatch`.
- `zcash_transparent::pczt::{VerifyError, UpdaterError, SpendFinalizerError,
  TxExtractorError}` are now `#[non_exhaustive]`. Add fallback arms to
  exhaustive matches.
- `zcash_transparent::builder::TransparentBuilder::build_for_pczt` now returns
  `Result<Option<pczt::Bundle<V>>, builder::Error>`. The returned bundle
  includes the PQ inputs and outputs. The method returns
  `builder::Error::UnsupportedPcztPqScheme` for a PQ input or a PQ output whose
  signature scheme is not Bonsai.
- `zcash_transparent::bundle::Bundle::<builder::Unauthorized<V>, V>::apply_signatures`
  takes a third argument, `pq_signer: &S` with `S: builder::PqSigner + ?Sized`,
  and requires `builder::Error: From<S::Error>`. It passes its
  `calculate_sighash` callback a `sighash::SignableTransparentInput<V>` instead
  of a `sighash::SignableInput<V>`; a legacy input arrives as
  `SignableTransparentInput::Legacy`. It signs each PQ input that spends a
  Bonsai coin through a single-key body, and returns
  `builder::Error::UnsupportedScript` for any other PQ input. A caller without
  PQ inputs passes `&builder::NoPqKeys`.
- `zcash_transparent::bundle::Bundle::<builder::Unauthorized<V>, V>::prepare_transparent_signatures`
  returns `builder::Error::UnsupportedPq` for a bundle that has PQ inputs.
- `zcash_transparent::pczt::Unbound<V>` now has
  `zcash_transparent::address::Script` as its `Authorization::ScriptSig` type,
  instead of `zcash_script::script::Sig`.

### Fixed
- `zcash_transparent::builder` rejects inputs that do not match their signing
  records before calculating signature hashes.
- `zcash_transparent::pczt::Bundle::{finalize_spends, finalize_spends_with_sighash_policy}`
  no longer clear the `required_time_lock_time` and `required_height_lock_time`
  fields of the inputs that they finalize. The transaction extracted from a
  finalized PCZT now has the lock time that its signatures commit to.
## [0.12.0] - 2026-11-26

### Added
- `zcash_transparent::builder::TransparentBuilder::add_script_output`

### Changed
- `zcash_transparent` no longer enables the following features of its
  dependencies. A crate that relied on one being enabled through
  `zcash_transparent` must now enable it directly.
  - `bip32/secp256k1-ffi`, previously enabled by `transparent-inputs`.
  - `zcash_script/descriptor`, previously always enabled.
  - `zcash_protocol/test-dependencies`, previously enabled by
    `test-dependencies`.
- `zcash_transparent::pczt::Input::prevout_txid` now returns `&[u8; 32]`
  instead of `&zcash_protocol::TxId`. Wrap it with
  `zcash_protocol::TxId::from_bytes` where a `TxId` is needed.
- The value of a transparent output is now a type parameter `V` instead of
  `zcash_protocol::value::Zatoshis`. Callers that used `Zatoshis` write it as
  the parameter, for example `TxOut<Zatoshis>` and `Bundle<A, Zatoshis>`. The
  following items gained the parameter:
  - `zcash_transparent::bundle::{TxOut, Bundle, EffectsOnly}`
  - `zcash_transparent::builder::{TransparentBuilder, TransparentInputInfo,
    Unauthorized, TransparentSignatureContext}`
  - `zcash_transparent::sighash::{SignableInput, TransparentAuthorizingContext}`
  - `zcash_transparent::pczt::{Bundle, Input, Output, Unbound, Updater,
    InputUpdater, OutputUpdater}`
- A value type `V` that implements `Copy` and `core::fmt::Debug` can be used
  with every item in the crate. `zcash_transparent::pczt::{Input, Output}::parse`
  additionally require `V: TryFrom<u64>`. `zcash_protocol::value::Zatoshis`
  satisfies all three.
- `zcash_transparent::bundle::testing::{arb_txout, arb_bundle}` take a strategy
  for the output value as an argument.

### Removed
- The transaction wire codecs. Use the functions in
  `zcash_primitives::transaction::components::transparent` instead:
  - `zcash_transparent::bundle::OutPoint::{read, write}` are replaced by
    `read_outpoint` and `write_outpoint`.
  - `zcash_transparent::bundle::TxIn::<Authorized>::{read, write}` are replaced
    by `read_txin` and `write_txin`.
  - `zcash_transparent::bundle::TxOut::{read, write}` are replaced by
    `read_txout` and `write_txout`.
  - `zcash_transparent::address::Script::{read, write, serialized_size}` are
    replaced by `read_script`, `write_script` and `script_serialized_size`.
- `zcash_transparent::builder::p2sh_input_serialized_len`. Use
  `zcash_primitives::transaction::fees::transparent::p2sh_input_serialized_len`.
- `zcash_transparent::builder::TransparentInputInfo::serialized_len`. For fee
  computation, use
  `zcash_primitives::transaction::fees::transparent::InputView::serialized_size`.
  It returns an `InputSize` instead of an `Option<usize>`, with
  `InputSize::Unknown` in place of `None`. For a P2PKH input it returns the
  ZIP 317 standard size of 150 bytes, where `serialized_len` returned an upper
  bound of 149 bytes.
- `zcash_transparent::zip48`. The module is now
  `zcash_keys::keys::transparent::zip48`, with the same items. It requires the
  `transparent-inputs` feature of `zcash_keys`.
- `zcash_transparent::keys`. Every item is now in
  `zcash_keys::keys::transparent` under the same name. `AccountPrivKey`,
  `AccountPubKey`, `IncomingViewingKey`, `ExternalIvk`, `InternalIvk` and
  `EphemeralIvk` require the `transparent-inputs` feature of `zcash_keys`. The
  other items require any one of its `orchard`, `sapling` or
  `transparent-inputs` features.
- `zcash_transparent::pczt::Bip32Derivation::{extract_bip_44_fields,
  extract_zip_48_fields}`. Use the free functions
  `zcash_keys::keys::transparent::{extract_bip_44_fields,
  extract_zip_48_fields}`, which take the derivation as their first argument.
  They require any one of the `orchard`, `sapling` or `transparent-inputs`
  features of `zcash_keys`.
- Coinbase transaction support. Use `zcash_primitives::transaction::coinbase`:
  - `zcash_transparent::coinbase` (the module, its constants and `Error`) is
    now `zcash_primitives::transaction::coinbase`.
  - `zcash_transparent::builder::Coinbase` is now
    `zcash_primitives::transaction::coinbase::Coinbase`.
  - `zcash_transparent::bundle::TxIn::<Coinbase>::coinbase` is replaced by
    `zcash_primitives::transaction::coinbase::coinbase_input`.
  - `zcash_transparent::builder::TransparentBuilder::build_coinbase` is
    removed; build coinbase transactions with
    `zcash_primitives::transaction::builder::BuildConfig::Coinbase`, or
    construct the transparent bundle directly from
    `zcash_primitives::transaction::coinbase::coinbase_input` and
    `TransparentBuilder::outputs`.
  - `zcash_transparent::bundle::Bundle::is_coinbase` is replaced by
    `zcash_primitives::transaction::coinbase::is_coinbase`, which takes the
    transaction rather than its transparent bundle.
- `zcash_transparent::bundle::Bundle::value_balance`. Use
  `zcash_primitives::transaction::components::transparent::value_balance`,
  which takes the bundle as its first argument.
- `zcash_transparent::builder::TransparentBuilder::value_balance`. Compute it
  as the sum of `TransparentInputInfo::coin().value()` over
  `TransparentBuilder::inputs`, minus the sum of `TxOut::value` over
  `TransparentBuilder::outputs`. `inputs` exists only with the
  `transparent-inputs` feature; without it the builder has no inputs.
- `zcash_transparent::builder::TransparentBuilder::add_null_data_output`. Use
  `zcash_primitives::transaction::builder::Builder::add_transparent_null_data_output`,
  or build the `OP_RETURN` script and pass it to
  `TransparentBuilder::add_script_output`.
- `zcash_transparent::builder::Error::NullDataTooLong`. The error is now
  `zcash_primitives::transaction::builder::Error::NullDataTooLong`.
- `zcash_transparent::bundle::OutPoint::txid`. Use
  `zcash_protocol::TxId::from_bytes(*outpoint.hash())`.
- `zcash_transparent::util::sha256d`. The module is now
  `zcash_primitives::transaction::util::sha256d`, with the same items.

## [0.11.1] - 2026-11-12

### Changed
- `zcash_transparent::address::Script::{read, write}` now read and write the
  script bytes in bulk, rather than making one call to the underlying reader or
  writer per byte.

## [0.11.0] - 2026-10-21

### Added
- `zcash_transparent::keys::ShieldingOvks`
- `zcash_transparent::sighash::SighashPolicy`
- `zcash_transparent::pczt`:
  - `Input::sign_with_sighash_policy`
  - `Input::append_signature_with_sighash_policy`
  - `Input::with_signable_input_with_sighash_policy`
  - `Bundle::finalize_spends_with_sighash_policy`
- `zcash_transparent::keys::IncomingViewingKey::derive_pubkey`
- `zcash_transparent::zip48::P2shKey`
- `zcash_transparent::zip48::P2shFullViewingKey`
- `zcash_transparent::zip48::P2shIncomingViewingKey`
- `zcash_transparent::zip48::P2shViewingKeyError`

### Changed
- MSRV is now 1.89
- Migrated to `bip32 0.6`, `secp256k1 0.33`, `zcash_protocol 0.11.0`,
  `zcash_script 0.6`, and `zip32 0.3`.
- `zcash_transparent` no longer depends on `zcash_address`.
- `zcash_transparent::builder::TransparentSignatureContext` no longer has
  lifetime or type parameters, and
  `zcash_transparent::bundle::Bundle<Unauthorized>::prepare_transparent_signatures`
  no longer takes a `secp256k1::Secp256k1` context argument.
- `zcash_transparent::keys::AccountPubKey::ovks_for_shielding` now returns
  `ShieldingOvks` instead of `(InternalOvk, ExternalOvk)`. Read each key from
  `ShieldingOvks::internal` or `ShieldingOvks::external` instead of by tuple
  position.
- `zcash_transparent::pczt`:
  - `Input::sign` and `Input::append_signature` no longer take a
    `secp256k1::Secp256k1` context argument.
  - `Input::sign` and `Input::append_signature` now check that the input's
    `redeem_script` is the script its `script_pubkey` commits to before signing,
    and sign only for `SighashType::ALL`. Use `Input::sign_with_sighash_policy` or
    `Input::append_signature_with_sighash_policy` to permit other sighash types.
  - `Input::with_signable_input` now applies those same checks, and returns
    `Result<T, SignerError>` instead of `T`. Use
    `Input::with_signable_input_with_sighash_policy` to permit other sighash types.
  - `Bundle::finalize_spends` now requires every partial signature it uses to end
    in a sighash-type byte matching its input's `sighash_type`, and finalizes only
    `SighashType::ALL` signatures. Signatures that are discarded rather than placed
    into a `script_sig` are not checked, so that a Combiner cannot block
    finalization by contributing junk. Use
    `Bundle::finalize_spends_with_sighash_policy` to permit other sighash types.
  - `SignerError` has added variants:
    - `DisallowedSighashType`
    - `InvalidInput`
  - `SpendFinalizerError` has added variants:
    - `DisallowedSighashType`
    - `MismatchedSighashType`

### Removed
- `zcash_transparent::address::TransparentAddress::to_zcash_address`. Use
  `zcash_keys::address::Receiver::Transparent(addr).to_zcash_address(net)`
  instead.
- The `zcash_address::TryFromAddress` impl for
  `zcash_transparent::address::TransparentAddress`, which enabled
  `ZcashAddress::convert::<TransparentAddress>()`. Use
  `ZcashAddress::convert_if_network::<zcash_keys::address::Address>(net)` and
  match `Address::Transparent` instead.

### Fixed
- Iterating over a `zcash_transparent::keys::NonHardenedChildRange` whose start
  is not less than its end now yields no indices. It previously yielded the
  start index.

## [0.11.0-keystone.0] - 2026-11-10

This is a backport release to enable downstream users that cannot yet
upgrade from `secp256k1 0.29` to adapt to NU7 and otherwise take advantage of
features supported by `zcash_transparent 0.11.0`.

### Changed
- This release has the following differences from `zcash_transparent 0.11.0`:
  - It depends on `bip32 =0.6.0-pre.1`, `secp256k1 0.29`, and
    `zcash_script 0.4`, in place of `bip32 0.6`, `secp256k1 0.33`, and
    `zcash_script 0.6`.
  - `zcash_transparent::builder::TransparentSignatureContext` has a lifetime
    parameter and a `secp256k1::Verification` type parameter, and
    `zcash_transparent::bundle::Bundle<Unauthorized>::prepare_transparent_signatures`
    takes a `&secp256k1::Secp256k1<secp256k1::VerifyOnly>` context as its
    final argument.
  - `zcash_transparent::pczt::Input::{sign, sign_with_sighash_policy,
    append_signature, append_signature_with_sighash_policy}` take a
    `&secp256k1::Secp256k1` context argument after the signing key or
    signature argument.

## [0.10.0] - 2026-07-23

### Changed
- `zcash_transparent::pczt::ParseError` has a new `InvalidPartialSignature`
  variant. The `ParseError` enum is now marked `#[non_exhaustive]`.

### Fixed
- `zcash_transparent::pczt` spend finalization no longer panics on a
  `partial_signatures` entry larger than the maximum script push-value size.
  Such entries are now rejected at parse time.

## [0.9.0] - 2026-07-09

### Changed
- Migrated to `zcash_protocol 0.10.0`, `zcash_address 0.13.0`.

## [0.9.0-pre.0] - 2026-06-30

### Added
- `transparent::bundle::OutPoint` now implements `std::hash::Hash`.

### Changed
- MSRV is now 1.88
- Migrated to `zcash_protocol 0.10.0-pre.0`, `zcash_address 0.13.0-pre.0`.

### Changed
- `zcash_transparent::zip48::FullViewingKey::standard` now takes its `threshold`
  argument as a `NonZeroU8` instead of a `u8`. This makes the
  threshold-must-be-nonzero invariant explicit in the type and unrepresentable
  by construction. Previously a zero threshold was accepted, producing a 0-of-N
  (anyone-can-spend) P2SH multisig redeem script.

## [0.8.0] - 2026-06-02

### Changed
- Migrated to `zcash_protocol 0.9.0`, `zcash_address 0.12.0`.

### Fixed
- Updated to crate versions that fix an Orchard soundness vulnerability
  (GHSA-ww9q-8r59-xv46) and Orchard non-canonical proof size issue
  (GHSA-2x4w-pxqw-58v9).

## [0.7.0] - 2026-04-23

### Added
- `zcash_transparent::util::hash160` module
- `zcash_transparent::util::sha256d` (moved from
  `zcash_primitives::transaction::util::sha256d`)
- `zcash_transparent::address::TransparentAddress::from_script_kind`
- `zcash_transparent::bundle::TxOut::script_kind`
- `zcash_transparent::pczt`:
  - `Input::with_signable_input`
  - `Input::append_signature`
- `impl core::error::Error` for:
  -` zcash_transparent::builder::Error`
  - `zcash_transparent::coinbase::Error`
- `zcash_transparent::builder::SpendInfo`
- `zcash_transparent::builder::TransparentInputInfo::{from_parts, spend_info}`
- `zcash_transparent::builder::Builder::add_p2pkh_input`
- `impl {PartialEq, Eq} for zcash_transparent::keys::AccountPubKey` (compares
  chain code and public key only; BIP 32 derivation metadata is ignored since
  it is not preserved by the UFVK encoding)
- `impl {PartialEq, Eq} for zcash_transparent::keys::ExternalIvk`
- `impl Hash for zcash_transparent::keys::TransparentKeyScope`
- `zcash_transparent::builder::p2sh_input_serialized_len`

### Changed
- MSRV is now 1.85.1.
- Migrated to `zcash_encoding 0.4`, `zcash_protocol 0.8`, `zcash_address 0.11`.
- Migrated from the yanked `core2` crate to `corez 0.1.1`.
- `zcash_transparent::sighash::SignableInput::from_parts` now validates the
  referenced transparent input index against `&Bundle<_>` and returns
  `Result<_, InvalidInputIndex>`.
- `zcash_transparent::builder::TransparentBuilder::add_p2sh_input` is no longer
  restricted to the PCZT workflow; `Bundle::apply_signatures`,
  `Bundle::prepare_transparent_signatures`, and
  `TransparentSignatureContext::finalize_signatures` now support P2SH (multisig)
  inputs.
- `zcash_transparent::pczt`:
  - `Bundle::extract` now takes its `self` argument by reference.
  - `SignerError` has added variants:
    - `InvalidExternalSignature`
    - `MissingPreimage`
    - `UnsupportedPubkey`
- `zcash_transparent::builder::Builder::add_input` now takes a `TransparentInputInfo`
  instead of its constituent parts. Use `Builder::add_p2pkh_input` if you need the
  previous API.

### Fixed
- `Debug` output for `zcash_transparent::keys::{AccountPrivKey,
  AccountPubKey, ExternalIvk, InternalIvk, EphemeralIvk, InternalOvk,
  ExternalOvk}` now redacts key material.
- `Debug` output for `zcash_transparent::zip48::{AccountPrivKey}`
  now redacts the embedded extended key material.

## [0.6.4] - 2026-04-16

### Added
- `zcash_transparent::sighash::SighashType::from_raw`

## [0.6.3] - 2025-12-17

### Added
- `zcash_transparent::zip48`:
  - `FullViewingKey::derive_matching_account_priv_key`

### Changed
- Enabling the `std` feature now enables `zcash_address/std`, `zcash_script/std`,
  and `secp256k1?/std`. This change is intended to improve the ergonomics for
  downstream users of this crate, to eliminate the need for users to manually
  enable the `std` feature of those dependencies.

## [0.6.2] - 2025-12-12

### Added
- `zcash_transparent`:
  - `builder`:
    - `Coinbase` marker type
    - `impl Authorization for Coinbase`
    - `impl MapAuth<Coinbase, Authorized> for Coinbase`
    - `impl TransparentAuthorizingContext for Coinbase`
    - `TransparentBuilder::build_coinbase`
    - `std::error::Error for Error` when the `std` feature is enabled.
  - `bundle`:
    - `Outpoint::NULL`
    - `TxIn::<builder::Coinbase>::coinbase`
  - `coinbase` module, containing helpers for constructing coinbase transactions.

## [0.6.1] - 2025-10-27

### Added
- `zcash_transparent::address::TransparentAddress::to_zcash_address`
- `zcash_transparent::pczt`:
  - `Bip32Derivation::extract_zip_48_fields`
- `zcash_transparent::zip48` module, behind the `transparent-inputs` feature flag.

## [0.6.0] - 2025-10-02

### Added
- `zcash_transparent::builder`:
  - `TransparentBuilder::add_p2sh_input` (only for use in combination with
    `TransparentBuilder::build_for_pczt`).
  - `TransparentInputInfo::serialized_len`

### Changed
- Migrated to `zcash_protocol 0.7`, `zcash_address 0.10`
- `zcash_transparent::pczt`:
  - `Input::sign` now returns `SignerError::WrongSpendingKey` if the provided
    signing key is not involved with the input in any way we can detect.
  - `Bundle::finalize_spends` can now finalize P2MS inputs.
  - `SpendFinalizerError` has added variants:
    - `MissingRedeemScript`
    - `RedeemScriptTooLong`
    - `InvalidSignature`
    - `UncompressedPubkeyInScript`
    - `UnsupportedRedeemScript`

## [0.5.0] - 2025-09-25

### Added
- `zcash_transparent::address`:
  - `TransparentAddress::from_script_from_chain`
  - `TransparentAddress::from_script_pubkey`
  - `impl From<zcash_script::script::FromChain> for Script`
  - `impl From<zcash_script::script::PubKey> for Script`
  - `impl From<zcash_script::script::Sig> for Script`
- `zcash_transparent::builder`:
  - `TransparentBuilder::add_null_data_output`
  - `Bundle<Unauthorized>::prepare_transparent_signatures` to initialize the signing context.
  - `TransparentSignatureContext` struct for staged application of external signatures.
- `zcash_transparent::bundle`:
  - `TxIn::from_parts`
  - `TxIn::{prevout, script_sig, sequence}` accessor methods.
  - `TxOut::{value, script_pubkey}` accessor methods.
  - `testing::{arb_script_pubkey, arb_script_sig}`

### Changed
- `zcash_transparent::address`:
  - `Script` now wraps a `zcash_script::script::Code` instead of a bare `Vec<u8>`.
  - `TransparentAddress::script` now returns `zcash_script::script::PubKey`
    instead of `Script`.
- `zcash_transparent::builder`:
  - `Error` has added variants:
    - `UnsupportedScript`
    - `NullDataTooLong`
    - `InputCountMismatch`
    - `InvalidExternalSignature { sig_index: usize }`
    - `DuplicateSignature`
    - `MissingSignatures`
  - `testing::arb_script` (use `arb_script_pubkey` or `arb_script_sig` instead).
- `zcash_transparent::pczt`:
  - `InputUpdater::set_redeem_script` now takes `zcash_script::script::FromChain`
    instead of `Script`.
  - `OutputUpdater::set_redeem_script` now takes `zcash_script::script::Redeem`
    instead of `Script`.
  - `ParseError` has added variants:
    - `InvalidRedeemScript`
    - `InvalidScriptPubkey`
    - `InvalidScriptSig`

### Deprecated
- `zcash_transparent::bundle`:
  - `TxIn::{prevout, script_sig, sequence}` public fields (use the new accessor
    methods instead).
  - `TxOut::{value, script_pubkey}` public fields (use the new accessor methods
    instead).

### Removed
- `zcash_transparent::address`:
  - `Script::address` (use `TransparentAddress::from_script_from_chain` or
    `TransparentAddress::from_script_pubkey` instead).

## [0.4.0] - 2025-07-31

### Added
- `zcash_transparent::address::TransparentAddress::from_pubkey`

### Changed
- Migrated to `zcash_protocol 0.6`, `zcash_address 0.9`
- The type of `zcash_transparent::bundle::Bundle::value_balance` has changed.
  The closure provided to this method for input retrieval can now indicate that
  an input for the given outpoint is not available, and `value_balance` will
  return `Ok(None)` when this is the case.

### Removed
- Removed deprecated method `zcash_transparent::keys::pubkey_to_address`;
  use `zcash_transparent::address::TransparentAddress::from_pubkey` instead.

## [0.3.0] - 2025-05-30

### Changed
- Migrated to `zcash_address 0.8`.

## [0.2.3] - 2025-04-04

### Added
- `zcash_transparent::sighash::SignableInput::from_parts`

## [0.2.2] - 2025-04-02

### Added
- `zcash_transparent::keys::NonHardenedChildRange`
- `zcash_transparent::keys::NonHardenedChildIter`
- `zcash_transparent::keys::NonHardenedChildIndex::const_from_index`

## [0.2.1] - 2025-03-19

### Added
- `zcash_transparent::keys::NonHardenedChildIndex::saturating_sub`
- `zcash_transparent::keys::NonHardenedChildIndex::saturating_add`
- `zcash_transparent::keys::NonHardenedChildIndex::MAX`
- `impl From<NonHardenedChildIndex> for zip32::DiversifierIndex`
- `impl TryFrom<zip32::DiversifierIndex> for NonHardenedChildIndex`
- `impl {PartialOrd, Ord} for NonHardenedChildIndex`

## [0.2.0] - 2025-02-21

### Fixed
- `zcash_transparent::keys::AccountPubKey::derive_pubkey_at_bip32_path` now
  returns the correct result for valid paths instead of an error or panic.

### Added
- `zcash_transparent::pczt::Bip32Derivation::extract_bip_44_fields`

### Changed
- MSRV is now 1.81.0.
- Migrated to `bip32 =0.6.0-pre.1`, `secp256k1 0.29`, `zcash_encoding 0.3`,
  `zcash_protocol 0.5`, `zcash_address 0.7`.

## [0.1.0] - 2024-12-16

The entries below are relative to the `zcash_primitives` crate as of the tag
`zcash_primitives-0.20.0`.

### Added
- `zcash_transparent::keys::AccountPubKey::derive_pubkey_at_bip32_path`
