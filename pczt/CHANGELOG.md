# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Future releases are
indicated by the `PLANNED` status in order to make it possible to correctly
represent the transitive `semver` implications of changes within the enclosing
workspace.

## [Unreleased]

## [0.12.0-pre.0] - 2026-12-31

### Added
- `pczt::zip48::pq::PqPolicyError::WrongPolicyNetwork`
- The `test-dependencies` feature, which exposes
  `pczt::testing::{empty_pczt, arb_empty_pczt, empty_v7_pczt}`
- In builds with the `rustc` flag
  `--cfg zcash_unrecognized_consensus_branch="allow"`:
  - `pczt::roles::signer::Signer::new_allowing_unrecognized_branch`
  - `pczt::roles::low_level_signer::Signer::new_allowing_unrecognized_branch`
  - `pczt::roles::verifier::Verifier::new_allowing_unrecognized_branch`

### Changed
- Migrated to `zcash_protocol 0.13.0-pre.0`, `zcash_address 0.16.0-pre.0`,
  `zcash_primitives 0.33.0-pre.0`, `zcash_keys 0.19.0-pre.0`,
  `sapling-crypto 0.10.1`.
- MSRV is now 1.92.
- `pczt::zip48::pq::{verify_pq_policy, verify_pq_policy_bundle}` check the
  network of the policy against the wallet network and check for missing
  cosigner origins across disjoint child ranges.
- `pczt::Pczt::has_data_in_pool` reports the legacy transparent inputs and outputs
  only for `PoolType::LEGACY_TRANSPARENT`, and the post-quantum inputs and outputs
  only for `PoolType::ZIP273_TRANSPARENT`.

### Fixed
- The Prover, Updater, Verifier, Signer, low-level Signer, IO Finalizer, and
  Transaction Extractor roles now accept a Sapling bundle that has outputs but no
  spends and no anchor. These roles previously failed with `MissingAnchor` for such a
  bundle. A Sapling bundle with spends and no anchor still fails with
  `MissingAnchor`.
- `Pczt::parse` now returns `None` from `pczt.sapling().anchor()` for a v1-encoded
  Sapling bundle that has no spends and an all-zero anchor. It previously returned
  `Some([0; 32])`.
## [0.11.0] - 2026-12-16

### Added
- `zip-48` feature flag, which enables the `pczt::zip48` module and its `pq` submodule.
- `pq-key-request` feature flag, which enables the `pczt::pq_key_request` module and the
  role methods that use it.
- `pczt`:
  - `v3` module
  - `EncodingVersion::V3`
  - `PqSignatureStatusError`, `TransparentSignatureStatusError`, `ValidationError`
  - `Pczt::transparent_signing_context`
  - `Pczt::{pq_signature_status, transparent_signature_status, txid}`, with the
    `io-finalizer` or `signer` feature
  - `EncodingError::{InvalidPczt, InvalidV3Global, RequiresV3, UnresolvedOrchardFields}`
  - `ExtractError::{Digest, InvalidExpiryHeight, InvalidPczt, InvalidV7Flags,
    MissingExplicitFee, Sighash, TooManyPqSignatureIndices, TooManySignatureIndices,
    TransactionBalance, TransparentValueBalance, V7NotActivated}`
  - `ParseError::{InvalidPczt, InvalidV3Global, NonCanonical, TrailingData, UnsupportedTxVersion}`
- `pczt::common`:
  - `Global::{fee, zip233_amount}`
  - `impl LockTimeInput` for `pczt::transparent::PqInput` and for
    `zcash_transparent::pczt::PqInput<Zatoshis>`
- `pczt::sapling::Spend::{position, spend_auth_sig}`
- `impl core::fmt::Display` and `impl core::error::Error` for `pczt::sapling::ParseError`,
  `pczt::orchard::ParseError` and `pczt::roles::low_level_signer::OrchardParseError`
- `pczt::transparent`:
  - `PqInput`, `PqOutput`, `PqKeyOrigin`
  - `Bundle::{pq_inputs, pq_outputs}`
  - `impl From<zcash_transparent::pczt::PqKeyOrigin> for PqKeyOrigin`
- `pczt::roles::combiner::Error::{IncompatibleLockTimes, InvalidPczt}`
- `pczt::roles::creator`:
  - `Creator::{new_v7, new_v7_at, with_orchard_anchor, with_sapling_anchor, with_v7_amounts}`
  - `Error::{InvalidExpiryHeight, InvalidPczt, PqRequiresV7, UnrepresentableAmounts,
    UnsupportedSighashType, UnsupportedTxVersion, V7NotActivated, V7Required}`
  - `Error::{UnsupportedPqFormat, UnsupportedPqScheme}`, with the `zcp-builder` feature
- `pczt::roles::low_level_signer`:
  - `Error`
  - `Signer::answer_pq_key_requests`, with the `pq-key-request` feature
- `pczt::roles::redactor`:
  - `Redactor::{redact_pq_key_request, redact_pq_key_responses}`, with the
    `pq-key-request` feature
  - `sapling::SpendRedactor::clear_position`
  - `transparent::{PqInputRedactor, PqOutputRedactor}`
  - `transparent::TransparentRedactor::{redact_pq_input, redact_pq_inputs,
    redact_pq_output, redact_pq_outputs}`
- `pczt::roles::signer`:
  - `OutputIndex`, `PqSigningError`, `UserAddressError`
  - `Signer::{append_pq_signature, append_pq_signature_by, ironwood_sighash,
    orchard_sighash, pq_sighash, sapling_sighash, sign_pq, sign_pq_indices, sign_pq_keys}`
  - `Signer::answer_pq_key_requests`, with the `pq-key-request` feature
  - `Error::{NoSharedShieldedSighash, PqVerify, UnsupportedPqTransaction, UserAddress,
    WrongNetwork}`
- `pczt::roles::spend_finalizer::Error::{Extract, InvalidPczt, UnsupportedPqTransaction}`
- `pczt::roles::tx_extractor`:
  - `Error::{InvalidPczt, PqContextMismatch, PqSpend, Transaction, V7Consensus}`
  - `Error::is_v7_consensus_violation`
- `pczt::roles::updater`:
  - `WitnessUpdateError`
  - `Updater::request_pq_keys`, with the `pq-key-request` feature
  - `AnchorUpdateError::Witness`
  - `OrchardError::{AnchorUpdate, Witness}`
  - `SaplingError::{AnchorUpdate, Witness}`
  - `SpendWitnessUpdateError::{MismatchedPosition, Witness}`
  - `TransparentError::InvalidPczt`

### Changed
- Migrated to `orchard 0.17.0`, `sapling-crypto 0.10.0`, `zcash_primitives 0.32.1`,
  `zcash_protocol 0.12.1`, `zcash_script 0.7.1`, and `zcash_transparent 0.13.1`.
- MSRV is now 1.91.
- Feature flags:
  - The `signer` feature now enables the `zcash_address` and `zcash_keys` dependencies.
  - The `io-finalizer`, `signer` and `tx-extractor` features now enable
    `zcash_transparent/pq-verification`, which adds a dependency on `zpq-blake2-160`.
    The `transparent` feature does not enable it: a consumer that uses
    `zcash_transparent::pczt::{PqInputUpdater, PqOutputUpdater}` without one of those
    features enables `zcash_transparent/pq-verification` itself.
  - The `spend-finalizer` feature now enables the `io-finalizer` feature.
- These enums are now non-exhaustive; add fallback arms to exhaustive matches:
  - `pczt::{EncodingVersion, ParseError}`
  - `pczt::roles::{combiner::Error, creator::Error, low_level_signer::OrchardParseError,
    signer::Error, spend_finalizer::Error, tx_extractor::Error}`
  - `pczt::roles::updater::{OrchardError, SaplingError, TransparentError}`
- `pczt::roles::tx_extractor::Error` no longer implements `UnwindSafe` or
  `RefUnwindSafe`.
- `pczt::roles::{updater::Updater, verifier::Verifier, redactor::Redactor,
  prover::Prover, low_level_signer::Signer}::new` now return
  `Result<Self, ValidationError>`, and reject a PCZT that violates a transaction-wide
  invariant. `pczt::roles::creator::Creator::build_from_parts` returns
  `Result<Pczt, roles::creator::Error>` instead of `Option<Pczt>`. Converting a
  `v1::Pczt` to a `Pczt` uses `TryFrom` instead of `From`.
- The `sign_*_with` methods of `pczt::roles::low_level_signer::Signer` return
  `roles::low_level_signer::Error<E>`, which holds the error of the closure in `Custom`
  and exposes the underlying errors through `core::error::Error::source`.
- `pczt::roles::signer::Signer::new` takes the network of the signer, after the PCZT. It
  returns `Error::WrongNetwork` for a PCZT whose `Global.coin_type` is not the coin type
  of that network, and `Error::UserAddress` for an output whose `user_address` is not an
  address of that network that holds the receiver of the output, as ZIP 374 requires of
  a Signer. For a Sapling, Orchard or Ironwood output, it also returns
  `Error::UserAddress` if the output lacks its `value` or `rseed`, or if its note
  commitment is not the commitment to a note with the `recipient`, `value` and `rseed`
  of the output.
- `pczt::roles::signer::Signer::shielded_sighash` returns `Result<[u8; 32], Error>`.
  For V7 it returns `Error::NoSharedShieldedSighash`; use `sapling_sighash`,
  `orchard_sighash`, or `ironwood_sighash` instead.
- `pczt::common::determine_lock_time` takes a third argument, `pq_inputs`: the PQ
  transparent inputs of the PCZT. For a PCZT that has no PQ inputs, pass an empty
  slice. For a V7 transaction without transparent inputs it returns zero, ignoring
  `Global::fallback_lock_time`.
- `pczt::EffectsOnly` is now a re-export of `zcash_primitives::transaction::EffectsOnly`;
  pass the previous outputs separately using `Pczt::transparent_signing_context` when
  computing signature hashes from PCZT effects. `Pczt::into_effects` discards V6
  shielded authorizing anchors and retains V5 shielded effecting anchors.
- The transparent types in the following items are now written with the value
  parameter of `zcash_transparent` set to `Zatoshis` (for example
  `transparent::pczt::Bundle<Zatoshis>`), and denote the same values as before:
  - `pczt::common::LockTimeInput`
  - `pczt::roles::low_level_signer::Signer::sign_transparent_with`
  - `pczt::roles::updater::Updater::update_transparent_with`
  - `pczt::roles::verifier::Verifier::with_transparent`
- `pczt::roles::creator::Creator::new` creates a V6 PCZT for the NU8 consensus branch.
- V7 PCZTs:
  - `Pczt::serialize` writes a V7 PCZT in the v3 encoding. The v1 encoding accepts only
    V5 transactions, and the v2 encoding accepts only V5 and V6 transactions. The `serde`
    encoding of `common::Global` rejects V7 amounts.
  - Signing and extraction use the per-signature digests specified by
    [ZIP 248](https://zips.z.cash/zip-0248), and
    `pczt::roles::tx_extractor::TransactionExtractor::extract` supports V7 per-spend,
    per-action, and binding signature digests.
  - IO finalization, signing and extraction check the explicit fee and the ZIP 233
    balance. IO finalization disables all input and output modification.
  - Transparent signing and spend finalization accept only `SIGHASH_ALL`, even when the
    configured `SighashPolicy` permits other sighash types, and
    `roles::creator::Creator::build_from_parts` rejects V7 transparent inputs that
    request another sighash type.
  - Extracting a V7 PCZT whose consensus branch does not permit V7 transactions fails
    with `ExtractError::V7NotActivated` instead of
    `ExtractError::UnsupportedConsensusBranchId`. This includes signing with
    `pczt::roles::signer::Signer`, which reports the error as `signer::Error::Extract`.
- `pczt::roles::creator::Creator::build_from_parts` now preserves PQ transparent inputs
  and outputs; PQ data in pre-V7 parts returns `Error::PqRequiresV7`.
- `pczt::roles::updater::Updater`:
  - It allows replacing V6 and V7 shielded anchors, and clears proofs when it replaces
    an anchor. Anchor and witness updates reject present witnesses that cannot be
    verified against the selected anchor.
  - `update_sapling_with`, `update_orchard_with` and `update_ironwood_with` keep an
    anchor that the closure installs with `set_anchor`, and check the present spend
    witnesses against it.
  - `update_transparent_with` validates the PCZT after the closure returns, and returns
    `TransparentError::InvalidPczt` if the PCZT is invalid.
- `pczt::roles`: when the anchor of a Sapling, Orchard or Ironwood bundle is absent, the
  `sapling::pczt::Bundle` or `orchard::pczt::Bundle` that these methods pass to their
  closure has a deferred anchor (`sapling::pczt::Bundle::anchor_deferred` returns
  `true`; `orchard::pczt::Bundle::anchor` returns `None`):
  - `low_level_signer::Signer::{sign_sapling_with, sign_orchard_with, sign_ironwood_with}`
  - `updater::Updater::{update_sapling_with, update_orchard_with, update_ironwood_with}`
  - `verifier::Verifier::{with_sapling, with_orchard, with_ironwood}`
- `pczt::sapling::Spend` has a `position` field (ZIP 374), which changes its `serde`
  encoding. The v1 and v2 encodings do not carry the field: an encoder omits it, and a
  parser takes the position from the spend's `witness`. In
  `pczt::roles::updater::Updater`, a Sapling spend's note position is its `position`,
  or else the position in its present witness:
  - `set_sapling_spend_witnesses` sets the `position` of each Sapling spend that it
    gives a witness, and returns `SpendWitnessUpdateError::MismatchedPosition` for a
    witness at a note position other than the spend's.
  - `update_sapling_with` returns
    `SaplingError::Updater(sapling::pczt::UpdaterError::MismatchedWitnessPosition)` if
    the closure gives a spend a witness at a note position other than the spend's.
- `pczt::roles::combiner::Combiner::combine` merges the PCZTs in decreasing order of
  their number of entries. When one PCZT has at least as many entries as every other
  PCZT in each list, the result no longer depends on the order of the PCZTs; before,
  some orders of the same PCZTs failed to combine.

### Removed
- The `zip-233` feature flag. The ZIP 233 APIs of `zcash_primitives` no longer require it.
- `pczt::orchard::AnchorConsistencyError` and `pczt::sapling::AnchorConsistencyError`.
- `pczt::roles::prover::orchard::{OrchardError, IronwoodError}::InconsistentWitness`.
  `Prover::{create_orchard_proof, create_ironwood_proof}` now return
  `orchard::pczt::ProverError::WitnessAnchorMismatch` in the `Prover` variant of each
  error instead.
- `pczt::roles::prover::sapling::SaplingError::InconsistentWitness`.
  `Prover::create_sapling_proofs` now returns
  `sapling::pczt::ProverError::WitnessAnchorMismatch` in the `Prover` variant of
  `SaplingError` instead.
- `pczt::roles::updater::AnchorUpdateError::{ProofAlreadyPresent, ConflictingAnchor}`.

### Fixed
- `pczt::roles::tx_extractor::TransactionExtractor::extract` now rejects V7 transactions
  that violate transaction-local consensus rules, including imported PCZTs.
- `pczt::roles::updater::Updater::{set_sapling_anchor, set_orchard_anchor,
  set_ironwood_anchor}` reject V7 PCZTs on branches before NU8; V6 branch support is
  unchanged.
- PCZT parsing, construction, and roles reject repeated transparent outpoints and invalid
  transaction-modification flags. V7 authorization rejects nonzero value sums on empty
  shielded bundles; low-level signing checks stored accounting and clears modification
  flags. V7 extraction rejects non-ALL transparent sighash metadata.
- `pczt::common::determine_lock_time` accepts inputs that support both height-based and
  time-based lock times, selecting a type supported by every input and preferring height
  when both types are possible.
- `pczt::roles::io_finalizer::IoFinalizer::finalize_io` accepts V7 transactions with a
  positive ZIP 233 amount and no ordinary outputs.
- Parsing reads an Orchard or Ironwood `value_sum` of `(0, true)` as `(0, false)`, so a
  PCZT whose value sum is written as a negative zero combines with copies that write
  zero as `(0, false)`.
- `pczt::roles::combiner::Combiner::combine`:
  - It compares transparent sequences and lock-time fields by their transaction meaning,
    rejecting conflicting requirements and retaining explicitly supplied default values.
  - It returns `Error::DataMismatch` for two PCZTs whose Sapling, Orchard or Ironwood
    bundles have as many entries as each other and different value sums, before the IO
    Finalizer has run. It kept the value sum of the first PCZT.
  - It drops the proof of a Sapling spend, or of an Orchard or Ironwood bundle, from a
    PCZT whose bundle has no anchor, when the other PCZT has one. It combined that proof
    with the other anchor, against which the proof was not made.
  - It keeps the `bsk` of a Sapling, Orchard or Ironwood bundle that only the later PCZT
    has, and keeps no dummy spend key in a bundle that has `bsk`. It dropped such a
    `bsk`, and kept the dummy spend keys of a PCZT from before IO finalization.
## [0.10.0] - 2026-10-21

### Added
- Experimental support for creating and extracting V7 PCZTs under NuTachyon,
  behind `zcash_unstable="nutachyon"`, using the V6 transaction body.
- `pczt::EncodingVersion`
- `pczt::Pczt::serialize_with_version`
- `pczt::common::Global::{coin_type, fallback_lock_time, tx_modifiable}`
- `pczt::roles::signer::Signer::with_transparent_sighash_policy`
- `pczt::roles::spend_finalizer::SpendFinalizer::with_sighash_policy`
- `pczt::common::SecretKeyBytes`

### Changed
- MSRV is now 1.89
- Migrated to `bls12_381 0.9`, `ff 0.14`, `jubjub 0.11`, `orchard 0.16`,
  `pasta_curves 0.6`, `rand_core 0.10`, `redjubjub 0.9`, `sapling-crypto 0.9`,
  `secp256k1 0.33`, `zcash_note_encryption 0.5`, `zcash_primitives 0.31.0`,
  `zcash_protocol 0.11.0`, `zcash_script 0.6`, and `zcash_transparent 0.11.0`.
- `pczt::roles::io_finalizer::IoFinalizer::finalize_io`,
  `pczt::roles::prover::Prover::{create_orchard_proof, create_ironwood_proof,
  create_sapling_proofs}`, `pczt::roles::signer::Signer::{sign_orchard,
  sign_ironwood, sign_sapling}`, and
  `pczt::roles::tx_extractor::TransactionExtractor::extract` now take an `rng`
  first argument that implements `rand_core::{Rng, CryptoRng}`, in place of
  drawing randomness from the operating system. Pass
  `rand_core::UnwrapErr(rand::rngs::SysRng)` to keep the previous behavior.
- The role features no longer depend on `getrandom`.
- The `orchard` and `sapling` features now enable the `zeroize` features of
  `orchard` and `sapling-crypto` respectively.
- `pczt::orchard::Spend::dummy_sk` now returns `&Option<SecretKeyBytes>` in
  place of `&Option<[u8; 32]>`; use `SecretKeyBytes::expose_secret` to read the
  bytes.
- The Orchard and Sapling binding signing keys, `pczt::orchard::Spend::dummy_sk`,
  and the Sapling dummy spend authorizing key are now erased from memory when the
  PCZT holding them is dropped or they are redacted, and are omitted from `Debug`
  output. Their serialized encoding is unchanged.
- `pczt::roles::signer::Signer::{sign_transparent, append_transparent_signature,
  transparent_sighash}` now check the consistency of the transparent input, and return
  an error for an input whose sighash type is not `SighashType::ALL`. Use
  `Signer::with_transparent_sighash_policy` to permit other sighash types.
- `pczt::roles::spend_finalizer::SpendFinalizer::finalize_spends` now finalizes only
  `SighashType::ALL` signatures that match their input's `sighash_type`; use
  `SpendFinalizer::with_sighash_policy` to permit other sighash types.
- `pczt::roles::creator::Creator::new` creates a v6 PCZT for the NU7
  consensus branch ID `0x77190AD9`, the `pczt::roles::updater::Updater`
  anchor setters accept a PCZT with that branch ID, and `pczt::Pczt::into_effects`
  and `pczt::roles::tx_extractor::TransactionExtractor::extract` extract it as a
  v6 transaction without a ZIP 233 amount. None of these needs the
  `--cfg zcash_unstable="nu7"` configuration flag any more.

## [0.10.0-keystone.0] - 2026-11-10

This is a backport release to enable downstream users that cannot yet
upgrade from `secp256k1 0.29` to adapt to NU7 and otherwise take advantage of
features supported by `pczt 0.10.0`.

### Changed
- This release has the following differences from `pczt 0.10.0`:
  - It depends on `secp256k1 0.29`, `zcash_script 0.4`,
    `zcash_primitives 0.31.0-keystone.0`, and
    `zcash_transparent 0.11.0-keystone.0`, in place of `secp256k1 0.33`,
    `zcash_script 0.6`, `zcash_primitives 0.31.0`, and
    `zcash_transparent 0.11.0`.

## [0.9.3] - 2026-08-07

### Added
- `impl {core::fmt::Display, core::error::Error} for pczt::ParseError`
- `impl {core::fmt::Display, core::error::Error} for pczt::ExtractError`

### Changed
- The `orchard` and `sapling` features are now enabled by default. Consumers
  that require a smaller feature set (such as `no_std` signers) should disable
  default features and enable only the features they need.

## [0.9.2] - 2026-08-03

### Added
- `pczt::Pczt::has_data_in_pool`, which reports whether the always-present
  bundle for a given pool actually holds anything.
- `pczt::orchard::Bundle::{sole_action, value_carrying_outputs_all_pay}`. The
  latter returns `None` when a field it judges has been redacted from the PCZT.

### Fixed
- The `zcp-builder` feature now also enables the `orchard`, `sapling`, and
  `transparent` features that its code requires; enabling it alone no longer
  fails to compile.

## [0.9.1] - 2026-07-26

### Fixed
- Parsing a v1-encoded PCZT with an empty Orchard bundle no longer
  materializes the placeholder anchor substituted for it on encode. The
  logical bundle now round-trips to its canonical empty form (with no
  anchor), matching the invariant that the v1 decoder produces exactly the
  same empty bundle as the Creator and the v2 decoder.

## [0.9.0] - 2026-07-26

### Added
- `pczt::orchard::Bundle::zkproof`
- `pczt::orchard::Spend::dummy_sk`
- `pczt::sapling::Spend::witness`

### Changed
- `pczt::Pczt::serialize` now emits the minimal encoding version capable of
  representing the PCZT's content: the v1 encoding whenever the content is
  representable in it (a pre-v6 transaction with a canonical-empty Ironwood
  bundle and no compact-only field state), and the v2 encoding otherwise.
  Previously it always emitted the v2 encoding. This maximizes compatibility
  with receivers that predate the v2 encoding, such as deployed hardware
  signers. Callers that require a specific encoding version should use
  `pczt::v1::Pczt` or `pczt::v2::Pczt` directly.

### Fixed
- `pczt::v1::Pczt::try_from` (and thus `pczt::Pczt::serialize`'s v1 encoding
  selection) incorrectly required an Orchard anchor even for a PCZT with an
  empty Orchard bundle, returning `EncodingError::RequiresV2` for such PCZTs
  even though they carry no Orchard-protocol data. An empty Orchard bundle
  now falls back to a placeholder anchor for the v1 encoding, matching the
  existing behavior for an empty Sapling bundle.

## [0.8.0] - 2026-07-23

### Added
- The logical `pczt::Pczt` now carries an Ironwood (NU6.3) shielded bundle,
  exposed via `pczt::Pczt::ironwood`, and every PCZT role gained Ironwood
  support. Ironwood reuses the Orchard bundle types, so its role entry points
  take and return Orchard-typed bundles; the per-role additions are listed under
  each role below.
- `pczt::parse`, a free function equivalent to `pczt::Pczt::parse`.
- `pczt::v1` and `pczt::v2`, modules exposing the version 1 and version 2 PCZT
  serialization formats as `pczt::v1::Pczt` and `pczt::v2::Pczt`. Each provides
  `serialize` and `TryFrom<pczt::Pczt>`; `v1` additionally provides
  `From<pczt::v1::Pczt> for pczt::Pczt`. The version 2 format encodes the Orchard
  note-plaintext version at the bundle level and omits empty Transparent,
  Sapling, and Orchard bundles.
- `pczt::EncodingError` (`non_exhaustive`), returned by the now-fallible
  serialization paths, with variants `EncodingError::{UnsupportedTxVersion,
  UnsupportedOrchardNoteVersion, RequiresV2}`.
- `pczt::ParseError::MissingRequiredField`.
- `pczt::ExtractError::{IronwoodExtract, IronwoodParse, IronwoodNotSupported,
  UnsupportedConsensusBranchId}`.
- `pczt::Pczt::resolve_fields` and `pczt::orchard::Bundle::resolve_fields` (both
  require the `orchard` feature), which restore an Orchard-protocol bundle's
  compacted `cv_net`, `cmx`, and encrypted-note-plaintext fields.
- `pczt::orchard::{EncCiphertext, MemoPlaintext}`, the new representation of an
  Orchard output's encrypted note plaintext (either encrypted ciphertext or a
  trailing-zero-stripped memo plaintext).
- `pczt::orchard::Spend::witness` getter (also covering Ironwood spends).
- `pczt::orchard::ParseError` and `pczt::sapling::ParseError` (`non_exhaustive`),
  which distinguish a missing anchor from other malformed bundle data.
- `pczt::orchard::AnchorConsistencyError` and
  `pczt::sapling::AnchorConsistencyError` (require the `prover` feature combined
  with the `orchard` / `sapling` feature), the witness-to-anchor consistency
  errors the `Prover` reports.
- `PartialEq` is now derived for the logical `pczt::transparent::{Bundle, Input,
  Output}`, `pczt::sapling::{Bundle, Spend, Output}`, and
  `pczt::orchard::{Bundle, Action, Spend, Output}` types.
- `pczt::roles::creator`:
  - `Creator::{with_ironwood_anchor, with_ironwood_flags}`.
  - `Error`, the error type returned by the now-fallible `Creator` methods, with
    variants `Error::{AnchorRequiredForV5, IronwoodNotSupported,
    UnknownConsensusBranchId, UnsupportedConsensusBranchId,
    UnrepresentableOrchardFlags}`.
- `pczt::roles::updater`:
  - `Updater::update_ironwood_with`.
  - `Updater::{set_sapling_anchor, set_orchard_anchor, set_ironwood_anchor}`, for
    restoring shielded anchors after signing, and the `AnchorUpdateError` they
    return.
  - `Updater::{set_sapling_spend_witnesses, set_orchard_spend_witnesses,
    set_ironwood_spend_witnesses}`, for restoring shielded spend witnesses before
    proof creation, and the `SpendWitnessUpdateError` they return.
  - `OrchardError::UnsupportedConsensusBranchId`.
- `pczt::roles::signer`:
  - `Signer::{sign_ironwood, apply_ironwood_signature,
    apply_orchard_spend_auth_signature}`.
  - `Error::{IronwoodSign, IronwoodVerify}`.
  - `SpendAuthSignature` and `extract_orchard_spend_auth_signatures`, for
    transporting Orchard and Ironwood (but not Sapling) spend authorization
    signatures separately from a PCZT.
  - `batch`, a submodule whose `BatchSignRequest` and `BatchSignResponse` types
    (with their own `EncodingError` and `ParseError`) transport batches of PCZTs
    to an external signer and return their Orchard and Ironwood spend
    authorization signatures in request order, in a versioned Postcard wire
    format. Request/response correlation is left to the application transport.
- `pczt::roles::low_level_signer`:
  - `Signer::sign_ironwood_with`.
  - `OrchardParseError`, the error type the low-level signing closures must be
    able to wrap; its `SigningClosureModifiedActions` variant is returned (and
    the PCZT left unmodified) if a closure adds, removes, or reorders actions.
- `pczt::roles::verifier::Verifier::with_ironwood`, and
  `pczt::roles::verifier::OrchardError::UnsupportedConsensusBranchId`.
- `pczt::roles::prover`:
  - `Prover::{requires_ironwood_proof, create_ironwood_proof}` and
    `pczt::roles::prover::orchard::IronwoodError`.
  - `InconsistentWitness` variants on `OrchardError`, `SaplingError`, and
    `pczt::roles::prover::orchard::IronwoodError`, reported when a
    non-zero-valued spend's witness does not root to the bundle anchor.
  - `OrchardError::UnsupportedConsensusBranchId`.
- `pczt::roles::redactor`:
  - `Redactor::redact_ironwood_with`.
  - `orchard::OrchardRedactor::{clear_anchor, compact_resolvable_fields}` and
    `orchard::ActionRedactor::{clear_cv_net, clear_cmx,
    replace_enc_ciphertext_with_memo_plaintext,
    replace_enc_ciphertext_with_decrypted_memo_plaintext}`, which produce compact
    redacted PCZTs whose fields `resolve_fields` can restore.
  - `sapling::SaplingRedactor::clear_anchor`.
- `pczt::roles::tx_extractor::IronwoodError` and
  `pczt::roles::tx_extractor::Error::Ironwood`.
- `pczt::roles::io_finalizer::Error::IronwoodFinalize`.

### Changed
- MSRV is now 1.88.
- Migrated to `zcash_protocol 0.10.0`, `zcash_transparent 0.10.0`,
  `zcash_primitives 0.30.0`, `zcash_proofs 0.30.0`, `orchard 0.15`,
  `shardtree 0.7`.
- `pczt::Pczt::serialize` now consumes `self` and returns
  `Result<Vec<u8>, pczt::EncodingError>` (previously `&self -> Vec<u8>`),
  producing the version 2 format; `pczt::Pczt::parse` now accepts both the
  version 1 and version 2 formats. Use `pczt::v1::Pczt` for the previous
  always-version-1 behavior.
- `pczt::roles::creator::Creator::{new, build, with_orchard_flags}` are now
  fallible, returning `Result<_, pczt::roles::creator::Error>`. `Creator::new`
  now takes `Option` Sapling and Orchard anchors and derives the transaction
  format (v5, or v6 at NU6.3 or later) and the Orchard bundle version from the
  consensus branch ID; the previously caller-supplied Orchard flags are now
  validated against that version. v5 transactions still require an anchor for
  each non-empty shielded bundle by the time the PCZT is built.
- Shielded anchors are now optional throughout the logical model, so a bundle's
  anchor may be deferred to proving time (ZIP 374):
  - `pczt::orchard::Bundle::anchor`, `pczt::sapling::Bundle::anchor`,
    `pczt::orchard::Action::cv_net`, and `pczt::orchard::Output::cmx` are now
    `Option<[u8; 32]>`, changing their getters' return types accordingly. Absent
    `cv_net` and `cmx` values are resolved from the surrounding note fields when
    parsing; absent anchors stay absent until restored by another PCZT copy or a
    caller.
  - `pczt::orchard::Output::enc_ciphertext` is now a
    `pczt::orchard::EncCiphertext`, changing its getter's return type.
  - Roles that do not consume shielded anchors now preserve absent anchors while
    parsing v6 transactions; proving and transaction extraction still require an
    anchor for each non-empty Sapling, Orchard, and Ironwood bundle.
- The `Parse` / `Parser` variants of the `pczt::roles::{updater, verifier,
  prover}` Orchard and Sapling error types now wrap the crate's own
  `pczt::orchard::ParseError` / `pczt::sapling::ParseError` instead of
  `orchard::pczt::ParseError` / `sapling::pczt::ParseError`; the same applies to
  `pczt::ExtractError::{OrchardParse, SaplingParse}`.
- `pczt::roles::low_level_signer::Signer::sign_orchard_with` now bounds its error
  parameter by `From<pczt::roles::low_level_signer::OrchardParseError>` (and
  `sign_sapling_with` by `From<pczt::sapling::ParseError>`). These methods now
  parse without deriving each spend's full viewing key — callers must first run
  the `Verifier` over the identical PCZT bytes — but preserve the wire `fvk`
  bytes unchanged in the returned PCZT.
- The Sapling, Orchard, and Ironwood `Prover`s now reject non-zero-valued spends
  whose witnesses do not root to the bundle anchor before creating proofs.
- The empty states of the transparent, Sapling, Orchard, and Ironwood bundles
  now have a single canonical representation, so copies of a PCZT taken through
  different serialization paths continue to merge. The version 1 format refuses
  to encode v6 (NU6.3) PCZTs and PCZTs whose Ironwood bundle is not canonically
  empty.
- Transaction extraction rejects v6 PCZTs whose consensus branch ID predates
  NU6.3, and non-v6 PCZTs that carry non-canonical Ironwood bundle data.

### Removed
- The logical `pczt::Pczt` and `pczt::orchard::{Bundle, Action, Spend, Output}`
  types no longer implement `serde::Serialize` / `serde::Deserialize`; use the
  versioned `pczt::v1` / `pczt::v2` encodings (or `pczt::Pczt::{parse,
  serialize}`) instead. The `pczt::sapling` and `pczt::transparent` logical types
  retain their `serde` implementations.

## [0.7.0] - 2026-06-02

### Changed
- Migrated to `zcash_protocol 0.9.0`, `zcash_transparent 0.8.0`, `zcash_primitives 0.28.0`,
  `zcash_proofs 0.28.0`.

### Fixed
- Updated to crate versions that fix an Orchard soundness vulnerability
  (GHSA-ww9q-8r59-xv46) and Orchard non-canonical proof size issue
  (GHSA-2x4w-pxqw-58v9).

## [0.6.0] - 2026-04-27

### Added
- `pczt::ExtractError`
- `pczt::EffectsOnly`
- `pczt::orchard::Spend::spend_auth_sig` getter (via `getset`).
- `pczt::roles::signer`:
  - `Signer::sighash`
  - `Signer::append_transparent_signature`
  - `Signer::apply_sapling_signature`
  - `Signer::apply_orchard_signature`

### Changed
- Migrated to `orchard 0.13`, `sapling-crypto 0.7`, `zcash_protocol 0.8`, 
  `zcash_transparent 0.7`, `zcash_primitives 0.27`, `zcash_proofs 0.27`.
- `Pczt::into_effects` now returns `Result<TransactionData<EffectsOnly>, ExtractError>`
  instead of `Option<TransactionData<EffectsOnly>>`.
- `pczt::roles::io_finalizer::Error` now wraps parse and extract errors
  via `Extract(ExtractError)` instead of individual variants.
- `pczt::roles::signer::Error` now wraps parse and extract errors
  via `Extract(ExtractError)` instead of individual variants.
- `pczt::roles::tx_extractor::Error` now wraps parse and extract errors
  via `Extract(ExtractError)` instead of `Global(GlobalError)`,
  `IncompatibleLockTimes`, and protocol-specific `Parse` variants.

### Removed
- `pczt::roles::tx_extractor::GlobalError` (replaced by `pczt::ExtractError`).
- `pczt::roles::tx_extractor::TransparentError::Parse` (parse errors now
  flow through `pczt::ExtractError`).
- `pczt::roles::tx_extractor::SaplingError::Parse` (parse errors now
  flow through `pczt::ExtractError`).
- `pczt::roles::tx_extractor::OrchardError::Parse` (parse errors now
  flow through `pczt::ExtractError`).
- `pczt::roles::signer::EffectsOnly` (use `pczt::EffectsOnly` instead).

## [0.4.1, 0.5.1] - 2026-02-26

### Fixed
- Several missing feature flags dependencies have been fixed. The following
  missing feature flag dependencies have been added:
  - `signer` for the `io-finalizer` feature due to cross-role code reuse
  - `rand_core/getrandom` required by the `io-finalizer`, `prover`,
    `signer`, and `tx-extractor` features for `OsRng` access
  - `orchard/circuit` and `sapling/circuit` for the `prover`
    and `tx-extractor` features.

## [0.5.0] - 2025-11-05

### Changed
- MSRV is now 1.85.1.
- Migrated to `zcash_protocol 0.7`, `zcash_transparent 0.6`, `zcash_primitives 0.26`,
  `zcash_proofs 0.26`

## [0.4.0] - 2025-09-25

### Changed
- Migrated to `zcash_protocol 0.6`, `zcash_transparent 0.5`, `zcash_primitives 0.25`,
  `zcash_proofs 0.25`

## [0.3.0] - 2025-05-30

### Changed
- Migrated to `zcash_transparent 0.3`, `zcash_primitives 0.23`, `zcash_proofs 0.23`

## [0.2.1] - 2025-03-04

Documentation improvements and rendering fix; no code changes.

## [0.2.0] - 2025-02-21

### Added
- `pczt::common`:
  - `Global::{tx_version, version_group_id, consensus_branch_id, expiry_height}`
  - `determine_lock_time`
  - `LockTimeInput` trait
- `pczt::orchard`:
  - `Bundle::{flags, value_sum, anchor}`
  - `Action::cv_net`
  - `Spend::rk`
  - `Output::{cmx, ephemeral_key, enc_ciphertext, out_ciphertext}`
- `pczt::roles`:
  - `low_level_signer` module
  - `prover::Prover::{requires_sapling_proofs, requires_orchard_proof}`
  - `redactor` module
- `pczt::sapling`:
  - `Bundle::{value_sum, anchor}`
  - `Spend::{cv, nullifier, rk}`
  - `Output::{cv, cmu, ephemeral_key, enc_ciphertext, out_ciphertext}`
- `pczt::transparent`:
  - `Input::{sequence, script_pubkey}`
  - `Output::{value, script_pubkey}`

### Changed
- MSRV is now 1.81.0.
- Migrated to `nonempty 0.11`, `secp256k1 0.29`, `redjubjub 0.8`, `orchard 0.11`,
  `sapling-crypto 0.5`, `zcash_protocol 0.5`, `zcash_transparent 0.2`,
  `zcash_primitives 0.22`.


## [0.1.0] - 2024-12-16
Initial release supporting the PCZT v1 format.
