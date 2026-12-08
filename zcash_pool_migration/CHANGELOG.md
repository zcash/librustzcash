# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `zcash_pool_migration::engine::MigrationTransaction::orchard_change`
- `zcash_pool_migration::state::TransactionStatus::orchard_change`
- `zcash_pool_migration::pools` module:
  - `binding::BindingTime`
  - `crossing::{Crossing, OrchardToIronwood}`
  - `shape::BundleShape`
  - Under the `orchard` feature:
    - `Pool`, `Spendable`, `Receivable`
    - `crossing::{SourceKey, SourceNote, SourceSpendingKey, DestinationKey}`
    - `orchard_family::{Orchard, Ironwood}`
- `zcash_pool_migration::engine::MigrationBackend::Crossing`
- `zcash_pool_migration::engine::PoolMigrationRead::Crossing`
- `zcash_pool_migration::engine::MigrationProver::Crossing`
- `zcash_pool_migration::testing::{assert_transfer_laws, assert_preparation_laws}` (under the
  `test-dependencies` and `orchard` features)
- `zcash_pool_migration::engine::MigrationCrypto::destination_key`
- `zcash_pool_migration::engine::CommitError::NoDestinationViewingKey`
- `zcash_pool_migration::engine::RebuildError::NoDestinationViewingKey`
- `zcash_pool_migration::engine::BuiltTransaction`
- `zcash_pool_migration::engine::ArtifactStateMismatch`
- `zcash_pool_migration::engine::MigrationTxState::{Planned, is_built}`
- `zcash_pool_migration::engine::MigrationTransaction::{built, minted_outputs}`
- `zcash_pool_migration::engine::{build_planned_transactions,
  build_planned_transactions_unsigned}`
- `zcash_pool_migration::testing::minted_orchard_note` (under the `test-dependencies` and
  `orchard` features)

### Changed
- `zcash_pool_migration::engine::MigrationBackend` has an associated type `Crossing`;
  implementations set it to `zcash_pool_migration::pools::crossing::OrchardToIronwood`.
- `zcash_pool_migration::engine::MigrationBackend::spendable_orchard_note_values` has been
  renamed to `spendable_source_note_values`.
- `zcash_pool_migration::engine::MigrationCrypto` is now a subtrait of `MigrationBackend`, and
  no longer has its own `Error` associated type: it uses the `MigrationBackend` one.
  - `orchard_fvk` has been renamed to `source_key`, and returns the crossing's
    `SourceKey`.
  - `resolve_wallet_note` returns the crossing's `SourceNote`.
  - Implementations must also provide `destination_key`; for `OrchardToIronwood`, it returns
    the same Orchard full viewing key as `source_key`.
- `zcash_pool_migration::engine::{CommitError, RebuildError}::NoOrchardViewingKey` have been
  renamed to `NoSourceViewingKey`.
- The planning, commit, and rebuild functions of `zcash_pool_migration::engine` require
  `Crossing = OrchardToIronwood` of their backend, in place of the former
  `MigrationCrypto<Error = <B as MigrationBackend>::Error>` bound.
- `zcash_pool_migration::engine::PoolMigrationRead` has an associated type `Crossing`, the
  crossing of the migrations the store holds; implementations set it to
  `zcash_pool_migration::pools::crossing::OrchardToIronwood`. The commit functions of
  `zcash_pool_migration::engine` require it of their backend's store.
- `zcash_pool_migration::engine::MigrationProver` has an associated type `Crossing`, the
  crossing whose transactions the prover proves; implementations set it to
  `zcash_pool_migration::pools::crossing::OrchardToIronwood`.
  `zcash_pool_migration::engine::{prove_transfer, prove_preparation}` require it.
- `zcash_pool_migration::engine::MigrationTransaction::from_parts`:
  - takes `built: Option<BuiltTransaction>` as its third argument in place of the `pczt` and
    `txid` arguments; pass `Some(BuiltTransaction::from_parts(pczt, txid))` for a built
    transaction and `None` for a `MigrationTxState::Planned` one.
  - takes an additional `minted_outputs: Vec<u32>` argument after `spend_nullifiers`, the
    output position of each note a preparation transaction mints for a later transaction of the
    migration (empty for a transfer or a transaction not yet built).
  - takes an additional `orchard_change: Option<Zatoshis>` last argument, the value the
    transaction returns to the Orchard pool as change (`None` for a transaction that produces
    none).
  - returns `Result<MigrationTransaction, ArtifactStateMismatch>`, an error when `built` is
    present for a `Planned` state or absent for any other state.
- `zcash_pool_migration::engine::MigrationTransaction::{pczt, txid}` return `Option<&[u8]>` and
  `Option<TxId>`, `None` for a `MigrationTxState::Planned` transaction.
- `zcash_pool_migration::engine::MigrationTxState` has a new variant `Planned`, a committed
  transaction that has not been built. `MigrationTxState::from_stored` accepts its wire name
  `planned` with no txid.
- `zcash_pool_migration::engine::MigrationState::{mark_broadcast, mark_mined,
  set_transaction_proved}` leave a `Planned` transaction unchanged, and
  `MigrationState::apply_signature` returns `false` for one.
- `zcash_pool_migration::engine::{plan_migration, plan_migration_with,
  plan_migration_for_signer, plan_migration_for_signer_with, plan_migration_sized_with,
  estimate_migration_runs, estimate_migration_runs_with,
  estimate_migration_runs_for_signer, estimate_migration_runs_for_signer_with,
  estimate_migration_runs_sized_with}` size notes and fees with the ZIP 317 marginal fee
  in effect at the height after the chain tip (1000 zatoshis per logical action once the
  ZIP 2009 fee reduction is in effect). Previously always 5000.
- `zcash_pool_migration::engine::{commit_preparation, commit_preparation_with_funding,
  build_preparation_unsigned}` return `CommitError::StalePlan` when the plan's transfer
  fee buffer is not the canonical crossing fee at `target_height`, which callers must pass
  as `chain_tip_height() + 1` (a plan re-made at the same tip is otherwise stale again).
  They build each transfer at the later of its scheduled height and `target_height`,
  paying the fee in effect there and returning the funding note's surplus as one Orchard
  change output recorded in `MigrationTransaction::orchard_change`; a transfer with change
  presents two Orchard spends to sign (the real spend and a zero-valued one paired with the
  change output), where previously every transfer was built at `target_height`, carried no
  change and presented one.
- `zcash_pool_migration::engine::{rebuild_expired_transfer,
  rebuild_expired_transfer_unsigned}` build the replacement at its scheduled height and
  return the funding note's surplus over the fee in effect there as one Orchard change
  output recorded in `MigrationTransaction::orchard_change`; previously the replacement
  was built at the height after the chain tip and carried no change. A replacement with
  change presents two Orchard spends to sign (the real spend and a zero-valued one paired
  with the change output). They return `RebuildError::Build(BuildError::Balance)` when the
  funding note does not cover the crossing plus that fee.
- `zcash_pool_migration::build::{build_prep_tx, build_transfer_pczt}` charge the ZIP 317
  marginal fee in effect at `target_height`.
- `zcash_pool_migration::testing::arb_migration_transaction` (and through it
  `arb_migration_state`) draws `MigrationTransaction::orchard_change` as an arbitrary
  `Option<Zatoshis>`; previously every generated transaction carried `None`.
- `zcash_pool_migration::engine::MigrationCrypto` has a new required method
  `resolve_minted_note`, the wallet's spendable source-pool note at an output position of a
  mined transaction.
- `zcash_pool_migration::engine::CommitError` has a new variant `MintedNoteUnavailable`.
- `zcash_pool_migration::state::{AdvanceStep, StepKind, NextAction}` have a new variant
  `Build`: `zcash_pool_migration::satisfiability::advance_migration` returns
  `AdvanceStep::Build` for `MigrationTxState::Planned` transactions whose dependencies are
  mined, ahead of `AdvanceStep::Prove`, and `MigrationState::transaction_statuses` reports
  each of them ready with `NextAction::Build`. Act on it with
  `engine::build_planned_transactions` (or its unsigned variant) and persist the state.
  `AdvanceStep::Rebuild` is never offered for a `Planned` transaction.

## [0.2.0] - 2026-10-21

### Added
- `zcash_pool_migration::scheduling::{AnchorGrid, BlockSpacing}` (re-exported from
  `zcash_protocol::zip318`).
- `zcash_pool_migration::satisfiability::AdvanceConfig::block_spacing`

### Changed
- MSRV is now 1.89
- Migrated to `incrementalmerkletree 0.9`, `orchard 0.16`, `pczt 0.10.0`,
  `rand_core 0.10`, `shardtree 0.8`, `zcash_client_backend 0.25.0`,
  `zcash_keys 0.17.0`, `zcash_primitives 0.31.0`, `zcash_protocol 0.11.0`, and
  `zip32 0.3`.
- `zcash_pool_migration::build::sign_pczt` takes an additional `rng` first
  argument that implements `rand_core::{Rng, CryptoRng}`.
- `zcash_pool_migration::wallet::WalletMigrationProver` has an additional type
  parameter `R` for the RNG it uses to create proofs, and
  `WalletMigrationProver::new` takes that RNG as an additional `rng` argument,
  following `wallet`. It implements `MigrationProver` when `R` implements
  `rand_core::{Rng, CryptoRng}`.
- Public APIs that took an `RngCore` now require a `rand_core::Rng` in its
  place.
- A migration's schedule keeps its duration across the NU7 block spacing change:
  from NU7 activation, the delays between broadcasts, the anchor grid, and the
  canonical expiry span three times as many blocks, and a delay that crosses
  activation keeps its exact length in time.
- `zcash_pool_migration::scheduling::{schedule, schedule_broadcast_heights,
  schedule_prep_broadcast_heights}` take a `&BlockSpacing` argument.
- `zcash_pool_migration::scheduling::{draw_anchor_boundary,
  redraw_anchor_boundary, earliest_broadcast_height}` take an `AnchorGrid` in place
  of an `AnchorBucketInterval`.
- `zcash_pool_migration::scheduling::expiry_height` takes a `&BlockSpacing`
  argument.
- `zcash_pool_migration::satisfiability::AdvanceConfig::new` takes the
  `BlockSpacing` of the migration's network. The overdue-shift tolerance is
  measured in time, and a shift moves the pending schedule by the time the
  wallet was behind.

## [0.1.0] - 2026-08-18

Initial release.
