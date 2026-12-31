# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0-pre.0] - 2026-12-31

### Added
- `zcash_pool_migration::engine`:
  - `build_planned_transaction` and `build_planned_transaction_unsigned`
  - `BuildOutcome` and `BuildPlannedError`
  - `BuiltTransaction::minted_outputs` and `MigrationTransaction::minted_outputs`
  - `MigrationState::transaction`
  - `MintedNoteObservation`
- `zcash_pool_migration::pools::crossing`:
  - `Crossing::{Nullifier, nullifier_to_bytes, nullifier_from_bytes}`
  - `ExternallySignable`
  - `Preparable`
  - `SaplingToIronwood`
  - `impl {PartialEq, Eq} for OrchardToIronwood`
- `zcash_pool_migration::pools::sapling::{Sapling, SaplingNote}` (under the `orchard`
  feature)
- `zcash_pool_migration::preparation::{PreparationLimit, PreparationRules}`
- `zcash_pool_migration::state::ApplySignatureError`
- `zcash_pool_migration::wallet`:
  - `WalletMigrationProver::new_sapling`
  - `WalletProveError::ViewingKeyMismatch`
  - `prover::{SourceProver, OrchardProver, SaplingProver}`
  - `source::WalletSource`
- `zcash_pool_migration::testing` (under the `test-dependencies` feature):
  - `arb_preparation_limit`
  - `arb_sapling_migration_state`
  - `assert_limit_matches_shape`
  - `build_signed_transfer`
  - `minted_orchard_note` and `minted_sapling_note`
  - `orchard_nullifier`
  - `preparation_rules` and `preparation_rules_with_fee`

### Changed
- Migrated to `zcash_protocol 0.13.0-pre.0`, `zcash_primitives 0.33.0-pre.0`,
  `zcash_keys 0.19.0-pre.0`, `pczt 0.12.0-pre.0`,
  `zcash_client_backend 0.27.0-pre.0`, `sapling-crypto 0.10.1`.
- MSRV is now 1.92.
- The state of a migration is parameterized by its crossing, and holds nullifiers of
  type `Crossing::Nullifier` instead of `[u8; 32]`. The following have an additional
  type parameter `C: zcash_pool_migration::pools::crossing::Crossing`:
  - `zcash_pool_migration::engine::{MigrationState, MigrationTransaction, ProveFailure}`
  - `zcash_pool_migration::satisfiability::{StepSatisfiability, UnsatisfiableCause}`
  - `zcash_pool_migration::satisfiability::classify_input_observations`

  The methods of `PoolMigrationRead`, `PoolMigrationWrite` and `MigrationProver`, and
  the functions that take one of these, use the state of its `Crossing`. Convert a
  nullifier with `Crossing::nullifier_to_bytes` and `Crossing::nullifier_from_bytes`.
- The planning, estimate, commit, build, rebuild and prove functions of
  `zcash_pool_migration::engine` take the crossing from their backend or prover, and
  no longer require `Crossing = OrchardToIronwood`. Calls for `OrchardToIronwood` need
  no change on this account.
  - The functions that plan, commit or build require a `Preparable` crossing.
  - The functions that sign take a `&SourceSpendingKey<C>` of the crossing `C`, which
    is `&orchard::keys::SpendingKey` for `OrchardToIronwood`.
  - The functions that plan or build for an external signer require an
    `ExternallySignable` crossing: `plan_migration_for_signer`,
    `plan_migration_for_signer_with`, `plan_migration_sized_with`,
    `estimate_migration_runs_for_signer`, `estimate_migration_runs_for_signer_with`,
    `estimate_migration_runs_sized_with`, `build_preparation_unsigned` and
    `rebuild_expired_transfer_unsigned`.
- `zcash_pool_migration::wallet`:
  - `WalletMigration<W, St>` takes its crossing from the store: it requires
    `St: PoolMigrationRead`, and its `MigrationBackend::Crossing` is
    `<St as PoolMigrationRead>::Crossing`. Its `MigrationBackend` and
    `MigrationCrypto` implementations require the source pool of that crossing to
    implement `source::WalletSource`.
  - `WalletMigrationProver` has an additional type parameter
    `S: prover::SourceProver`, which defaults to `OrchardProver`.
    `WalletMigrationProver::new` still returns a prover of the Orchard to Ironwood
    migration.
  - `WalletProveError` has an additional type parameter: the nullifier type of the
    source pool, which `UnknownSpentNote` holds.
- A transaction whose spends cannot be signed at commit is now stored as
  `MigrationTxState::Planned`, and is built once its dependencies are mined. In a
  Sapling -> Ironwood migration, this is each transaction that spends a note of the
  migration itself:
  - `zcash_pool_migration::state::{AdvanceStep, StepKind, NextAction}` have a new
    variant `Build`. `zcash_pool_migration::satisfiability::advance_migration` returns
    `AdvanceStep::Build` for `Planned` transactions whose dependencies are mined,
    ahead of `AdvanceStep::Prove`, and `MigrationState::transaction_statuses` reports
    each of them ready with `NextAction::Build`. Act on it with
    `engine::build_planned_transaction` (or its unsigned variant) for each named id,
    and persist the state.
  - `AdvanceStep::Rebuild` is also returned for a transfer that expired while
    `Planned`, once the transaction that funds it is mined.
  - `MigrationState::sync_wakeup_schedule` covers transfers in the `Planned` state.
    Such a transfer is built and proved in the same wake-up.
  - `zcash_pool_migration::engine::MigrationCrypto` has a new required method
    `resolve_minted_note`, which reports whether the source-pool note at an output
    position of a transaction is among the account's unspent notes.
  - `zcash_pool_migration::engine::BuiltTransaction::from_parts` takes an additional
    `minted_outputs: Vec<u32>` last argument, the output position of each note a
    preparation transaction mints for a later transaction of the migration (empty for
    a transfer).
  - `MigrationState::truncate_to_height` takes the source pool's `BindingTime`
    (`BindingTime::Plan` for Orchard) and returns the owners of the note locks to
    release. With `BindingTime::InputsMined`, an unsent transaction that spends a note
    whose producer was rolled back returns to `Planned`.
- `zcash_pool_migration::engine::rebuild_expired_transfer` returns `BuildOutcome<()>`,
  and `rebuild_expired_transfer_unsigned` returns `BuildOutcome<UnsignedMigrationTx>`,
  instead of `()` and `UnsignedMigrationTx`. For an Orchard -> Ironwood migration the
  outcome is always `BuildOutcome::Built`.
- `zcash_pool_migration::engine::MigrationState::apply_signature` takes the network of
  the migration as its first argument, and returns `Result<(), ApplySignatureError>`
  instead of `bool`. With the `orchard` feature:
  - It fails for a PCZT that is not the transaction as it was last built, such as the
    signed copy of an expired transfer that has since been rebuilt. It previously
    stored that PCZT.
  - It requires a valid signature in the signed PCZT for each spend that the migration
    left unsigned. It previously accepted any PCZT, signed or not.
  - It stores the PCZT that the migration built with those signatures added, instead
    of the PCZT that it is given.
- `zcash_pool_migration::engine::MigrationTransaction::orchard_change` and
  `zcash_pool_migration::state::TransactionStatus::orchard_change` have been renamed to
  `source_change`: the value that the transaction returns to the source pool of its
  migration as change. The value does not change for an Orchard -> Ironwood migration.
- The planners take a `PreparationRules`, which holds the limit and the fee of a
  preparation transaction, in place of the fee alone:
  `denomination::{DenominationStrategy::plan, plan_denominations}`,
  `preparation::{PreparationStrategy::plan, Portfolio::best_plan,
  PreparationPlan::is_valid, plan_preparation, plan_preparation_with}`.
- `zcash_pool_migration::pools::crossing::Crossing::PREPARATION_SHAPE` has moved to the
  new `Preparable` trait. Code that is generic over a crossing and uses it must now
  require `Preparable`, as must callers of
  `zcash_pool_migration::testing::assert_preparation_laws`.
- `zcash_pool_migration::engine::MigrationStatus` and
  `zcash_pool_migration::satisfiability::UnsatisfiableKind` implement `FromStr` instead
  of `TryFrom<&str>`. Replace `try_from(s)` with `from_str(s)` or `s.parse()`; the error
  types are unchanged.
- The strategies of `zcash_pool_migration::testing` generate typed nullifiers and the
  state of an Orchard -> Ironwood migration: `arb_state_and_spend_nullifiers` returns
  nullifiers of type `orchard::note::Nullifier` in place of `[u8; 32]`,
  `arb_migration_transaction` returns a `MigrationTransaction<OrchardToIronwood>`, and
  `arb_migration_state` returns a `MigrationState<OrchardToIronwood>`.
- Heights in this crate's target-height convention (the height of the next
  block, one above the chain tip) are now typed as
  `zcash_protocol::zip315::TargetHeight` instead of `BlockHeight`. Chain
  tips, anchor boundaries, expiry heights and mined heights remain
  `BlockHeight`. A caller holding a chain tip `tip` passes
  `TargetHeight::from(tip + 1)` where a target height is now required, and
  converts a returned `TargetHeight` with `BlockHeight::from` where it needs a
  `BlockHeight`. The affected items are:
  - `zcash_pool_migration::scheduling`:
    - `Schedule::broadcast_height(&self) -> BlockHeight` has been renamed to
      `Schedule::scheduled_height(&self) -> TargetHeight`.
    - `schedule_broadcast_heights(.., commit_height: BlockHeight, ..) -> Vec<BlockHeight>`
      has been renamed to
      `schedule_heights(.., commit_target: TargetHeight, ..) -> Vec<TargetHeight>`.
    - `schedule_prep_broadcast_heights(.., start: BlockHeight, ..) -> Vec<BlockHeight>`
      has been renamed to
      `schedule_prep_heights(.., start: TargetHeight, ..) -> Vec<TargetHeight>`.
    - `schedule(.., commit_height: BlockHeight, ..)` now takes
      `commit_target: TargetHeight`.
    - `schedule_sync_wakeups` now takes
      `transfers: &[(T, BlockHeight, TargetHeight)]` in place of
      `&[(T, BlockHeight, BlockHeight)]`; the third element is the transfer's
      scheduled height.
    - `expiry_height` is no longer a re-export of
      `zcash_protocol::zip318::expiry_height`. It now takes
      `(spacing: &BlockSpacing, scheduled_height: TargetHeight)` and returns the
      same `BlockHeight` that `zip318::expiry_height` returns for that height.
    - `earliest_broadcast_height(..) -> BlockHeight` has been renamed to
      `earliest_scheduled_height(..) -> TargetHeight`, and its value is one
      greater: it previously returned the first chain tip at which a candidate
      anchor exists, and now returns the earliest target height at which a
      transfer may be scheduled, one above that tip.
    - `draw_anchor_boundary`'s fourth argument has changed from
      `chain_tip_height: BlockHeight` to `target_height: TargetHeight`, and the
      candidate set is evaluated at the chain tip one below it. A caller that
      passed an observed chain tip `tip` passes `TargetHeight::from(tip + 1)`;
      a caller drawing for a scheduled transaction passes its scheduled height.
    - `redraw_anchor_boundary`'s third argument has changed from
      `broadcast_height: BlockHeight` to `scheduled_height: TargetHeight`, and
      the candidate set is evaluated at the chain tip one below it, rather than
      at the given height itself.
  - `zcash_pool_migration::engine`:
    - `MigrationTransaction::scheduled_height` now returns `TargetHeight`, and
      `MigrationTransaction::from_parts` takes `scheduled_height: TargetHeight`.
    - `MigrationPlan::prep_schedule` now returns `&[Vec<TargetHeight>]`.
    - `commit_preparation`, `commit_preparation_with_funding` and
      `build_preparation_unsigned` now take `target_height: TargetHeight`.
  - `zcash_pool_migration::satisfiability`:
    - `DuenessTargets::new` and `DuenessTargets::at` now take `TargetHeight`
      arguments, and `DuenessTargets::{scanned, effective}` return
      `TargetHeight`.
    - `Advance::next` now returns `Option<(TargetHeight, StepKind)>`.
  - `zcash_pool_migration::state::TransactionStatus::scheduled_height` now
    returns `TargetHeight`.
  - `zcash_pool_migration::signing_rounds::PlannedTx::new` now takes
    `scheduled_height: Option<TargetHeight>`, and
    `PlannedTx::scheduled_height` returns `Option<TargetHeight>`.
  - `zcash_pool_migration::build::{build_prep_tx, build_transfer_pczt}` now
    take `target_height: TargetHeight` in place of `target_height: u32`.

### Removed
- `zcash_pool_migration::engine::CommitError::UnboundSpend`. A transaction whose spends
  cannot be signed at commit is now stored as `MigrationTxState::Planned`.
- `zcash_pool_migration::preparation::{FUNDING_OUTPUTS_PER_TX, CONSOLIDATION_INPUTS_PER_TX}`.
  Use `PreparationLimit::max_funding_outputs` and `PreparationLimit::max_merged_inputs`
  of `Preparable::PREPARATION_LIMIT`.

### Fixed
- `zcash_pool_migration::engine::plan_migration` and its variants no longer
  schedule a preparation or transfer at the chain tip, a height that is already
  mined; every scheduled height is now above it.
- `zcash_pool_migration::engine::plan_migration` and its variants no longer
  schedule a transfer whose only candidate anchor at its broadcast tip would be
  the most recent boundary (an age-0 anchor, which ZIP 318 forbids). Every
  transfer now has a candidate anchor at the tip it is broadcast from.
- The anchor boundaries that `zcash_pool_migration::engine` draws for scheduled
  transfers (at commit, at rebuild, and when the overdue shift redraws them)
  are never age 0. Previously, when a transfer's scheduled height landed
  exactly on an anchor boundary, the drawn anchor could be the most recent
  boundary at the tip the transfer is broadcast from.
## [0.3.0] - 2026-12-16

### Added
- `zcash_pool_migration::pczt_txid::TxIdError::Digest`.
- `zcash_pool_migration::engine::MigrationTransaction::orchard_change`
- `zcash_pool_migration::state::TransactionStatus::orchard_change`
- `zcash_pool_migration::engine::CommitError::NoDestinationViewingKey`
- `zcash_pool_migration::pools` module:
  - `crossing::{Crossing, OrchardToIronwood}`
  - `shape::BundleShape`
  - Under the `orchard` feature:
    - `Pool`, `Spendable`, `Receivable`
    - `crossing::{SourceKey, SourceNote, DestinationKey}`
    - `orchard_family::{Orchard, Ironwood}`
- `zcash_pool_migration::engine::RebuildError::NoDestinationViewingKey`
- `zcash_pool_migration::testing::{assert_transfer_laws, assert_preparation_laws}` (under the
  `test-dependencies` and `orchard` features)
- `zcash_pool_migration::pools::crossing::SourceSpendingKey` (under the `orchard` feature)
- `zcash_pool_migration::pools::binding::BindingTime`
- `zcash_pool_migration::engine::CommitError::UnboundSpend`
- `zcash_pool_migration::engine::MigrationTxState::is_built`
- `zcash_pool_migration::engine::BuiltTransaction`
- `zcash_pool_migration::engine::ArtifactStateMismatch`
- `zcash_pool_migration::engine::MigrationTransaction::built`

### Changed
- Migrated to `orchard 0.17.0`, `pczt 0.11.0`, `sapling-crypto 0.10.0`,
  `zcash_client_backend 0.26.0`, `zcash_keys 0.18.1`, `zcash_primitives 0.32.1`, and
  `zcash_protocol 0.12.1`.
- MSRV is now 1.91.
- `zcash_pool_migration::engine::MigrationTransaction::from_parts` takes an additional
  `orchard_change: Option<Zatoshis>` last argument, the value the transaction returns to
  the Orchard pool as change (`None` for a transaction that produces none).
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
- `zcash_pool_migration::pczt_txid::{pczt_txid, stored_pczt_txid}` support V7 PCZTs and derive their transaction IDs as specified by [ZIP 248](https://zips.z.cash/zip-0248).
- The `orchard` feature of `zcash_pool_migration` now enables the `zcash_keys` dependency, with
  its `orchard` feature.
- `zcash_pool_migration::engine::MigrationBackend::spendable_orchard_note_values` has been
  renamed to `spendable_source_note_values`.
- `zcash_pool_migration::engine::{CommitError, RebuildError}::NoOrchardViewingKey` have been
  renamed to `NoSourceViewingKey`.
- The planning, commit, and rebuild functions of `zcash_pool_migration::engine` require
  `Crossing = OrchardToIronwood` of their backend, in place of the former
  `MigrationCrypto<Error = <B as MigrationBackend>::Error>` bound.
- `zcash_pool_migration::engine::MigrationCrypto` is now a subtrait of `MigrationBackend`, and
  no longer has its own `Error` associated type: it uses the `MigrationBackend` one.
  - `orchard_fvk` has been replaced by `ufvk`, which returns the account's
    `zcash_keys::keys::UnifiedFullViewingKey`. The crossing takes the account's key in each of
    its pools from it, so a migration always pays the account's own internal address in the
    destination pool.
  - `resolve_wallet_note` returns the crossing's `SourceNote`.
- `zcash_pool_migration::engine::MigrationBackend` has an associated type `Crossing`;
  implementations set it to `zcash_pool_migration::pools::crossing::OrchardToIronwood`.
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
  - returns `Result<MigrationTransaction, ArtifactStateMismatch>`, an error when `built` is
    present for a `Planned` state or absent for any other state.
- `zcash_pool_migration::engine::MigrationTxState` has a new variant `Planned`, a committed
  transaction that has not been built. `MigrationTxState::from_stored` accepts its wire name
  `planned` with no txid.
- `zcash_pool_migration::engine::MigrationState::{mark_broadcast, mark_mined,
  set_transaction_proved}` leave a `Planned` transaction unchanged, and
  `MigrationState::apply_signature` returns `false` for one.
- `zcash_pool_migration::engine::MigrationTransaction::{pczt, txid}` return `Option<&[u8]>` and
  `Option<TxId>`, `None` for a `MigrationTxState::Planned` transaction.
- `zcash_pool_migration::build::sign_pczt` takes the network of the spend authorizing key, after the PCZT. It returns `BuildError::Build` for a PCZT of another network.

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
