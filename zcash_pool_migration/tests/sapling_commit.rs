//! Whole Sapling to Ironwood migrations, from the plan to the signed transfers, driven by the
//! in-memory `CommitMock` wallet.
#![cfg(feature = "orchard")]

use std::collections::{BTreeMap, BTreeSet};

use rand_chacha::ChaCha8Rng;
use rand_core::SeedableRng;
use zcash_protocol::{
    consensus::BlockHeight, constants::V7_TX_VERSION, value::COIN, zip315::TargetHeight,
};

use zcash_pool_migration::{
    engine::{
        BuildOutcome, MigrationBackend, MigrationPlan, MigrationState, MigrationTransferId,
        MigrationTxKind, MigrationTxState, PoolMigrationWrite, build_planned_transaction,
        commit_preparation, plan_migration,
    },
    pools::crossing::SaplingToIronwood,
    satisfiability::{
        AdvanceConfig, DuenessTargets, ReorgSettleDepth, ReplanThreshold, advance_migration,
    },
    scheduling::BlockSpacing,
    state::AdvanceStep,
    testing::{assert_preparation_laws, assert_transfer_laws},
};
use zcash_pool_migration_memory::{CommitMock, nu8_regtest_network};

/// The wallet of a Sapling to Ironwood migration.
type SaplingMock = CommitMock<SaplingToIronwood>;

/// The blocks after which the test wallet takes an observation as final.
const SETTLE_DEPTH: u32 = 10;

/// Derives the keys and the notes of the wallets, and the draws of the plans. Any value works.
const WALLET_SEED: u64 = 61;

/// Derives the draws of the transactions that are built after the commit. Any value works.
const BUILD_SEED: u64 = 62;

/// Plans and commits the migration of notes of the given values.
fn commit(
    values: &[u64],
) -> (
    SaplingMock,
    MigrationPlan,
    MigrationState<SaplingToIronwood>,
) {
    let network = nu8_regtest_network();
    let mut backend = CommitMock::new_sapling(WALLET_SEED, values);
    let mut rng = ChaCha8Rng::seed_from_u64(WALLET_SEED);
    let plan = plan_migration(&network, &backend, &mut rng).expect("the migration plans");
    let sk = backend.sk.clone();
    let target_height = target_height(&backend);
    let state = commit_preparation(
        &network,
        target_height,
        &mut backend,
        &sk,
        &plan,
        &mut rng,
        ReplanThreshold::DEFAULT,
    )
    .expect("the migration commits");
    (backend, plan, state)
}

/// The tip of the chain that `backend` observes.
fn tip(backend: &SaplingMock) -> BlockHeight {
    backend
        .chain_tip_height()
        .expect("the mock wallet is infallible")
}

/// The height of the next block that `backend` observes.
fn target_height(backend: &SaplingMock) -> TargetHeight {
    TargetHeight::from(tip(backend) + 1)
}

/// The ids of the transactions of `state` that are not built yet.
fn planned(state: &MigrationState<SaplingToIronwood>) -> BTreeSet<MigrationTransferId> {
    state
        .transactions()
        .iter()
        .filter(|tx| tx.state() == MigrationTxState::Planned)
        .map(|tx| tx.id())
        .collect()
}

/// The most transactions of `state` that wait for each other in a row. No schedule can sign the
/// migration in fewer sessions.
fn longest_chain(state: &MigrationState<SaplingToIronwood>) -> usize {
    let mut lengths: BTreeMap<MigrationTransferId, usize> = BTreeMap::new();
    // Every transaction comes after those that it depends on.
    for tx in state.transactions() {
        let producers = tx.depends_on().iter().map(|id| lengths[id]);
        lengths.insert(tx.id(), producers.max().unwrap_or(0) + 1);
    }
    lengths.into_values().max().unwrap_or(0)
}

/// Mines every transaction that is built, then builds and signs what the engine asks for. Returns
/// the ids of the transactions that it built.
fn mine_and_build(
    backend: &mut SaplingMock,
    state: &mut MigrationState<SaplingToIronwood>,
    rng: &mut ChaCha8Rng,
) -> BTreeSet<MigrationTransferId> {
    let built: Vec<MigrationTransferId> = state
        .transactions()
        .iter()
        .filter(|tx| tx.state() == MigrationTxState::Signed)
        .map(|tx| tx.id())
        .collect();
    let mined_height = tip(backend);
    for id in built {
        state.mark_mined(id, mined_height);
    }
    backend
        .replace_migration(state)
        .expect("the mock store is infallible");

    let config = AdvanceConfig::new(ReorgSettleDepth::new(SETTLE_DEPTH), BlockSpacing::UNIFORM);
    let next_height = target_height(backend);
    let targets = DuenessTargets::at(next_height);
    let step = advance_migration(backend, state, targets, &config, rng)
        .expect("the mock store is infallible")
        .step()
        .clone();
    let AdvanceStep::Build { ids } = step else {
        panic!("the engine asks for a build, got {step:?}");
    };
    let sk = backend.sk.clone();
    for id in &ids {
        let network = nu8_regtest_network();
        let outcome = build_planned_transaction(&network, backend, &sk, state, *id, rng)
            .expect("the transaction builds");
        assert!(matches!(outcome, BuildOutcome::Built(())));
    }
    backend
        .replace_migration(state)
        .expect("the mock store is infallible");
    ids.into_iter().collect()
}

/// Checks every transaction of a migration that is built to its end: each has the V7 format and the
/// shape of its kind, each transfer moves the denomination that the plan gives it, every spend is
/// signed, and no note is spent twice.
fn assert_migrates_as_planned(plan: &MigrationPlan, state: &MigrationState<SaplingToIronwood>) {
    let network = nu8_regtest_network();
    let mut nullifiers = BTreeSet::new();
    let mut crossings = BTreeSet::new();
    for tx in state.transactions() {
        let stored = tx.pczt().expect("the transaction is built");
        let pczt = pczt::Pczt::parse(stored).expect("the stored PCZT parses");
        let height = BlockHeight::from(tx.scheduled_height());

        assert_eq!(*pczt.global().tx_version(), V7_TX_VERSION);
        match tx.kind() {
            MigrationTxKind::Preparation { .. } => {
                assert_preparation_laws::<SaplingToIronwood, _>(&network, height, &pczt);
            }
            MigrationTxKind::Transfer { crossing } => {
                let value = plan.denominations().crossing_values()[crossing];
                assert_transfer_laws::<SaplingToIronwood, _>(&network, height, &pczt, value);
                assert!(crossings.insert(crossing), "each crossing is made once");
            }
        }
        for spend in pczt.sapling().spends() {
            assert!(spend.spend_auth_sig().is_some(), "every spend is signed");
            assert!(nullifiers.insert(*spend.nullifier()), "no double spend");
        }
    }
    assert_eq!(
        crossings.len(),
        plan.denominations().crossing_values().len()
    );
}

/// Migrates notes of the given values, and checks that each preparation layer after the first, and
/// then the transfers, wait until the notes that they spend are mined.
fn check_migration(values: &[u64]) {
    let (mut backend, plan, mut state) = commit(values);
    assert!(
        plan.preparation_layer_count() >= 2,
        "the preparation has layers that wait"
    );
    let mut rng = ChaCha8Rng::seed_from_u64(BUILD_SEED);

    let exp_planned: BTreeSet<MigrationTransferId> = state
        .transactions()
        .iter()
        .filter(|tx| !tx.depends_on().is_empty())
        .map(|tx| tx.id())
        .collect();
    assert_eq!(planned(&state), exp_planned);

    // The commit is the first session.
    let mut sessions = 1;
    while !planned(&state).is_empty() {
        let exp_built: BTreeSet<MigrationTransferId> = state
            .transactions()
            .iter()
            .filter(|tx| tx.state() == MigrationTxState::Planned)
            .filter(|tx| {
                !tx.depends_on()
                    .iter()
                    .any(|id| planned(&state).contains(id))
            })
            .map(|tx| tx.id())
            .collect();

        let built = mine_and_build(&mut backend, &mut state, &mut rng);

        assert_eq!(built, exp_built);
        sessions += 1;
    }

    assert_eq!(sessions, longest_chain(&state));
    assert_migrates_as_planned(&plan, &state);
}

/// One large note becomes more funding notes than one transaction can create.
#[test]
fn a_large_sapling_note_is_split_in_layers() {
    const LARGE_NOTE_VALUE: u64 = 1_000 * COIN;

    check_migration(&[LARGE_NOTE_VALUE]);
}

/// More small notes than one transaction can spend are first merged.
#[test]
fn many_small_sapling_notes_are_merged_in_layers() {
    const SMALL_NOTES: usize = 40;
    const SMALL_NOTE_VALUE: u64 = COIN / 200;

    check_migration(&[SMALL_NOTE_VALUE; SMALL_NOTES]);
}
