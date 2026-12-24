//! The wallet adapter of `zcash_pool_migration`, over a real wallet database that holds Sapling
//! notes.
#![cfg(all(
    feature = "orchard",
    feature = "pczt-tests",
    feature = "test-dependencies"
))]

use std::{collections::BTreeSet, convert::Infallible};

use incrementalmerkletree::{Position, frontier::Frontier};
use pczt::roles::tx_extractor::TransactionExtractor;
use proptest::prelude::*;
use rand_chacha::ChaCha8Rng;
use rand_core::SeedableRng;
use sapling::Nullifier;
use zcash_client_backend::data_api::{
    Account, InputSource, NullifierQuery, WalletRead,
    chain::ChainState,
    locking::OutputLockStore,
    testing::{
        AddressType, InitialChainState, TestBuilder, TestState, arb_received_note,
        pool::ShieldedPoolTester, sapling::SaplingPoolTester,
    },
    wallet::{TargetHeight, input_selection::LockFilter},
};
use zcash_client_backend::wallet::OutputRef;
use zcash_client_sqlite::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_pool_migration::{
    engine::{
        MigrationBackend, MigrationCrypto, MigrationProver, MigrationState, MigrationTransaction,
        MintedNoteObservation, PoolMigrationRead, ProveFailure,
    },
    pools::{crossing::SaplingToIronwood, sapling::SaplingNote},
    satisfiability::{ReorgSettleDepth, StepSatisfiability},
    testing::build_signed_transfer,
    wallet::{WalletMigration, WalletMigrationProver, WalletProveError, prover::SaplingProver},
};
use zcash_primitives::block::{BlockHash, testing::arb_block_hash};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    PoolType, ShieldedPool, TxId,
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters, ZIP212_GRACE_PERIOD},
    local_consensus::LocalNetwork,
    value::{COIN, MAX_MONEY, ZatBalance, Zatoshis},
    zip315::default_tx_expiry_delta,
};

/// The number of cases of each property: a case builds a wallet database.
const CASES: u32 = 8;
/// The number of cases of the properties that create proofs.
const PROVING_CASES: u32 = 2;
/// The value that the transfers move to Ironwood: with the fee, less than any generated note.
const CROSSING_VALUE: Zatoshis = Zatoshis::const_from_u64(COIN / 2);
/// The most notes a generated wallet holds.
const MAX_NOTES: usize = 4;
/// The smallest generated note, which covers the fee of a transfer.
const MIN_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(COIN);
/// The largest generated note: the total balance of a wallet must stay a valid amount.
const MAX_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(MAX_MONEY / MAX_NOTES as u64);

type State = TestState<BlockCache, TestDb, LocalNetwork>;
type SaplingFvk = <SaplingPoolTester as ShieldedPoolTester>::Fvk;

/// The store of a Sapling migration that was never started.
struct EmptyStore;

impl PoolMigrationRead for EmptyStore {
    type Error = Infallible;

    type Crossing = SaplingToIronwood;

    fn get_migration(&self) -> Result<Option<MigrationState<Self::Crossing>>, Self::Error> {
        Ok(None)
    }

    fn check_step_satisfiability(
        &self,
        _tx: &MigrationTransaction<Self::Crossing>,
        _settle: ReorgSettleDepth,
    ) -> Result<StepSatisfiability<Self::Crossing>, Self::Error> {
        panic!("a store with no migration is asked about no step")
    }

    fn mined_height(&self, _txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
        Ok(None)
    }
}

/// A wallet whose first block is the first of NU8, past the ZIP 212 grace period, within which a
/// PCZT cannot hold Sapling outputs. `prior_hash` is the hash of the block before it.
fn empty_wallet(prior_hash: BlockHash) -> State {
    let default = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    let canopy = default
        .activation_height(NetworkUpgrade::Canopy)
        .expect("Canopy activates");
    let first_block = canopy + ZIP212_GRACE_PERIOD;
    let network = default
        .activating_through(NetworkUpgrade::Nu8, first_block)
        .expect("the activation heights are in activation order");
    TestBuilder::new()
        .with_network(network)
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_initial_chain_state(move |_, _| InitialChainState {
            chain_state: ChainState::new(
                first_block - 1,
                prior_hash,
                Frontier::empty(),
                Frontier::empty(),
                Frontier::empty(),
            ),
            prior_sapling_roots: vec![],
            prior_orchard_roots: vec![],
        })
        .with_account_having_current_birthday()
        .build()
}

/// A wallet that received a Sapling note of each of `values`, in that order, one per block from the
/// block after `prior_hash`.
fn wallet_with_notes(prior_hash: BlockHash, values: &[(AddressType, Zatoshis)]) -> State {
    let mut st = empty_wallet(prior_hash);
    let fvk = SaplingPoolTester::test_account_fvk(&st);
    for &(address_type, value) in values {
        let (height, _, _) = st.generate_next_block(&fvk, address_type, value);
        st.scan_cached_blocks(height, 1);
    }
    st
}

/// The nullifiers of the unspent Sapling notes, as the wallet's scan recorded them.
fn scanned_nullifiers(st: &State) -> BTreeSet<Nullifier> {
    st.wallet()
        .get_sapling_nullifiers(NullifierQuery::Unspent)
        .expect("the nullifiers read")
        .into_iter()
        .map(|(_, nullifier)| nullifier)
        .collect()
}

/// The unified full viewing key of the test account.
fn account_ufvk(st: &State) -> UnifiedFullViewingKey {
    let account = st.test_account().expect("the test account exists");
    account.usk().to_unified_full_viewing_key()
}

/// The adapter of a Sapling migration of the test account, viewing with `ufvk`.
fn adapter(st: &State, ufvk: UnifiedFullViewingKey) -> WalletMigration<'_, TestDb, EmptyStore> {
    let account = st.test_account().expect("the test account exists").id();
    WalletMigration::new(st.wallet(), account, ufvk, EmptyStore)
}

/// The nullifier of `note` under the key `fvk` of the account that holds it.
fn nullifier(fvk: &SaplingFvk, note: &SaplingNote) -> Nullifier {
    let recipient = note.note().recipient();
    let (_, scope) = fvk
        .decrypt_diversifier(&recipient)
        .expect("the note is the account's");
    let position = note.position().expect("the note is mined");
    note.note().nf(&fvk.to_nk(scope), u64::from(position))
}

/// The height of the wallet's chain tip.
fn chain_tip(st: &State) -> BlockHeight {
    st.wallet()
        .chain_height()
        .expect("the tip reads")
        .expect("the wallet has a tip")
}

/// The creating transaction and the output index of each Sapling note of the test account.
fn note_outputs(st: &State) -> Vec<(TxId, u32)> {
    let account = st.test_account().expect("the test account exists").id();
    let target_height = TargetHeight::from(chain_tip(st) + 1);
    let received = st
        .wallet()
        .select_unspent_notes(
            account,
            &[ShieldedPool::Sapling],
            target_height,
            &[],
            LockFilter::Unfiltered,
        )
        .expect("the notes read");
    received
        .sapling()
        .iter()
        .map(|note| (*note.txid(), u32::from(note.output_index())))
        .collect()
}

/// The default expiry height of a transfer built at the wallet's chain tip, and of its locks.
fn expiry_height(st: &State) -> BlockHeight {
    let target_height = chain_tip(st) + 1;
    let branch_id = BranchId::for_height(st.network(), target_height);
    target_height + default_tx_expiry_delta(branch_id)
}

/// A signed transfer to Ironwood that spends the first Sapling note of the test account.
fn signed_transfer(st: &State, rng: &mut ChaCha8Rng) -> pczt::Pczt {
    let account = st.test_account().expect("the test account exists");
    let ufvk = account_ufvk(st);
    let note = adapter(st, ufvk.clone())
        .resolve_wallet_note(0)
        .expect("the wallet holds a note");
    let target_height = TargetHeight::from(chain_tip(st) + 1);
    let sk = account
        .usk()
        .sapling()
        .expect("the account has a Sapling key");
    build_signed_transfer::<SaplingToIronwood, _, _>(
        rng,
        st.network(),
        target_height,
        expiry_height(st),
        &ufvk,
        sk,
        note,
        CROSSING_VALUE,
    )
    .expect("the transfer builds")
}

/// A note that the test account receives.
fn arb_note() -> impl Strategy<Value = (AddressType, Zatoshis)> {
    arb_received_note(MIN_NOTE_VALUE, MAX_NOTE_VALUE)
}

/// The spending key of an account other than the test account.
fn other_account() -> UnifiedSpendingKey {
    /// A seed that no test account uses.
    const SEED: [u8; 32] = [0xA5; 32];
    let network = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    UnifiedSpendingKey::from_seed(&network, &SEED, zip32::AccountId::ZERO)
        .expect("the seed derives a key")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(CASES))]

    /// The adapter of a Sapling migration lists the account's Sapling notes in tree order, and
    /// resolves each with the position that its nullifier depends on.
    #[test]
    fn the_adapter_reads_sapling_notes_with_their_positions(
        prior_hash in arb_block_hash(),
        notes in prop::collection::vec(arb_note(), 1..=MAX_NOTES),
    ) {
        let st = wallet_with_notes(prior_hash, &notes);
        let exp_nullifiers = scanned_nullifiers(&st);
        let fvk = SaplingPoolTester::test_account_fvk(&st);
        let exp_values: Vec<Zatoshis> = notes.iter().map(|(_, value)| *value).collect();
        let exp_positions: Vec<Option<Position>> =
            (0u64..).take(notes.len()).map(|i| Some(Position::from(i))).collect();

        let adapter = adapter(&st, account_ufvk(&st));
        let values = adapter.spendable_source_note_values().expect("the values read");
        let resolved: Vec<SaplingNote> = (0..notes.len())
            .map(|index| adapter.resolve_wallet_note(index).expect("the note resolves"))
            .collect();

        let positions: Vec<Option<Position>> =
            resolved.iter().map(|note| note.position()).collect();
        let nullifiers: BTreeSet<_> = resolved.iter().map(|note| nullifier(&fvk, note)).collect();
        prop_assert_eq!(values, exp_values);
        prop_assert_eq!(positions, exp_positions);
        prop_assert_eq!(nullifiers, exp_nullifiers);
    }

    /// The adapter finds a mined Sapling note by the output that created it, and concludes nothing
    /// about it when it views with the key of another account.
    #[test]
    fn the_adapter_finds_a_minted_sapling_note(
        prior_hash in arb_block_hash(),
        note in arb_note(),
    ) {
        let st = wallet_with_notes(prior_hash, &[note]);
        let exp_nullifiers = scanned_nullifiers(&st);
        let fvk = SaplingPoolTester::test_account_fvk(&st);
        let (txid, output_index) = note_outputs(&st)[0];
        let other_ufvk = other_account().to_unified_full_viewing_key();

        let own = adapter(&st, account_ufvk(&st))
            .resolve_minted_note(txid, output_index)
            .expect("the adapter answers");
        let foreign = adapter(&st, other_ufvk)
            .resolve_minted_note(txid, output_index)
            .expect("the adapter answers");

        let MintedNoteObservation::Unspent(note) = own else {
            panic!("the note is unspent");
        };
        prop_assert_eq!(BTreeSet::from([nullifier(&fvk, &note)]), exp_nullifiers);
        let is_inconclusive =
            matches!(foreign, MintedNoteObservation::NotUnspent { as_of: None });
        prop_assert!(is_inconclusive);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(PROVING_CASES))]

    /// The prover completes a Sapling transfer from the wallet's own commitment trees: the
    /// transaction extracts, which verifies its proofs and signatures, spends the note, and moves
    /// the crossing value to Ironwood. The prover then locks that note and no other.
    #[test]
    fn a_sapling_transfer_is_proved_from_the_wallet(
        prior_hash in arb_block_hash(),
        notes in prop::collection::vec(arb_note(), 1..=MAX_NOTES),
        seed in any::<u64>(),
    ) {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let mut st = wallet_with_notes(prior_hash, &notes);
        let account = st.test_account().expect("the test account exists").id();
        let fvk = SaplingPoolTester::test_account_fvk(&st);
        let exp_note = adapter(&st, account_ufvk(&st))
            .resolve_wallet_note(0)
            .expect("the note resolves");
        let exp_nullifier = nullifier(&fvk, &exp_note);
        let (exp_txid, exp_index) = note_outputs(&st)[0];
        let exp_locked = vec![OutputRef::new(exp_txid, PoolType::SAPLING, exp_index)];
        let anchor_height = chain_tip(&st);
        let expiry_height = expiry_height(&st);
        let pczt = signed_transfer(&st, &mut rng);
        let parameters = LocalTxProver::bundled();
        let (spend_vk, output_vk) = parameters.verifying_keys();

        let source = SaplingProver::new(&parameters, &parameters);
        let mut prover =
            WalletMigrationProver::new_sapling(st.wallet_mut(), &mut rng, account, fvk, source);
        let proved = prover
            .prove_transfer(pczt.clone(), anchor_height)
            .expect("the transfer is proved");
        prover
            .lock_spent_notes(&pczt, expiry_height)
            .expect("the note is locked");
        let tx = TransactionExtractor::new(proved)
            .with_sapling(&spend_vk, &output_vk)
            .extract(&mut rng)
            .expect("the transaction is valid");
        let locked = st
            .wallet()
            .get_locked_outputs(account)
            .expect("the locks read");

        let sapling_bundle = tx.sapling_bundle().expect("the transfer spends from Sapling");
        let nullifiers: Vec<Nullifier> = sapling_bundle
            .shielded_spends()
            .iter()
            .map(|spend| *spend.nullifier())
            .collect();
        let ironwood_bundle = tx.ironwood_bundle().expect("the transfer pays Ironwood");
        let exp_balance = -ZatBalance::from(CROSSING_VALUE);
        prop_assert_eq!(nullifiers, vec![exp_nullifier]);
        prop_assert_eq!(*ironwood_bundle.value_balance(), exp_balance);
        prop_assert_eq!(locked, exp_locked);
    }

    /// A prover that views with the key of another account reports the note that its key does not
    /// recognize. It does not report the input as not available, which the engine can record as
    /// spent.
    #[test]
    fn a_prover_of_another_account_reports_the_key_mismatch(
        prior_hash in arb_block_hash(),
        note in arb_note(),
        seed in any::<u64>(),
    ) {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let mut st = wallet_with_notes(prior_hash, &[note]);
        let account = st.test_account().expect("the test account exists").id();
        let (exp_txid, exp_index) = note_outputs(&st)[0];
        let exp_note = OutputRef::new(exp_txid, PoolType::SAPLING, exp_index);
        let anchor_height = chain_tip(&st);
        let pczt = signed_transfer(&st, &mut rng);
        let other_ufvk = other_account().to_unified_full_viewing_key();
        let other_fvk = other_ufvk.sapling().expect("the account has a Sapling key").clone();
        let parameters = LocalTxProver::bundled();

        let source = SaplingProver::new(&parameters, &parameters);
        let result = WalletMigrationProver::new_sapling(
            st.wallet_mut(),
            &mut rng,
            account,
            other_fvk,
            source,
        )
        .prove_transfer(pczt, anchor_height);

        let Err(ProveFailure::Other(WalletProveError::ViewingKeyMismatch(note))) = result else {
            panic!("the key does not match, got {result:?}");
        };
        prop_assert_eq!(note, exp_note);
    }
}

/// Whole migrations, from the plan to the last mined transfer, over the wallet's own notes, trees
/// and store, with real proofs.
#[cfg(feature = "expensive-tests")]
mod whole_migration {
    use std::{collections::BTreeSet, convert::Infallible};

    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;
    use rusqlite::{Connection, named_params};
    use zcash_client_backend::data_api::{
        Account, WalletRead,
        testing::{AddressType, pool::ShieldedPoolTester, sapling::SaplingPoolTester},
        wallet::{ConfirmationsPolicy, TargetHeight},
    };
    use zcash_client_sqlite::{
        AccountUuid, pool_migration::sapling_ironwood::PoolMigrations, util::SystemClock,
    };
    use zcash_pool_migration::{
        engine::{
            BuildOutcome, MigrationPlan, MigrationState, MigrationStatus, MigrationTransaction,
            MigrationTransferId, MigrationTxKind, MigrationTxState, PoolMigrationRead,
            PoolMigrationWrite, ProveOutcome, ProvedTransaction, build_planned_transaction,
            commit_preparation, plan_migration, prove_preparation, prove_transfer,
        },
        pools::crossing::SaplingToIronwood,
        satisfiability::{
            AdvanceConfig, DuenessTargets, ReorgSettleDepth, ReplanThreshold, StepSatisfiability,
            advance_migration,
        },
        scheduling::BlockSpacing,
        state::{AdvanceStep, ProveTarget},
        wallet::{WalletMigration, WalletMigrationProver, prover::SaplingProver},
    };
    use zcash_primitives::{block::BlockHash, transaction::Transaction};
    use zcash_proofs::prover::LocalTxProver;
    use zcash_protocol::{
        TxId,
        consensus::BlockHeight,
        local_consensus::LocalNetwork,
        value::{BalanceError, COIN, Zatoshis},
        zip318::Zip318Classification,
    };

    use super::{State, account_ufvk, chain_tip, other_account, wallet_with_notes};

    /// The hash of the block before the first one of the wallets. Any value works.
    const PRIOR_HASH: BlockHash = BlockHash([0; 32]);
    /// Derives every random choice of a migration. Any value works.
    const SEED: u64 = 71;
    /// The blocks after which the wallet takes an observation as final.
    const SETTLE_DEPTH: u32 = 10;
    /// The most empty blocks that a migration may wait for: more than any schedule needs. It makes a
    /// migration that is stuck fail.
    const MAX_WAITING_BLOCKS: u32 = 5_000;

    /// A store that holds one migration in memory.
    ///
    /// [`WalletMigration`] borrows the wallet for as long as it exists, and [`PoolMigrations`] needs
    /// the connection of the same wallet mutably. So the adapter gets a copy of the migration, and
    /// the test persists the result.
    struct MemoryStore(Option<MigrationState<SaplingToIronwood>>);

    impl PoolMigrationRead for MemoryStore {
        type Error = Infallible;

        type Crossing = SaplingToIronwood;

        fn get_migration(&self) -> Result<Option<MigrationState<Self::Crossing>>, Self::Error> {
            Ok(self.0.clone())
        }

        fn check_step_satisfiability(
            &self,
            _tx: &MigrationTransaction<Self::Crossing>,
            _settle: ReorgSettleDepth,
        ) -> Result<StepSatisfiability<Self::Crossing>, Self::Error> {
            panic!("the wallet's store decides the steps")
        }

        fn mined_height(&self, _txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
            panic!("the wallet's store decides the steps")
        }
    }

    impl PoolMigrationWrite for MemoryStore {
        fn replace_migration(
            &mut self,
            state: &MigrationState<Self::Crossing>,
        ) -> Result<(), Self::Error> {
            self.0 = Some(state.clone());
            Ok(())
        }

        fn update_transaction(
            &mut self,
            _id: MigrationTransferId,
            _state: MigrationTxState,
        ) -> Result<(), Self::Error> {
            panic!("the wallet's store records the steps")
        }

        fn store_proved_transaction(
            &mut self,
            _state: &mut MigrationState<Self::Crossing>,
            _proven: ProvedTransaction,
        ) -> Result<(), Self::Error> {
            panic!("the wallet's store records the steps")
        }
    }

    /// A wallet that migrates its Sapling notes, and the chain that it scans.
    struct Run {
        st: State,
        parameters: LocalTxProver,
        rng: ChaCha8Rng,
        plan: MigrationPlan,
        state: MigrationState<SaplingToIronwood>,
        /// The transactions that the wallet broadcast.
        broadcast: Vec<Transaction>,
        /// The times that the user signed: once at the commit, then once for each build step.
        signing_sessions: usize,
    }

    impl Run {
        /// Commits the migration of notes of the given values.
        fn commit(values: &[Zatoshis]) -> Self {
            let notes: Vec<_> = values
                .iter()
                .map(|value| (AddressType::DefaultExternal, *value))
                .collect();
            let st = wallet_with_notes(PRIOR_HASH, &notes);
            let account = st.test_account().expect("the test account exists");
            let sk = account
                .usk()
                .sapling()
                .expect("the account has a Sapling key");
            let ufvk = account_ufvk(&st);
            let target_height = TargetHeight::from(chain_tip(&st) + 1);
            let mut rng = ChaCha8Rng::seed_from_u64(SEED);
            let mut adapter =
                WalletMigration::new(st.wallet(), account.id(), ufvk, MemoryStore(None));
            let plan = plan_migration(st.network(), &adapter, &mut rng).expect("the wallet plans");
            let state = commit_preparation(
                st.network(),
                target_height,
                &mut adapter,
                sk,
                &plan,
                &mut rng,
                ReplanThreshold::DEFAULT,
            )
            .expect("the migration commits");

            let mut run = Self {
                st,
                parameters: LocalTxProver::bundled(),
                rng,
                plan,
                state,
                broadcast: vec![],
                signing_sessions: 1,
            };
            run.persist();
            run
        }

        fn account(&self) -> AccountUuid {
            self.st
                .test_account()
                .expect("the test account exists")
                .id()
        }

        /// The wallet's store of Sapling migrations.
        fn store(&mut self) -> PoolMigrations<&mut Connection, LocalNetwork, SystemClock> {
            let account = self.account();
            let network = *self.st.network();
            let conn = self.st.wallet_mut().conn_mut();
            PoolMigrations::for_account(network, SystemClock, conn, account)
                .expect("the account exists")
        }

        /// Writes the migration to the wallet's store, and checks that it reads back unchanged.
        fn persist(&mut self) {
            let state = self.state.clone();
            let mut store = self.store();
            store
                .replace_migration(&state)
                .expect("the migration persists");
            let stored = store.get_migration().expect("the migration reads");
            assert_eq!(stored, Some(state));
        }

        fn transaction(&self, id: MigrationTransferId) -> &MigrationTransaction<SaplingToIronwood> {
            self.state
                .transactions()
                .iter()
                .find(|tx| tx.id() == id)
                .expect("the migration has the transaction")
        }

        /// The next step of the migration, which the engine decides from the wallet's store.
        fn next_step(&mut self) -> AdvanceStep {
            let spacing = BlockSpacing::for_network(self.st.network());
            let config = AdvanceConfig::new(ReorgSettleDepth::new(SETTLE_DEPTH), spacing);
            let targets = DuenessTargets::at(TargetHeight::from(chain_tip(&self.st) + 1));
            let mut state = self.state.clone();
            let mut rng = self.rng.clone();
            let step = advance_migration(&mut self.store(), &mut state, targets, &config, &mut rng)
                .expect("the store answers")
                .step()
                .clone();
            self.state = state;
            self.rng = rng;
            step
        }

        /// Builds and signs the transactions `ids`, whose inputs are now mined.
        fn build(&mut self, ids: &[MigrationTransferId]) {
            let account = self.st.test_account().expect("the test account exists");
            let sk = account
                .usk()
                .sapling()
                .expect("the account has a Sapling key");
            let ufvk = account_ufvk(&self.st);
            let store = MemoryStore(Some(self.state.clone()));
            let adapter = WalletMigration::new(self.st.wallet(), account.id(), ufvk, store);
            for id in ids {
                let network = self.st.network();
                let outcome = build_planned_transaction(
                    network,
                    &adapter,
                    sk,
                    &mut self.state,
                    *id,
                    &mut self.rng,
                )
                .expect("the transaction builds");
                assert!(matches!(outcome, BuildOutcome::Built(())));
            }
            self.signing_sessions += 1;
            self.persist();
        }

        /// Proves the transaction `target` against the wallet's trees.
        fn prove(&mut self, target: &ProveTarget) {
            let account = self.account();
            let network = *self.st.network();
            let tip = chain_tip(&self.st);
            let fvk = SaplingPoolTester::test_account_fvk(&self.st);
            let source = SaplingProver::new(&self.parameters, &self.parameters);
            let mut prover_rng = self.rng.clone();
            prover_rng.set_stream(u64::from(u32::from(target.id())) + 1);
            let mut prover = WalletMigrationProver::new_sapling(
                self.st.wallet_mut(),
                prover_rng,
                account,
                fvk,
                source,
            );
            let outcome = match target.kind() {
                MigrationTxKind::Preparation { .. } => {
                    prove_preparation(&mut prover, &mut self.state, target.id(), tip)
                }
                MigrationTxKind::Transfer { .. } => prove_transfer(
                    &network,
                    &mut prover,
                    &mut self.state,
                    target.id(),
                    tip,
                    &mut self.rng,
                ),
            }
            .expect("the transaction is provable");
            let ProveOutcome::Proved(proved) = outcome else {
                panic!("the transaction is proved, got {outcome:?}");
            };
            let mut state = self.state.clone();
            self.store()
                .store_proved_transaction(&mut state, proved)
                .expect("the proof persists");
            self.state = state;
        }

        /// Broadcasts the transaction `id`, and returns it. No block contains it yet.
        fn broadcast(&mut self, id: MigrationTransferId) -> Transaction {
            let exp_txid = self.transaction(id).txid();
            let (spend_vk, output_vk) = self.parameters.verifying_keys();
            let state = self.state.clone();
            let mut rng = self.rng.clone();
            let tx = self
                .store()
                .take_transaction_for_broadcast(&mut rng, &spend_vk, &output_vk, &state, id)
                .expect("the transaction is valid");
            self.rng = rng;
            assert_eq!(Some(tx.txid()), exp_txid);
            self.state.mark_broadcast(id);
            self.persist();
            tx
        }

        /// Mines `tx` in the next block, which the wallet scans. The engine finds it there.
        fn mine(&mut self, tx: &Transaction) -> BlockHeight {
            /// The index of the transaction in its block, after the coinbase transaction.
            const TX_INDEX: usize = 1;
            let (height, _) = self.st.generate_next_block_from_tx(TX_INDEX, tx);
            self.st.scan_cached_blocks(height, 1);
            height
        }

        /// Does what the engine asks for, until `is_last` accepts a step, which it returns without
        /// doing it.
        fn drive_until(&mut self, is_last: impl Fn(&AdvanceStep) -> bool) -> AdvanceStep {
            let mut waited = 0;
            loop {
                let step = self.next_step();
                if is_last(&step) {
                    return step;
                }
                match step {
                    AdvanceStep::Build { ids } => self.build(&ids),
                    AdvanceStep::Prove { transactions } => {
                        for target in &transactions {
                            self.prove(target);
                        }
                    }
                    AdvanceStep::Broadcast { id } => {
                        let tx = self.broadcast(id);
                        self.mine(&tx);
                        self.broadcast.push(tx);
                    }
                    AdvanceStep::Waiting => {
                        assert!(waited < MAX_WAITING_BLOCKS, "the migration is stuck");
                        waited += 1;
                        self.st.generate_and_scan_empty_blocks(1);
                    }
                    step => panic!("no step of this migration is {step:?}"),
                }
            }
        }

        /// The classification against ZIP 318 that the wallet's history reports for `txid`.
        fn classification(&self, txid: TxId) -> i64 {
            self.st
                .wallet()
                .conn()
                .query_row(
                    "SELECT zip318_kind FROM v_transactions WHERE txid = :txid",
                    named_params! {":txid": txid.as_ref()},
                    |row| row.get(0),
                )
                .expect("the history has the transaction")
        }

        /// Drives the migration to its end, and checks that the wallet then holds in Ironwood the
        /// value that the plan migrates, and that it lost nothing but the fees.
        fn complete(mut self, funded: Zatoshis) -> Self {
            self.drive_until(|step| matches!(step, AdvanceStep::Complete));

            let latest = self
                .store()
                .latest_migration()
                .expect("the history reads")
                .expect("the migration is stored");
            assert_eq!(latest.status(), MigrationStatus::Complete);
            assert_eq!(self.broadcast.len(), self.state.transactions().len());
            let mut fees = Zatoshis::ZERO;
            for tx in &self.broadcast {
                let fee = tx
                    .fee_paid(|_| Ok::<_, BalanceError>(None))
                    .expect("the transaction balances")
                    .expect("the transaction has no transparent input");
                fees = (fees + fee).expect("a valid amount");
                let exp_classification = Zip318Classification::Nonconforming.to_code();
                assert_eq!(self.classification(tx.txid()), exp_classification);
            }
            let crossed: Zatoshis = self
                .broadcast
                .iter()
                .filter_map(|tx| tx.ironwood_bundle())
                .map(|bundle| Zatoshis::try_from(-*bundle.value_balance()).expect("value enters"))
                .sum::<Option<_>>()
                .expect("a valid amount");
            let exp_migrated = self.plan.denominations().total_migratable();
            let exp_total = (funded - fees).expect("the notes pay the fees");
            let account = self.account();
            let summary = self
                .st
                .wallet()
                .get_wallet_summary(ConfirmationsPolicy::MIN)
                .expect("the balances read")
                .expect("the wallet is scanned");
            let balance = &summary.account_balances()[&account];
            assert_eq!(crossed, exp_migrated);
            assert_eq!(balance.ironwood_balance().total(), exp_migrated);
            assert_eq!(balance.total(), exp_total);
            self
        }

        /// The nullifiers of the transfers that are signed.
        fn signed_transfer_nullifiers(&self) -> BTreeSet<sapling::Nullifier> {
            self.state
                .transactions()
                .iter()
                .filter(|tx| matches!(tx.kind(), MigrationTxKind::Transfer { .. }))
                .filter(|tx| tx.state() == MigrationTxState::Signed)
                .flat_map(|tx| tx.spend_nullifiers().clone())
                .collect()
        }
    }

    /// The sum of `values`.
    fn total(values: &[Zatoshis]) -> Zatoshis {
        values
            .iter()
            .copied()
            .sum::<Option<_>>()
            .expect("a valid amount")
    }

    /// More notes than one transaction can spend are merged in layers. A layer is signed only once
    /// the notes that it spends are mined, so the user signs several times.
    #[test]
    fn a_preparation_in_layers_is_signed_in_several_sessions() {
        const NOTES: usize = 40;
        const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(COIN / 200);
        let values = [NOTE_VALUE; NOTES];

        let run = Run::commit(&values).complete(total(&values));

        let layers = run.plan.preparation_layer_count();
        assert!(layers >= 2, "the preparation has layers");
        // Each layer after the first, and then the transfers, wait for the layer before them.
        assert!(run.signing_sessions > layers);
    }

    /// A reorg after the transfers are signed mines the preparation again, behind an output of
    /// somebody else. The funding notes move in the commitment tree, which changes their nullifiers,
    /// so the signed transfers are void. The engine asks to build them again, and the migration ends
    /// as planned.
    #[test]
    fn a_reorg_that_moves_the_funding_notes_rebuilds_the_transfers() {
        const VALUE: Zatoshis = Zatoshis::const_from_u64(COIN / 2);

        // Setup: the only preparation is mined, and the transfers that spend its notes are signed.
        let mut run = Run::commit(&[VALUE]);
        let AdvanceStep::Build { ids } =
            run.drive_until(|step| matches!(step, AdvanceStep::Build { .. }))
        else {
            unreachable!("the drive stops at a build")
        };
        let mined_height = chain_tip(&run.st);
        run.build(&ids);
        let old_nullifiers = run.signed_transfer_nullifiers();
        assert_eq!(old_nullifiers.len(), ids.len());
        let [preparation] = run.broadcast.as_slice() else {
            panic!("the preparation is one transaction");
        };
        let preparation = preparation.clone();

        // The reorg.
        run.st.truncate_to_height(mined_height - 1);
        run.state = run
            .store()
            .get_migration()
            .expect("the migration reads")
            .expect("the migration is in progress");
        for id in &ids {
            assert_eq!(run.transaction(*id).state(), MigrationTxState::Planned);
        }
        let other_ufvk = other_account().to_unified_full_viewing_key();
        let other_fvk = other_ufvk.sapling().expect("the account has a Sapling key");
        let (height, _, _) =
            run.st
                .generate_next_block(other_fvk, AddressType::DefaultExternal, VALUE);
        run.st.scan_cached_blocks(height, 1);
        run.mine(&preparation);

        let AdvanceStep::Build { ids: exp_ids } = run.next_step() else {
            panic!("the engine asks to build the transfers again");
        };
        assert_eq!(exp_ids, ids);
        run.build(&ids);
        let new_nullifiers = run.signed_transfer_nullifiers();
        assert_eq!(new_nullifiers.len(), ids.len());
        assert!(new_nullifiers.is_disjoint(&old_nullifiers));
        run.complete(VALUE);
    }
}
