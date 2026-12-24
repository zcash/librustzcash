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
        AddressType, InitialChainState, TestBuilder, TestState, pool::ShieldedPoolTester,
        sapling::SaplingPoolTester,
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
    value::{COIN, ZatBalance, Zatoshis, testing::arb_zatoshis},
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

/// An address of the account and a value for a note sent to it.
fn arb_note() -> impl Strategy<Value = (AddressType, Zatoshis)> {
    let address_type = prop_oneof![
        Just(AddressType::DefaultExternal),
        Just(AddressType::Internal)
    ];
    let value = arb_zatoshis().prop_filter_map("the note is large enough", |value| {
        // A wallet's total balance must stay a valid amount.
        let value = Zatoshis::from_u64(u64::from(value) / MAX_NOTES as u64).ok()?;
        (value >= MIN_NOTE_VALUE).then_some(value)
    });
    (address_type, value)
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
