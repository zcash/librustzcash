//! The SQLite pool-migration store instantiated for the Sapling -> Ironwood migration; tables
//! prefixed `sapling_ironwood_migration[s]_`.
//!
//! It wraps the generic (private) store with this pool's table names, exposing a concrete
//! [`PoolMigrations`] that implements [`PoolMigrationRead`] / [`PoolMigrationWrite`], as
//! [`orchard_ironwood`](super::orchard_ironwood) does for the Orchard -> Ironwood migration.
//!
//! The nullifier of a Sapling note depends on the note's position in the note commitment tree, so
//! a transaction that spends a note of the migration itself is stored without a PCZT until that
//! note is mined.
//!
//! [`PoolMigrationRead`]: zcash_pool_migration::engine::PoolMigrationRead
//! [`PoolMigrationWrite`]: zcash_pool_migration::engine::PoolMigrationWrite

use rusqlite::Connection;
use zcash_pool_migration::pools::{binding::BindingTime, crossing::SaplingToIronwood};
use zcash_protocol::{consensus::BlockHeight, zip318::Zip318Classification};

use super::{
    facade::{self, StoredCrossing, sealed::StoredCrossingOps},
    store::{self, SourceRootAt, Tables},
};

#[cfg(feature = "orchard")]
use {
    crate::util::Clock,
    pczt::roles::tx_extractor::TransactionExtractor,
    rand_core::{CryptoRng, Rng},
    sapling::circuit::{OutputVerifyingKey, SpendVerifyingKey},
    std::borrow::BorrowMut,
    zcash_pool_migration::{
        engine::{MigrationState, MigrationTransferId},
        pools::{Spendable, sapling::Sapling},
    },
    zcash_primitives::transaction::Transaction,
    zcash_protocol::consensus::Parameters,
};

/// A failure reading or writing the pool-migration store.
pub use super::error::Error;
/// Why a proven migration PCZT could not be finalized into a `Transaction`.
#[cfg(feature = "orchard")]
pub use super::error::FinalizeError;

/// The Sapling -> Ironwood table and index names this store operates over.
static TABLES: Tables = Tables {
    migrations: "sapling_ironwood_migrations",
    crossing_values: "sapling_ironwood_migration_crossing_values",
    prep_inputs: "sapling_ironwood_migration_prep_inputs",
    prep_outputs: "sapling_ironwood_migration_prep_outputs",
    prep_direct_funding: "sapling_ironwood_migration_prep_direct_funding",
    transactions: "sapling_ironwood_migration_transactions",
    transaction_deps: "sapling_ironwood_migration_transaction_deps",
    spend_nullifiers: "sapling_ironwood_migration_spend_nullifiers",
    minted_outputs: "sapling_ironwood_migration_minted_outputs",
    tx_due_index: "idx_sapling_ironwood_migration_tx_due",
    account_index: "idx_sapling_ironwood_migrations_account",
    source_notes: "sapling_received_notes",
    source_note_spends: "sapling_received_note_spends",
    source_note_spends_note_fk: "sapling_received_note_id",
    source_tree_checkpoints: "sapling_tree_checkpoints",
    nullifier_binding: BindingTime::InputsMined,
    source_anchor: |pczt| *pczt.sapling().anchor(),
    // ZIP 318 admits no Sapling bundle.
    classification: |_| Zip318Classification::Nonconforming,
};

// `Spendable` exists only under the `orchard` feature, so `TABLES` repeats its value.
#[cfg(feature = "orchard")]
const _: () = assert!(matches!(
    <Sapling as Spendable>::NULLIFIER_BINDING,
    BindingTime::InputsMined
));

/// The root of the Sapling note commitment tree at the checkpoint `height`, read through the
/// transaction `view`; see [`facade::root_or_none`].
fn sapling_root_at(
    view: &rusqlite::Transaction<'_>,
    height: BlockHeight,
) -> Result<Option<[u8; 32]>, Error> {
    const TREE: &str = "sapling commitment tree";

    let root = crate::sapling_tree(view).and_then(|tree| tree.root_at_checkpoint_id(&height));
    facade::root_or_none(root, TREE).map(|root| root.map(|root| root.to_bytes()))
}

impl StoredCrossingOps for SaplingToIronwood {
    fn tables() -> &'static Tables {
        &TABLES
    }

    fn source_root_at() -> Option<SourceRootAt> {
        Some(sapling_root_at)
    }
}

impl StoredCrossing for SaplingToIronwood {}

/// Create the Sapling -> Ironwood pool-migration tables and their indexes on `conn`; idempotent.
///
/// The `sapling_ironwood_migration_tables` schema migration calls this while it is unreleased.
/// Once it is released, it must create the tables from a frozen copy of this DDL (see
/// [`store::init`]).
pub(crate) fn init_migration_tables(conn: &Connection) -> rusqlite::Result<()> {
    store::init(conn, &TABLES)
}

/// The Sapling -> Ironwood pool-migration store.
pub type PoolMigrations<C, P, CL> = facade::PoolMigrations<C, P, CL, SaplingToIronwood>;

#[cfg(feature = "orchard")]
impl<C, P, CL> PoolMigrations<C, P, CL>
where
    C: BorrowMut<Connection>,
    P: Parameters,
    CL: Clock,
{
    /// Extracts the final transaction from the proved migration transaction `proved` of `state`,
    /// records it in the wallet's own transaction tables, and returns it for submission. The
    /// record and `state` are written in one database transaction.
    ///
    /// This does for a Sapling migration what
    /// [`orchard_ironwood::PoolMigrations::take_transaction_for_broadcast`] does for an Orchard
    /// one, under the same contract: the spent notes count as spent from here on, calling it again
    /// returns the same transaction over the same record, and the caller then records the outcome
    /// of the submission in `state`.
    ///
    /// `spend_vk` and `output_vk` are the Sapling verifying keys, against which the proofs are
    /// verified. `rng` provides the randomness for the binding signatures and for verifying the
    /// extracted transaction.
    ///
    /// [`orchard_ironwood::PoolMigrations::take_transaction_for_broadcast`]:
    ///     super::orchard_ironwood::PoolMigrations::take_transaction_for_broadcast
    pub fn take_transaction_for_broadcast<R>(
        &mut self,
        rng: R,
        spend_vk: &SpendVerifyingKey,
        output_vk: &OutputVerifyingKey,
        state: &MigrationState<SaplingToIronwood>,
        proved: MigrationTransferId,
    ) -> Result<Transaction, Error>
    where
        R: Rng + CryptoRng,
    {
        let finalized = facade::finalize_spends(state, proved)?;
        let tx = TransactionExtractor::new(finalized)
            .with_sapling(spend_vk, output_vk)
            .extract(rng)
            .map_err(|e| Error::Finalize(FinalizeError::Extract(e)))?;
        self.record_for_broadcast(state, proved, &tx)?;
        Ok(tx)
    }
}

#[cfg(all(test, feature = "orchard"))]
mod tests {
    use core::num::NonZeroU32;
    use std::collections::{BTreeSet, HashSet};

    use pczt::roles::creator::Creator;
    use proptest::prelude::*;
    use sapling::Nullifier;
    use shardtree::{error::ShardTreeError, store::ShardStore};
    use zcash_client_backend::data_api::{
        Account, NullifierQuery, WalletCommitmentTrees, WalletRead,
        anchor_retention::AnchorRetentionInterval,
        testing::{
            AddressType, TestBuilder, TestState, ironwood_active_network, pool::ShieldedPoolTester,
            sapling::SaplingPoolTester,
        },
    };
    use zcash_pool_migration::{
        denomination::DenominationPlan,
        engine::{
            BuiltTransaction, MigrationState, MigrationStatus, MigrationTransaction,
            MigrationTransferId, MigrationTxKind, MigrationTxState, PoolMigrationRead,
            PoolMigrationWrite,
        },
        pools::crossing::{Crossing, OrchardToIronwood, SaplingToIronwood},
        preparation::PreparationPlan,
        satisfiability::{
            ReorgSettleDepth, ReplanThreshold, StepSatisfiability, UnsatisfiableCause,
        },
        scheduling::AnchorBucketInterval,
        testing::{arb_migration_state, assert_empty_is_none, assert_put_get_roundtrip},
    };
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{
        TxId,
        consensus::{BlockHeight, BranchId, NetworkConstants, Parameters},
        local_consensus::LocalNetwork,
        value::{COIN, Zatoshis},
        zip315::TargetHeight,
        zip318::{Zip318Classification, Zip318TxKind},
    };

    use crate::{
        pool_migration::{self, PoolMigrations, StoredCrossing},
        testing::{
            BlockCache,
            db::{TestDb, TestDbFactory},
        },
        util::SystemClock,
    };

    /// The number of cases of each property: a case builds a wallet database.
    const CASES: u32 = 16;
    /// The blocks after which the tests take an observation as final.
    const SETTLE: ReorgSettleDepth = ReorgSettleDepth::new(10);
    /// The empty blocks scanned after the note: more than [`SETTLE`].
    const BLOCKS_AFTER_NOTE: usize = 12;
    /// The value that the migrations with one transfer move to Ironwood.
    const CROSSING_VALUE: Zatoshis = Zatoshis::const_from_u64(COIN);
    /// The fee buffer of the migrations with one transfer. Any value works.
    const FEE_BUFFER: Zatoshis = Zatoshis::const_from_u64(20_000);
    /// The id of the transaction of the migrations with one transfer. Any value works.
    const TXID: TxId = TxId::from_bytes([7; 32]);
    /// An encoding of a tree root that no wallet of these tests has. Any small value works.
    const UNKNOWN_ROOT: [u8; 32] = [1; 32];

    type State = TestState<BlockCache, TestDb, LocalNetwork>;

    /// A wallet with an account and no notes.
    fn wallet() -> State {
        wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK)
    }

    /// A wallet of `network` with an account and no notes.
    fn wallet_on(network: LocalNetwork) -> State {
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build()
    }

    /// The migrations of the crossing `X` that `st` stores for its test account.
    fn store<X>(
        st: &mut State,
    ) -> PoolMigrations<&mut rusqlite::Connection, LocalNetwork, SystemClock, X>
    where
        X: StoredCrossing,
    {
        let account = st.test_account().expect("the test account exists").id();
        let network = *st.network();
        let conn = st.wallet_mut().conn_mut();
        PoolMigrations::for_account(network, SystemClock, conn, account)
            .expect("the account exists")
    }

    /// The latest migration of the crossing `X` that `st` stores for its test account.
    fn latest<X>(st: &mut State) -> Option<MigrationState<X>>
    where
        X: StoredCrossing,
    {
        store::<X>(st)
            .latest_migration()
            .expect("the history reads")
    }

    /// `state` as a migration out of Sapling, with the same bytes as nullifiers.
    fn from_sapling(
        state: &MigrationState<OrchardToIronwood>,
    ) -> MigrationState<SaplingToIronwood> {
        let transactions = state
            .transactions()
            .iter()
            .map(|tx| {
                let nullifiers = tx
                    .spend_nullifiers()
                    .iter()
                    .map(|nullifier| Nullifier(OrchardToIronwood::nullifier_to_bytes(nullifier)))
                    .collect();
                MigrationTransaction::from_parts(
                    tx.id(),
                    tx.kind(),
                    tx.built().cloned(),
                    tx.depends_on().clone(),
                    tx.scheduled_height(),
                    tx.expiry_height(),
                    tx.anchor_boundary(),
                    tx.state(),
                    tx.lock_owner(),
                    tx.unsatisfiable(),
                    nullifiers,
                    tx.broadcast_failure_at(),
                    tx.source_change(),
                )
                .expect("the artifact still matches the state")
            })
            .collect();
        MigrationState::from_parts(
            state.status(),
            state.denominations().clone(),
            state.preparation().clone(),
            transactions,
            state.anchor_bucket_interval(),
            state.replan_threshold(),
        )
    }

    /// An arbitrary migration out of Sapling.
    fn arb_sapling_migration() -> impl Strategy<Value = MigrationState<SaplingToIronwood>> {
        arb_migration_state().prop_map(|state| from_sapling(&state))
    }

    /// The plan of the migrations with one transfer.
    fn one_transfer_plan() -> DenominationPlan {
        let total = (CROSSING_VALUE + FEE_BUFFER).expect("a valid amount");
        DenominationPlan::from_stored_parts(
            vec![CROSSING_VALUE],
            FEE_BUFFER,
            None,
            Zatoshis::ZERO,
            total,
            CROSSING_VALUE,
        )
        .expect("the plan is consistent")
    }

    /// A migration with one transfer, which stores `pczt` and spends the note of `nullifier`.
    fn one_transfer<X>(
        state: MigrationTxState,
        boundary: BlockHeight,
        pczt: Vec<u8>,
        nullifier: X::Nullifier,
    ) -> MigrationState<X>
    where
        X: Crossing,
    {
        let built = BuiltTransaction::from_parts(pczt, TXID, Vec::new());
        let transfer = MigrationTransaction::from_parts(
            MigrationTransferId::new(0),
            MigrationTxKind::Transfer { crossing: 0 },
            Some(built),
            Vec::new(),
            TargetHeight::from(boundary + 1),
            BlockHeight::from_u32(0),
            Some(boundary),
            state,
            None,
            None,
            vec![nullifier],
            None,
            None,
        )
        .expect("the transfer is built");
        MigrationState::from_parts(
            MigrationStatus::InProgress,
            one_transfer_plan(),
            PreparationPlan::from_parts(Vec::new(), Vec::new()),
            vec![transfer],
            AnchorBucketInterval::ZIP_318,
            ReplanThreshold::DEFAULT,
        )
    }

    #[test]
    fn a_new_wallet_stores_no_migration() {
        let mut st = wallet();
        assert_empty_is_none(&store::<SaplingToIronwood>(&mut st));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(CASES))]

        #[test]
        fn a_stored_migration_reads_back(state in arb_sapling_migration()) {
            let mut st = wallet();
            assert_put_get_roundtrip(&mut store::<SaplingToIronwood>(&mut st), &state);
        }

        /// An account can store a migration of each crossing. Neither changes the other, and the
        /// wallet retains the anchors that the unfinished ones need.
        #[test]
        fn the_crossings_do_not_share_migrations(
            orchard in arb_migration_state(),
            sapling in arb_sapling_migration(),
        ) {
            let mut st = wallet();
            let exp_intervals: BTreeSet<AnchorRetentionInterval> = [
                (orchard.status(), orchard.anchor_bucket_interval()),
                (sapling.status(), sapling.anchor_bucket_interval()),
            ]
            .into_iter()
            .filter(|(status, _)| !status.is_terminal())
            .map(|(_, interval)| AnchorRetentionInterval::custom(interval.block_count()))
            .collect();

            store(&mut st).replace_migration(&orchard).expect("the migration persists");
            store(&mut st).replace_migration(&sapling).expect("the migration persists");

            let intervals = pool_migration::active_anchor_bucket_intervals(&st.wallet().db().conn)
                .expect("the intervals read");
            prop_assert_eq!(latest(&mut st), Some(orchard));
            prop_assert_eq!(latest(&mut st), Some(sapling));
            prop_assert_eq!(intervals, exp_intervals);
        }
    }

    /// A truncation of the wallet below the block of a mined transfer rolls back the migrations of
    /// both crossings, in the database transaction of the caller: undoing it undoes both.
    #[test]
    fn a_truncation_rolls_back_the_migrations_of_both_crossings() {
        const NULLIFIER: [u8; 32] = [0; 32];
        const PCZT: [u8; 1] = [0xAB];
        /// The boundary of both transfers. Any height works.
        const BOUNDARY: BlockHeight = BlockHeight::from_u32(1_000);

        let truncation_height = BOUNDARY + 1;
        let mined = MigrationTxState::Mined {
            txid: TXID,
            height: truncation_height + 1,
        };
        let broadcast = MigrationTxState::Broadcast { txid: TXID };
        let orchard_nullifier =
            OrchardToIronwood::nullifier_from_bytes(&NULLIFIER).expect("zero is canonical");
        let orchard = |state| {
            one_transfer::<OrchardToIronwood>(state, BOUNDARY, PCZT.to_vec(), orchard_nullifier)
        };
        let sapling = |state| {
            one_transfer::<SaplingToIronwood>(state, BOUNDARY, PCZT.to_vec(), Nullifier(NULLIFIER))
        };
        let mut st = wallet();
        store(&mut st)
            .replace_migration(&orchard(mined))
            .expect("the migration persists");
        store(&mut st)
            .replace_migration(&sapling(mined))
            .expect("the migration persists");

        let conn = st.wallet_mut().conn_mut();
        let undone = conn.transaction().expect("the transaction starts");
        pool_migration::truncate_to_height(&undone, truncation_height)
            .expect("the migrations truncate");
        undone.rollback().expect("the transaction rolls back");
        assert_eq!(latest(&mut st), Some(orchard(mined)));
        assert_eq!(latest(&mut st), Some(sapling(mined)));

        let conn = st.wallet_mut().conn_mut();
        let kept = conn.transaction().expect("the transaction starts");
        pool_migration::truncate_to_height(&kept, truncation_height)
            .expect("the migrations truncate");
        kept.commit().expect("the transaction commits");
        assert_eq!(latest(&mut st), Some(orchard(broadcast)));
        assert_eq!(latest(&mut st), Some(sapling(broadcast)));
    }

    /// The history of the wallet lists the scheduled transactions of both crossings, each with the
    /// classification that the transaction gets once it is broadcast.
    #[test]
    fn the_history_lists_scheduled_transactions_of_both_crossings() {
        const NULLIFIER: [u8; 32] = [0; 32];
        const SIGNED_PCZT: [u8; 1] = [0xAB];
        /// The boundary of both transfers. Any height works.
        const BOUNDARY: BlockHeight = BlockHeight::from_u32(1_000);

        let crossing_value = i64::from(zcash_protocol::value::ZatBalance::from(CROSSING_VALUE));
        let exp_rows = HashSet::from([
            (
                crossing_value,
                Zip318Classification::Conforms(Zip318TxKind::Transfer).to_code(),
            ),
            (
                crossing_value,
                Zip318Classification::Nonconforming.to_code(),
            ),
        ]);
        let mut st = wallet();
        let orchard_nullifier =
            OrchardToIronwood::nullifier_from_bytes(&NULLIFIER).expect("zero is canonical");
        let orchard = one_transfer::<OrchardToIronwood>(
            MigrationTxState::Signed,
            BOUNDARY,
            SIGNED_PCZT.to_vec(),
            orchard_nullifier,
        );
        let sapling = one_transfer::<SaplingToIronwood>(
            MigrationTxState::Signed,
            BOUNDARY,
            SIGNED_PCZT.to_vec(),
            Nullifier(NULLIFIER),
        );

        store(&mut st)
            .replace_migration(&orchard)
            .expect("the migration persists");
        store(&mut st)
            .replace_migration(&sapling)
            .expect("the migration persists");

        let conn = &st.wallet().db().conn;
        let rows: Vec<(i64, i64)> = conn
            .prepare(
                "SELECT pool_crossing_value, zip318_kind
                   FROM v_transactions_with_pending_migrations",
            )
            .expect("the view exists")
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("the view reads")
            .collect::<Result<_, _>>()
            .expect("the rows read");
        assert_eq!(rows.len(), exp_rows.len());
        assert_eq!(HashSet::from_iter(rows), exp_rows);
    }

    /// The scan keeps the Sapling checkpoints on the grid of a stored migration, although the wallet
    /// is configured with another grid. The transfers of the migration are proved against them.
    #[test]
    fn the_scan_retains_the_sapling_anchors_of_a_migration() {
        const GRID: NonZeroU32 = NonZeroU32::new(12).expect("12 is not zero");
        /// Enough blocks for more than one boundary of [`GRID`].
        const BLOCKS: usize = 30;

        let network = ironwood_active_network();
        let mut st = wallet_on(network);
        let state = MigrationState::<SaplingToIronwood>::from_parts(
            MigrationStatus::Committed,
            one_transfer_plan(),
            PreparationPlan::from_parts(Vec::new(), Vec::new()),
            Vec::new(),
            AnchorBucketInterval::custom(GRID),
            ReplanThreshold::DEFAULT,
        );
        store(&mut st)
            .replace_migration(&state)
            .expect("the migration persists");

        let fvk = SaplingPoolTester::test_account_fvk(&st);
        let (first, _, _) =
            st.generate_next_block(&fvk, AddressType::DefaultExternal, CROSSING_VALUE);
        st.scan_cached_blocks(first, 1);
        let last = st.generate_and_scan_empty_blocks(BLOCKS);

        let exp_retained: BTreeSet<BlockHeight> = (u32::from(first)..=u32::from(last))
            .filter(|height| *height % GRID == 0)
            .map(BlockHeight::from_u32)
            .collect();
        let retained = st
            .wallet_mut()
            .with_sapling_tree_mut::<_, _, ShardTreeError<_>>(|tree| {
                tree.store()
                    .retained_checkpoints()
                    .map_err(ShardTreeError::Storage)
            })
            .expect("the tree reads");
        assert!(exp_retained.len() > 1);
        assert!(exp_retained.is_subset(&retained));
    }

    /// A PCZT whose Sapling bundle has the anchor `anchor`.
    fn pczt_anchored_at(network: &LocalNetwork, anchor: [u8; 32]) -> Vec<u8> {
        let branch_id = BranchId::Nu6_3.into();
        let coin_type = network.network_type().coin_type();
        Creator::new(branch_id, 0, coin_type, Some(anchor), None)
            .expect("the branch is supported")
            .build()
            .expect("a PCZT without spends can have an anchor")
            .serialize()
            .expect("the PCZT serializes")
    }

    /// A broadcast transfer stays satisfiable while its Sapling anchor is a root of the wallet's
    /// Sapling tree. Once its boundary is settled, an anchor that is no such root ends it.
    #[test]
    fn a_displaced_sapling_anchor_ends_a_broadcast_transfer() {
        let mut st = wallet();
        let fvk = SaplingPoolTester::test_account_fvk(&st);
        let (height, _, _) =
            st.generate_next_block(&fvk, AddressType::DefaultExternal, CROSSING_VALUE);
        st.scan_cached_blocks(height, 1);
        let as_of_height = st.generate_and_scan_empty_blocks(BLOCKS_AFTER_NOTE);
        let (_, nullifier) = st
            .wallet()
            .get_sapling_nullifiers(NullifierQuery::Unspent)
            .expect("the nullifiers read")[0];
        let boundary = as_of_height - SETTLE.blocks();
        let root = st
            .wallet_mut()
            .with_sapling_tree_mut::<_, _, ShardTreeError<_>>(|tree| {
                tree.root_at_checkpoint_id(&boundary)
            })
            .expect("the tree reads")
            .expect("the boundary has a checkpoint");
        let network = *st.network();
        let broadcast = MigrationTxState::Broadcast { txid: TXID };
        let mut check = |anchor, boundary| {
            let pczt = pczt_anchored_at(&network, anchor);
            let state = one_transfer(broadcast, boundary, pczt, nullifier);
            store::<SaplingToIronwood>(&mut st)
                .check_step_satisfiability(&state.transactions()[0], SETTLE)
                .expect("the store answers")
        };

        let exp_satisfiable = StepSatisfiability::Satisfiable { as_of_height };
        let exp_displaced = StepSatisfiability::Unsatisfiable {
            cause: UnsatisfiableCause::AnchorInvalidated,
            as_of_height,
        };
        assert_eq!(check(root.to_bytes(), boundary), exp_satisfiable);
        assert_eq!(check(UNKNOWN_ROOT, boundary + 1), exp_satisfiable);
        assert_eq!(check(UNKNOWN_ROOT, boundary), exp_displaced);
    }
}
