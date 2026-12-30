//! The store of the migrations of an account from Sapling to Ironwood, in the wallet database.
//!
//! Use [`PoolMigrations`] to persist a migration and to resume it. It implements
//! [`PoolMigrationRead`] and [`PoolMigrationWrite`], so the engine can drive a migration over it,
//! and, with the `orchard` feature, its `take_transaction_for_broadcast` gives each proved
//! transaction to submit.
//!
//! The nullifier of a Sapling note depends on the position of the note in the note commitment
//! tree. A transaction that spends a note of the migration itself is thus stored without a PCZT
//! until that note is mined, and the caller then needs the spending key to build it. Until it is
//! built, the views of the wallet's history do not list it; the
//! `list_migrations` method of [`PoolMigrations`] counts it.
//!
//! [`PoolMigrationRead`]: zcash_pool_migration::engine::PoolMigrationRead
//! [`PoolMigrationWrite`]: zcash_pool_migration::engine::PoolMigrationWrite

use rusqlite::Connection;
use sapling::Node;
use zcash_pool_migration::pools::{binding::BindingTime, crossing::SaplingToIronwood};
use zcash_protocol::{consensus::BlockHeight, zip318::Zip318Classification};

use super::{
    shared::{self, StoredCrossing},
    store::{self, SourceRoot, SourceRootAt, Tables},
};
use crate::sapling_tree;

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
    crossing: "sapling_ironwood",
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
    source_anchor: |pczt| pczt.sapling().anchor().map(SourceRoot::from_bytes),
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
/// transaction `view`; see [`shared::root_at`].
fn sapling_root_at(
    view: &rusqlite::Transaction<'_>,
    height: BlockHeight,
) -> Result<Option<SourceRoot>, Error> {
    const TREE: &str = "sapling commitment tree";

    let tree = sapling_tree(view);
    shared::root_at(tree, height, TREE, Node::to_bytes)
}

impl StoredCrossing for SaplingToIronwood {
    fn tables() -> &'static Tables {
        &TABLES
    }

    fn source_root_at() -> Option<SourceRootAt> {
        Some(sapling_root_at)
    }
}

/// Create the Sapling -> Ironwood pool-migration tables and their indexes on `conn` in their
/// CURRENT shape; idempotent.
///
/// No production code calls this. The `sapling_ironwood_migration_tables` schema migration creates
/// the tables from a frozen copy of the DDL (see [`store::init`]), and
/// `canonical_pool_migration_ddl_matches_the_migration_path` holds this statement of their shape to
/// what the migrations produce.
#[allow(dead_code)]
pub(crate) fn init_migration_tables(conn: &Connection) -> rusqlite::Result<()> {
    store::init(conn, &TABLES)
}

shared::define_pool_migrations! {
    /// The store of the migrations of an account from Sapling to Ironwood, in the wallet database.
    SaplingToIronwood
}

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
    /// A truncation of the wallet below the block that mined a note of the transaction voids its
    /// signature. A reorg truncates the wallet, and so does a rewind on an unchanged chain. The transaction may already be on the network, so the truncation marks it as
    /// broadcast instead of returning it to `Planned`, whether or not the caller recorded the
    /// submission.
    ///
    /// `spend_vk` and `output_vk` are the Sapling verifying keys, against which the proofs are
    /// verified. `rng` provides the randomness for the binding signatures and for verifying the
    /// extracted transaction.
    ///
    /// # Errors
    ///
    /// Nothing is written if this fails:
    /// - [`Error::UnknownTransaction`] if `state` has no transaction `proved`;
    /// - [`Error::NotProved`] if that transaction is not proved;
    /// - [`Error::Finalize`] if its PCZT does not give a valid transaction;
    /// - [`Error::AccountUnknown`] or [`Error::ViewingKeyUnavailable`] if the wallet cannot
    ///   recognize the outputs of the transaction;
    /// - [`Error::Wallet`] or [`Error::Db`] if the wallet database cannot be read or written.
    ///
    /// [`orchard_ironwood::PoolMigrations::take_transaction_for_broadcast`]:
    ///     super::orchard_ironwood::PoolMigrations::take_transaction_for_broadcast
    pub fn take_transaction_for_broadcast<R>(
        &mut self,
        rng: R,
        spend_vk: &SpendVerifyingKey,
        output_vk: &OutputVerifyingKey,
        state: &mut MigrationState<SaplingToIronwood>,
        proved: MigrationTransferId,
    ) -> Result<Transaction, Error>
    where
        R: Rng + CryptoRng,
    {
        self.0.take_for_broadcast(state, proved, |pczt| {
            TransactionExtractor::new(pczt)
                .with_sapling(spend_vk, output_vk)
                .extract(rng)
        })
    }
}

#[cfg(all(test, feature = "orchard"))]
mod tests {
    use core::num::NonZeroU32;
    use std::collections::{BTreeSet, HashSet};

    use pczt::roles::creator::Creator;
    use proptest::prelude::*;
    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;
    use rusqlite::Connection;
    use sapling::Anchor;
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
            AdvanceConfig, DuenessTargets, ReorgSettleDepth, ReplanThreshold, StepSatisfiability,
            UnsatisfiableCause, advance_migration,
        },
        scheduling::{AnchorBucketInterval, BlockSpacing},
        testing::{
            arb_migration_state, arb_sapling_migration_state, assert_empty_is_none,
            assert_put_get_roundtrip,
        },
    };
    use zcash_primitives::{
        block::{BlockHash, testing::arb_block_hash},
        transaction::testing::arb_txid,
    };
    use zcash_protocol::{
        TxId,
        consensus::{
            BlockHeight, BranchId, NetworkConstants, Parameters, testing::arb_block_height,
        },
        local_consensus::LocalNetwork,
        value::{COIN, ZatBalance, Zatoshis},
        zip315::TargetHeight,
        zip318::{Zip318Classification, Zip318TxKind},
    };

    use super::Error;
    use crate::{
        pool_migration::{
            self,
            shared::{PoolMigrations, StoredCrossing},
        },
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
    /// The encoding of a nullifier in both source pools.
    const NULLIFIER: [u8; 32] = [0; 32];
    /// An encoding of a tree root that no wallet of these tests has. Any small value works.
    const UNKNOWN_ROOT: [u8; 32] = [1; 32];

    /// The views that list the scheduled transactions of the migrations.
    const HISTORY_VIEWS: [&str; 2] = [
        "v_migration_transactions",
        "v_transactions_with_pending_migrations",
    ];

    type State = TestState<BlockCache, TestDb, LocalNetwork>;

    /// A wallet with an account and no notes. `prior_hash` is the hash of the block before its
    /// first one.
    fn wallet(prior_hash: BlockHash) -> State {
        wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK, prior_hash)
    }

    /// A [`wallet`] of `network`.
    fn wallet_on(network: LocalNetwork, prior_hash: BlockHash) -> State {
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(prior_hash)
            .build()
    }

    /// The migrations of the crossing `X` that `st` stores for its test account.
    fn store<X>(st: &mut State) -> PoolMigrations<&mut Connection, LocalNetwork, SystemClock, X>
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

    /// The nullifier that [`NULLIFIER`] encodes in the source pool of `X`.
    fn nullifier<X>() -> X::Nullifier
    where
        X: Crossing,
    {
        X::nullifier_from_bytes(&NULLIFIER).expect("the encoding is canonical")
    }

    /// A migration with one transfer in the state `state`. If that state is a built one, the transfer
    /// is the transaction `txid`, which stores `pczt` and spends the note with the nullifier
    /// `nullifier`.
    fn one_transfer<X>(
        state: MigrationTxState,
        boundary: BlockHeight,
        pczt: &[u8],
        txid: TxId,
        nullifier: X::Nullifier,
    ) -> MigrationState<X>
    where
        X: Crossing,
    {
        let (built, spend_nullifiers) = if state.is_built() {
            let built = BuiltTransaction::from_parts(pczt.to_vec(), txid, Vec::new());
            (Some(built), vec![nullifier])
        } else {
            (None, Vec::new())
        };
        let target_height = TargetHeight::from(boundary + 1);
        let preparation = PreparationPlan::from_parts(Vec::new(), Vec::new());
        let transfer = MigrationTransaction::from_parts(
            MigrationTransferId::new(0),
            MigrationTxKind::Transfer { crossing: 0 },
            built,
            Vec::new(),
            target_height,
            BlockHeight::from_u32(0),
            Some(boundary),
            state,
            None,
            None,
            spend_nullifiers,
            None,
            None,
        )
        .expect("the artifact matches the state");
        let denominations = one_transfer_plan();
        MigrationState::from_parts(
            MigrationStatus::InProgress,
            denominations,
            preparation,
            vec![transfer],
            AnchorBucketInterval::ZIP_318,
            ReplanThreshold::DEFAULT,
        )
    }

    /// A migration whose preparation is mined just below `tip`, with two transfers that spend its
    /// notes. The first is in the built state `first_state` and spends the note with the nullifier
    /// `first_nullifier`. The second is not built yet; if `second_is_expired`, it expired before
    /// `tip`.
    fn two_transfers(
        tip: BlockHeight,
        first_state: MigrationTxState,
        first_nullifier: sapling::Nullifier,
        second_is_expired: bool,
    ) -> MigrationState<SaplingToIronwood> {
        const PREPARATION: MigrationTransferId = MigrationTransferId::new(0);
        let never_expires = BlockHeight::from_u32(0);
        let target_height = TargetHeight::from(tip + 1);
        // Deep enough for the engine to offer the proof of a signed transfer.
        let boundary = tip - 2 * SETTLE.blocks();
        let preparation_txid = TxId::from_bytes([1; 32]);
        let mined = MigrationTxState::Mined {
            txid: preparation_txid,
            height: tip - 1,
        };
        let preparation = MigrationTransaction::from_parts(
            PREPARATION,
            MigrationTxKind::Preparation { layer: 0, index: 0 },
            Some(BuiltTransaction::from_parts(
                Vec::new(),
                preparation_txid,
                vec![0, 1],
            )),
            Vec::new(),
            target_height,
            never_expires,
            None,
            mined,
            None,
            None,
            vec![nullifier::<SaplingToIronwood>()],
            None,
            None,
        )
        .expect("the artifact matches the state");
        let first = MigrationTransaction::from_parts(
            MigrationTransferId::new(1),
            MigrationTxKind::Transfer { crossing: 0 },
            Some(BuiltTransaction::from_parts(
                Vec::new(),
                TxId::from_bytes([2; 32]),
                Vec::new(),
            )),
            vec![PREPARATION],
            target_height,
            never_expires,
            Some(boundary),
            first_state,
            None,
            None,
            vec![first_nullifier],
            None,
            None,
        )
        .expect("the artifact matches the state");
        let second_expiry = if second_is_expired {
            tip - 1
        } else {
            never_expires
        };
        let second = MigrationTransaction::from_parts(
            MigrationTransferId::new(2),
            MigrationTxKind::Transfer { crossing: 1 },
            None,
            vec![PREPARATION],
            target_height,
            second_expiry,
            Some(boundary),
            MigrationTxState::Planned,
            None,
            None,
            Vec::new(),
            None,
            None,
        )
        .expect("the artifact matches the state");
        let funding = (CROSSING_VALUE + FEE_BUFFER).expect("a valid amount");
        let total = (funding + funding).expect("a valid amount");
        let migratable = (CROSSING_VALUE + CROSSING_VALUE).expect("a valid amount");
        let denominations = DenominationPlan::from_stored_parts(
            vec![CROSSING_VALUE, CROSSING_VALUE],
            FEE_BUFFER,
            None,
            Zatoshis::ZERO,
            total,
            migratable,
        )
        .expect("the plan is consistent");
        MigrationState::from_parts(
            MigrationStatus::InProgress,
            denominations,
            PreparationPlan::from_parts(Vec::new(), Vec::new()),
            vec![preparation, first, second],
            AnchorBucketInterval::ZIP_318,
            ReplanThreshold::DEFAULT,
        )
    }

    /// A V7 PCZT whose Sapling bundle has the anchor `anchor`.
    fn pczt_anchored_at(network: &LocalNetwork, anchor: Anchor) -> Vec<u8> {
        let expiry_height = BlockHeight::from_u32(0);
        let coin_type = network.network_type().coin_type();
        Creator::new_v7(BranchId::Nu8, expiry_height, coin_type)
            .expect("the branch supports V7")
            .with_sapling_anchor(anchor.to_bytes())
            .build()
            .expect("a PCZT without spends can have an anchor")
            .serialize()
            .expect("the PCZT serializes")
    }

    /// Stores `state` for the test account of `st`.
    fn persist<X>(st: &mut State, state: &mut MigrationState<X>)
    where
        X: StoredCrossing,
    {
        store(st)
            .replace_migration(state)
            .expect("the migration persists");
    }

    /// The txids of the rows of `view`, one of [`HISTORY_VIEWS`].
    fn listed_txids(st: &State, view: &str) -> Vec<Vec<u8>> {
        let query = format!("SELECT txid FROM {view}");
        let conn = &st.wallet().db().conn;
        conn.prepare(&query)
            .expect("the view exists")
            .query_map([], |row| row.get(0))
            .expect("the view reads")
            .collect::<Result<_, _>>()
            .expect("the rows read")
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(CASES))]

        #[test]
        fn a_new_wallet_stores_no_migration(prior_hash in arb_block_hash()) {
            let mut st = wallet(prior_hash);
            let store = store::<SaplingToIronwood>(&mut st);
            assert_empty_is_none(&store);
        }

        #[test]
        fn a_stored_migration_reads_back(
            prior_hash in arb_block_hash(),
            mut state in arb_sapling_migration_state(),
        ) {
            let mut st = wallet(prior_hash);
            let mut store = store::<SaplingToIronwood>(&mut st);
            assert_put_get_roundtrip(&mut store, &mut state);
        }

        /// An error inside the database transaction that replaces a migration leaves the previous
        /// one unchanged.
        #[test]
        fn a_failed_replacement_persists_nothing(
            prior_hash in arb_block_hash(),
            mut exp_state in arb_sapling_migration_state(),
            mut replacement in arb_sapling_migration_state(),
        ) {
            const FAILURE: &str = "injected";
            let mut st = wallet(prior_hash);
            persist(&mut st, &mut exp_state);

            let result = store::<SaplingToIronwood>(&mut st)
                .store
                .replace_migration_with(&mut replacement, |_| Err(Error::Corrupt(FAILURE)));

            prop_assert!(matches!(result, Err(Error::Corrupt(FAILURE))));
            prop_assert_eq!(latest(&mut st), Some(exp_state));
        }

        /// An account can store a migration of each crossing. Neither changes the other, and the
        /// wallet retains the anchors that the unfinished ones need.
        #[test]
        fn the_crossings_do_not_share_migrations(
            prior_hash in arb_block_hash(),
            mut exp_orchard in arb_migration_state(),
            mut exp_sapling in arb_sapling_migration_state(),
        ) {
            let mut st = wallet(prior_hash);
            let exp_intervals: BTreeSet<AnchorRetentionInterval> = [
                (exp_orchard.status(), exp_orchard.anchor_bucket_interval()),
                (exp_sapling.status(), exp_sapling.anchor_bucket_interval()),
            ]
            .into_iter()
            .filter(|(status, _)| !status.is_terminal())
            .map(|(_, interval)| {
                let blocks = interval.block_count();
                AnchorRetentionInterval::custom(blocks)
            })
            .collect();

            persist(&mut st, &mut exp_orchard);
            persist(&mut st, &mut exp_sapling);

            let intervals = pool_migration::active_anchor_bucket_intervals(&st.wallet().db().conn)
                .expect("the intervals read");
            prop_assert_eq!(latest(&mut st), Some(exp_orchard));
            prop_assert_eq!(latest(&mut st), Some(exp_sapling));
            prop_assert_eq!(intervals, exp_intervals);
        }

        /// A truncation of the wallet below the block of a mined transfer rolls back the migrations
        /// of both crossings, in the database transaction of the caller: undoing it undoes both.
        #[test]
        fn a_truncation_rolls_back_the_migrations_of_both_crossings(
            prior_hash in arb_block_hash(),
            boundary in arb_block_height(),
            pczt in any::<Vec<u8>>(),
            txid in arb_txid(),
        ) {
            let orchard_nullifier = nullifier::<OrchardToIronwood>();
            let sapling_nullifier = nullifier::<SaplingToIronwood>();
            let truncation_height = boundary + 1;
            let mined_height = truncation_height + 1;
            let mined = MigrationTxState::Mined { txid, height: mined_height };
            let broadcast = MigrationTxState::Broadcast { txid };
            let orchard = |state| {
                one_transfer::<OrchardToIronwood>(state, boundary, &pczt, txid, orchard_nullifier)
            };
            let sapling = |state| {
                one_transfer::<SaplingToIronwood>(state, boundary, &pczt, txid, sapling_nullifier)
            };
            let (mut mined_orchard, mut mined_sapling) = (orchard(mined), sapling(mined));
            let mut st = wallet(prior_hash);
            persist(&mut st, &mut mined_orchard);
            persist(&mut st, &mut mined_sapling);

            let conn = st.wallet_mut().conn_mut();
            let undone = conn.transaction().expect("the transaction starts");
            pool_migration::truncate_to_height(&undone, truncation_height)
                .expect("the migrations truncate");
            undone.rollback().expect("the transaction rolls back");
            prop_assert_eq!(latest(&mut st), Some(mined_orchard));
            prop_assert_eq!(latest(&mut st), Some(mined_sapling));

            let conn = st.wallet_mut().conn_mut();
            let kept = conn.transaction().expect("the transaction starts");
            pool_migration::truncate_to_height(&kept, truncation_height)
                .expect("the migrations truncate");
            kept.commit().expect("the transaction commits");
            let (exp_orchard, exp_sapling) = (orchard(broadcast), sapling(broadcast));
            prop_assert_eq!(latest(&mut st), Some(exp_orchard));
            prop_assert_eq!(latest(&mut st), Some(exp_sapling));
        }

        /// The history of the wallet lists the scheduled transactions of both crossings, each with
        /// the classification that the transaction gets once it is broadcast.
        #[test]
        fn the_history_lists_scheduled_transactions_of_both_crossings(
            prior_hash in arb_block_hash(),
            boundary in arb_block_height(),
            pczt in any::<Vec<u8>>(),
            txid in arb_txid(),
        ) {
            let orchard_nullifier = nullifier::<OrchardToIronwood>();
            let sapling_nullifier = nullifier::<SaplingToIronwood>();
            let signed = MigrationTxState::Signed;
            let crossing_value = ZatBalance::from(CROSSING_VALUE);
            let exp_rows = [
                Zip318Classification::Conforms(Zip318TxKind::Transfer),
                Zip318Classification::Nonconforming,
            ]
            .map(|classification| (i64::from(crossing_value), classification.to_code()));
            let mut orchard =
                one_transfer::<OrchardToIronwood>(signed, boundary, &pczt, txid, orchard_nullifier);
            let mut sapling =
                one_transfer::<SaplingToIronwood>(signed, boundary, &pczt, txid, sapling_nullifier);
            let mut st = wallet(prior_hash);

            persist(&mut st, &mut orchard);
            persist(&mut st, &mut sapling);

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
            prop_assert_eq!(rows.len(), exp_rows.len());
            let rows: HashSet<_> = rows.into_iter().collect();
            prop_assert_eq!(rows, HashSet::from(exp_rows));

            // Each row names its crossing, which is the submodule whose store reads its migration.
            let exp_crossings = [
                ("orchard_ironwood".to_string(), exp_rows[0].1),
                ("sapling_ironwood".to_string(), exp_rows[1].1),
            ];
            let crossings: Vec<(String, i64)> = conn
                .prepare("SELECT crossing, zip318_kind FROM v_migration_transactions")
                .expect("the view exists")
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .expect("the view reads")
                .collect::<Result<_, _>>()
                .expect("the rows read");
            prop_assert_eq!(crossings.len(), exp_crossings.len());
            let crossings: HashSet<_> = crossings.into_iter().collect();
            prop_assert_eq!(crossings, HashSet::from(exp_crossings));
        }

        /// The history of the wallet does not list a transaction that is not built yet, whatever its
        /// crossing, and lists it once it is built.
        #[test]
        fn the_history_omits_transactions_that_are_not_built(
            prior_hash in arb_block_hash(),
            boundary in arb_block_height(),
            pczt in any::<Vec<u8>>(),
            txid in arb_txid(),
        ) {
            let orchard_nullifier = nullifier::<OrchardToIronwood>();
            let sapling_nullifier = nullifier::<SaplingToIronwood>();
            let planned = MigrationTxState::Planned;
            let signed = MigrationTxState::Signed;
            let mut orchard =
                one_transfer::<OrchardToIronwood>(planned, boundary, &pczt, txid, orchard_nullifier);
            let sapling = |state| {
                one_transfer::<SaplingToIronwood>(state, boundary, &pczt, txid, sapling_nullifier)
            };
            let (mut planned_sapling, mut signed_sapling) = (sapling(planned), sapling(signed));
            let exp_before = HISTORY_VIEWS.map(|_| Vec::<Vec<u8>>::new());
            let exp_after = HISTORY_VIEWS.map(|_| vec![txid.as_ref().to_vec()]);
            let mut st = wallet(prior_hash);

            persist(&mut st, &mut orchard);
            persist(&mut st, &mut planned_sapling);
            let before = HISTORY_VIEWS.map(|view| listed_txids(&st, view));
            persist(&mut st, &mut signed_sapling);
            let after = HISTORY_VIEWS.map(|view| listed_txids(&st, view));

            prop_assert_eq!(before, exp_before);
            prop_assert_eq!(after, exp_after);
        }

        /// The scan keeps the Sapling checkpoints on the grid of a stored migration, although the wallet
        /// is configured with another grid. The transfers of the migration are proved against them.
        #[test]
        fn the_scan_retains_the_sapling_anchors_of_a_migration(prior_hash in arb_block_hash()) {
            const GRID: NonZeroU32 = NonZeroU32::new(12).expect("12 is not zero");
            /// Enough blocks for more than one boundary of [`GRID`].
            const BLOCKS: usize = 30;

            let network = ironwood_active_network();
            let mut st = wallet_on(network, prior_hash);
            let mut state = MigrationState::<SaplingToIronwood>::from_parts(
                MigrationStatus::Committed,
                one_transfer_plan(),
                PreparationPlan::from_parts(Vec::new(), Vec::new()),
                Vec::new(),
                AnchorBucketInterval::custom(GRID),
                ReplanThreshold::DEFAULT,
            );
            persist(&mut st, &mut state);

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
            prop_assert!(exp_retained.len() > 1);
            prop_assert!(exp_retained.is_subset(&retained));
        }

        /// The note of a built transfer is spent by another transaction, while a second transfer
        /// is not built yet. The drive marks the first transfer and leaves the second, which
        /// records no nullifier for the store to look for, to its build.
        #[test]
        fn a_spent_note_marks_its_transfer_beside_a_planned_one(
            prior_hash in arb_block_hash(),
            seed in any::<u64>(),
        ) {
            let mut st = wallet(prior_hash);
            let fvk = SaplingPoolTester::test_account_fvk(&st);
            let (height, _, _) =
                st.generate_next_block(&fvk, AddressType::DefaultExternal, CROSSING_VALUE);
            st.scan_cached_blocks(height, 1);
            let (_, spent) = st
                .wallet()
                .get_sapling_nullifiers(NullifierQuery::Unspent)
                .expect("the nullifiers read")[0];
            let to = SaplingPoolTester::sk_default_address(&SaplingPoolTester::sk(&[0xf5; 32]));
            let (height, _) =
                st.generate_next_block_spending(&fvk, (spent, CROSSING_VALUE), to, CROSSING_VALUE);
            st.scan_cached_blocks(height, 1);
            let tip = st.generate_and_scan_empty_blocks(3 * BLOCKS_AFTER_NOTE);
            let config = AdvanceConfig::new(SETTLE, BlockSpacing::for_network(st.network()));
            let targets = DuenessTargets::at(TargetHeight::from(tip + 1));
            let first = MigrationTransferId::new(1);
            let second = MigrationTransferId::new(2);

            // The spend is found at the broadcast of a proved transfer, and at the proof of a
            // signed one. The second transfer waits to be built, or to be built again.
            let cases = [
                (MigrationTxState::Proved, false),
                (MigrationTxState::Signed, true),
            ];
            for (first_state, second_is_expired) in cases {
                let mut state = two_transfers(tip, first_state, spent, second_is_expired);
                let mut rng = ChaCha8Rng::seed_from_u64(seed);
                let mut store = store::<SaplingToIronwood>(&mut st);
                let advance =
                    advance_migration(&mut store, &mut state, targets, &config, &mut rng);

                prop_assert!(advance.is_ok(), "{:?}", advance.map(|a| a.step().clone()));
                let marked = |id| {
                    state
                        .transaction(id)
                        .and_then(|tx| tx.unsatisfiable_at())
                        .is_some()
                };
                prop_assert!(marked(first));
                prop_assert!(!marked(second));
            }
        }

        /// A broadcast transfer stays satisfiable while its Sapling anchor is a root of the wallet's
        /// Sapling tree. Once its boundary is settled, an anchor that is no such root ends it.
        #[test]
        fn a_displaced_sapling_anchor_ends_a_broadcast_transfer(
            prior_hash in arb_block_hash(),
            txid in arb_txid(),
        ) {
            let mut st = wallet(prior_hash);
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
            let broadcast = MigrationTxState::Broadcast { txid };
            let mut check = |anchor, boundary| {
                let pczt = pczt_anchored_at(&network, anchor);
                let state = one_transfer::<SaplingToIronwood>(
                    broadcast,
                    boundary,
                    &pczt,
                    txid,
                    nullifier,
                );
                store::<SaplingToIronwood>(&mut st)
                    .check_step_satisfiability(&state.transactions()[0], SETTLE)
                    .expect("the store answers")
            };

            let exp_satisfiable = StepSatisfiability::Satisfiable { as_of_height };
            let exp_displaced = StepSatisfiability::Unsatisfiable {
                cause: UnsatisfiableCause::AnchorInvalidated,
                as_of_height,
            };
            let unknown = Anchor::from_bytes(UNKNOWN_ROOT).expect("the encoding is canonical");
            let rooted = check(Anchor::from(root), boundary);
            let displaced_unsettled = check(unknown, boundary + 1);
            let displaced_settled = check(unknown, boundary);
            prop_assert_eq!(rooted, exp_satisfiable.clone());
            prop_assert_eq!(displaced_unsettled, exp_satisfiable);
            prop_assert_eq!(displaced_settled, exp_displaced);
        }
    }
}
