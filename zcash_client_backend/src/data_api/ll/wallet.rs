use std::{
    collections::{BTreeMap, BTreeSet},
    hash::Hash,
    ops::Range,
};

use shardtree::store::Checkpoint;

#[cfg(feature = "orchard")]
use crate::data_api::ORCHARD_SHARD_HEIGHT;

use rayon::{
    iter::{IndexedParallelIterator as _, ParallelIterator},
    slice::ParallelSlice as _,
};
use tracing::{debug, info, trace, warn};

use incrementalmerkletree::{Hashable, Marking, Position, Retention, frontier::Frontier};
use shardtree::{
    LocatedPrunableTree, ShardTree,
    error::{InsertionError, ShardTreeError},
    store::ShardStore,
};
use transparent::{address::TransparentAddress, bundle::OutPoint};
use zcash_keys::{
    address::{Receiver, TransparentReceiver},
    encoding::AddressCodec as _,
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight},
    value::{BalanceError, Zatoshis},
};
use zcash_script::solver::ScriptKind;

use crate::{
    TransferType,
    data_api::{
        DecryptedTransaction, SAPLING_SHARD_HEIGHT, ScannedBlock, TransactionStatus,
        WalletCommitmentTrees, anchor_retention::AnchorRetention, chain::ChainState,
        ll::ReceivedShieldedOutput,
    },
    scanning::ScanError,
    wallet::{Recipient, WalletTransparentOutput},
};

use super::{LowLevelWalletRead, LowLevelWalletWrite, PutBlockMetaError, TxMeta};

#[cfg(feature = "orchard")]
use crate::data_api::anchor_retention::{AnchorRetentionInterval, PoolMigrationParams};

#[cfg(feature = "transparent-inputs")]
use {
    crate::data_api::Account,
    std::collections::HashSet,
    zcash_address::unified::{PqP2shReceiver, PqScheme},
    zcash_keys::keys::{
        ReceiverRequirement::*,
        UnifiedAddressRequest,
        transparent::{
            TransparentKeyScope,
            gap_limits::{AddressStore, GapAddressesError, GapLimits, generate_gap_addresses},
        },
    },
};

/// The maximum number of blocks the wallet is allowed to rewind. This is
/// consistent with the bound in zcashd, and allows block data deeper than
/// this delta from the chain tip to be pruned.
///
/// It is also the checkpoint budget of each note commitment tree and the depth of the
/// window in which [`put_blocks`] creates checkpoints ([`checkpoint_floor`]); a store that
/// maintains a tree by other means must build it with the same budget.
pub const PRUNING_DEPTH: u32 = 100;

pub(crate) fn determine_fee<DbT, T: TxMeta>(
    _wallet_db: &DbT,
    tx: &T,
) -> Result<Option<Zatoshis>, DbT::Error>
where
    DbT: LowLevelWalletRead,
    DbT::Error: From<BalanceError>,
{
    tx.fee_paid(|_outpoint| {
        #[cfg(not(feature = "transparent-inputs"))]
        {
            // Transparent inputs aren't supported, so this closure should never be
            // called during transaction construction. But in case it is, handle it
            // correctly.
            Ok(None)
        }

        // This closure can do DB lookups to fetch the value of each transparent input.
        #[cfg(feature = "transparent-inputs")]
        if let Some(out) = _wallet_db.get_wallet_transparent_output(_outpoint, None)? {
            Ok(Some(out.value()))
        } else {
            // If we can’t find it, fee computation can't complete accurately
            Ok(None)
        }
    })
}

/// Generates transparent gap addresses for a given account and key scope.
///
/// This is a convenience function that resolves the account's viewing keys from the wallet
/// database and delegates to [`generate_gap_addresses`].
#[cfg(feature = "transparent-inputs")]
pub fn generate_transparent_gap_addresses<DbT, SE>(
    wallet_db: &mut DbT,
    gap_limits: GapLimits,
    account_id: <DbT as LowLevelWalletRead>::AccountId,
    key_scope: TransparentKeyScope,
    request: UnifiedAddressRequest,
) -> Result<(), GapAddressesError<SE>>
where
    DbT: LowLevelWalletWrite<Error = SE>
        + AddressStore<Error = SE, AccountRef = <DbT as LowLevelWalletRead>::AccountRef>,
    DbT::TxRef: Eq + Hash,
{
    let account_ref = wallet_db
        .get_account_ref(account_id)
        .map_err(GapAddressesError::Storage)?;

    let account = wallet_db
        .get_account_internal(account_ref)
        .map_err(GapAddressesError::Storage)?
        .ok_or(GapAddressesError::AccountUnknown)?;

    generate_gap_addresses(
        wallet_db,
        &gap_limits,
        account_ref,
        &account.uivk(),
        account.ufvk(),
        key_scope,
        request,
        false,
    )?;

    Ok(())
}

#[derive(Debug)]
#[non_exhaustive]
pub enum PutBlocksError<SE, TE> {
    /// Returned if a provided block sequence has gaps.
    NonSequentialBlocks {
        prev_height: BlockHeight,
        block_height: BlockHeight,
    },
    /// The note commitment data of the batch, or the chain state it extends, conflicts with
    /// tree state the wallet already holds. The carried error is a continuity error at the first
    /// block of the batch. Block data written before the conflict was detected remains in the
    /// caller's transaction, so the caller must roll that transaction back.
    Continuity(ScanError),
    /// Wraps an error produced by the underlying data storage system.
    Storage(SE),
    /// Wraps an error produced by [`shardtree`] insertion.
    ShardTree(ShardTreeError<TE>),
    /// Wraps an error produced by [`shardtree`] while inserting the note commitment data for a
    /// range of scanned blocks into one of the wallet's note commitment trees. The `pool` and
    /// `block_range` fields record the shielded pool whose note commitment tree was being updated
    /// and the range of block heights (start-inclusive, end-exclusive) that were being added to
    /// the wallet when the error occurred.
    ShardTreeForBlockRange {
        /// The shielded pool whose note commitment tree was being updated when the error occurred.
        pool: ShieldedPool,
        /// The range of block heights that were being added to the wallet when the error
        /// occurred.
        block_range: Range<BlockHeight>,
        /// The underlying error produced by [`shardtree`] insertion.
        error: ShardTreeError<TE>,
    },
    #[cfg(feature = "transparent-inputs")]
    GapAddresses(GapAddressesError<SE>),
}

impl<SE, TE> PutBlocksError<SE, TE> {
    /// Classifies an error from updating the note commitment tree of `pool` with the batch of
    /// blocks above `from_height` through `last_scanned_height`. A conflict with existing tree
    /// state is a continuity error at the batch's first block; any other error is reported
    /// against the batch's block range.
    fn tree_update(
        pool: ShieldedPool,
        from_height: BlockHeight,
        last_scanned_height: BlockHeight,
        error: ShardTreeError<TE>,
    ) -> Self {
        match error {
            ShardTreeError::Insert(InsertionError::Conflict(address)) => {
                PutBlocksError::Continuity(ScanError::CommitmentTreeConflict {
                    pool,
                    at_height: from_height + 1,
                    address,
                })
            }
            error => PutBlocksError::ShardTreeForBlockRange {
                pool,
                block_range: from_height..(last_scanned_height + 1),
                error,
            },
        }
    }
}

impl<SE, TE> From<ShardTreeError<TE>> for PutBlocksError<SE, TE> {
    fn from(value: ShardTreeError<TE>) -> Self {
        PutBlocksError::ShardTree(value)
    }
}

#[cfg(feature = "transparent-inputs")]
impl<SE, TE> From<GapAddressesError<SE>> for PutBlocksError<SE, TE> {
    fn from(value: GapAddressesError<SE>) -> Self {
        PutBlocksError::GapAddresses(value)
    }
}

/// A trait alias capturing the database capabilities required by [`put_blocks`].
#[cfg(not(feature = "transparent-inputs"))]
pub trait PutBlocksDbT<SE, TE, AR>:
    LowLevelWalletWrite<Error = SE> + WalletCommitmentTrees<Error = TE>
{
}

#[cfg(not(feature = "transparent-inputs"))]
impl<T: LowLevelWalletWrite<Error = SE> + WalletCommitmentTrees<Error = TE>, SE, TE, AR>
    PutBlocksDbT<SE, TE, AR> for T
{
}

/// A trait alias capturing the database capabilities required by [`put_blocks`].
///
/// The `transparent-inputs` feature is enabled in this build, so this additionally requires
/// [`AddressStore`] so that transparent gap addresses can be maintained as new blocks are
/// scanned.
///
/// [`AddressStore`]: zcash_keys::keys::transparent::gap_limits::AddressStore
#[cfg(feature = "transparent-inputs")]
pub trait PutBlocksDbT<SE, TE, AR>:
    LowLevelWalletWrite<Error = SE>
    + WalletCommitmentTrees<Error = TE>
    + AddressStore<Error = SE, AccountRef = AR>
{
}

#[cfg(feature = "transparent-inputs")]
impl<
    T: LowLevelWalletWrite<Error = SE>
        + WalletCommitmentTrees<Error = TE>
        + AddressStore<Error = SE, AccountRef = AR>,
    SE,
    TE,
    AR,
> PutBlocksDbT<SE, TE, AR> for T
{
}

/// A trait alias capturing the database capabilities required by [`put_blocks_rows`].
///
/// Unlike [`PutBlocksDbT`], this does not require [`WalletCommitmentTrees`]: the row stage
/// of [`put_blocks`] only writes through the [`LowLevelWalletWrite`] interface.
#[cfg(not(feature = "transparent-inputs"))]
pub trait PutBlocksRowsDbT<SE, AR>: LowLevelWalletWrite<Error = SE> {}

#[cfg(not(feature = "transparent-inputs"))]
impl<T: LowLevelWalletWrite<Error = SE>, SE, AR> PutBlocksRowsDbT<SE, AR> for T {}

/// A trait alias capturing the database capabilities required by [`put_blocks_rows`].
///
/// Unlike [`PutBlocksDbT`], this does not require [`WalletCommitmentTrees`]: the row stage
/// of [`put_blocks`] only writes through the [`LowLevelWalletWrite`] interface.
///
/// The `transparent-inputs` feature is enabled in this build, so this additionally requires
/// [`AddressStore`] so that transparent gap addresses can be maintained as new blocks are
/// scanned.
///
/// [`AddressStore`]: zcash_keys::keys::transparent::gap_limits::AddressStore
#[cfg(feature = "transparent-inputs")]
pub trait PutBlocksRowsDbT<SE, AR>:
    LowLevelWalletWrite<Error = SE> + AddressStore<Error = SE, AccountRef = AR>
{
}

#[cfg(feature = "transparent-inputs")]
impl<T: LowLevelWalletWrite<Error = SE> + AddressStore<Error = SE, AccountRef = AR>, SE, AR>
    PutBlocksRowsDbT<SE, AR> for T
{
}

/// The note commitment data accumulated by [`put_blocks_rows`] across a sequence of scanned
/// blocks: exactly the input that the note commitment tree stage of [`put_blocks`] consumes.
#[derive(Default)]
pub struct PutBlocksRows {
    /// The ordered vector of note commitments for Sapling outputs, beginning at the position
    /// following the final Sapling tree state of the `from_state` argument.
    pub sapling_commitments: Vec<(sapling::Node, Retention<BlockHeight>)>,
    /// The ordered vector of note commitments for Orchard outputs, beginning at the position
    /// following the final Orchard tree state of the `from_state` argument.
    #[cfg(feature = "orchard")]
    pub orchard_commitments: Vec<(orchard::tree::MerkleHashOrchard, Retention<BlockHeight>)>,
    /// The ordered vector of note commitments for Ironwood outputs, beginning at the position
    /// following the final Ironwood tree state of the `from_state` argument.
    #[cfg(feature = "orchard")]
    pub ironwood_commitments: Vec<(orchard::tree::MerkleHashOrchard, Retention<BlockHeight>)>,
    /// The note commitment tree positions of outputs received by the wallet, for use with
    /// [`LowLevelWalletWrite::notify_scan_complete`].
    pub note_positions: Vec<(ShieldedPool, Position)>,
    /// The height of the last block in the persisted sequence; `None` if and only if the
    /// provided block vector was empty.
    pub last_scanned_height: Option<BlockHeight>,
}

/// Persists the row-level (non-tree) data for a sequence of scanned blocks: block metadata,
/// transaction and note rows, spent-note marking, nullifier tracking and pruning, and — when
/// the `transparent-inputs` feature is enabled — transparent gap address maintenance for the
/// involved accounts.
///
/// This is the first stage of [`put_blocks`], which is equivalent to `put_blocks_rows` followed
/// by the note commitment tree updates (see [`build_subtrees`] and [`update_tree`]) and
/// [`LowLevelWalletWrite::notify_scan_complete`]. It is exposed so that wallet stores that
/// maintain their note commitment trees by other means can reuse the row-writing logic through
/// the [`LowLevelWalletWrite`] interface without also taking on the [`WalletCommitmentTrees`]
/// requirement.
///
/// The `TE` type parameter is unconstrained here (the row stage cannot produce a tree error);
/// it exists so that errors propagate directly as the [`PutBlocksError`] of the enclosing
/// [`put_blocks`] call.
///
/// # Parameters
/// - `wallet_db`: A handle to the underlying data store.
/// - `from_state`: The note commitment tree state as of the end of the last block prior to the
///   first block in the provided block vector; [`PutBlocksError::NonSequentialBlocks`] will be
///   returned if this invariant is violated.
/// - `blocks`: The scanned block data to be added to the data store. This vector must contain
///   data for blocks in sequentially increasing height order;
///   [`PutBlocksError::NonSequentialBlocks`] will be returned if this invariant is violated.
///
/// # Spend tracking
///
/// When a batch extends the wallet's contiguous fully-scanned frontier (i.e.
/// [`LowLevelWalletRead::block_fully_scanned_height`] equals the `from_state` height, so
/// every block from the wallet birthday through the previous block has been scanned),
/// spend-map insertion is skipped for blocks more than
/// [`SPEND_MAP_RETENTION_BLOCKS`] below the end of the batch. Under that precondition
/// the skipped entries are provably unobservable: the spend maps exist to detect
/// spends observed before the corresponding output's block has been scanned, which cannot
/// occur below a contiguous frontier — any wallet output spendable in a skipped block was
/// either received in an already-scanned block (so its spend is detected directly against
/// the wallet's own nullifiers and outpoints rather than the map) or is received later in
/// this same ascending batch (so the spend is linked when the receiving transaction is
/// processed). For every out-of-order range — scanning after a gap, recent-first, or
/// chain-tip pre-scans — every block's spends are tracked.
///
/// This governs the shielded nullifier maps and the transparent spend map alike; the
/// argument above is indifferent to which kind of output identifier is being tracked.
pub fn put_blocks_rows<DbT, P, SE, TE>(
    wallet_db: &mut DbT,
    params: &P,
    #[cfg(feature = "transparent-inputs")] gap_limits: GapLimits,
    from_state: &ChainState,
    blocks: Vec<ScannedBlock<<DbT as LowLevelWalletRead>::AccountId>>,
) -> Result<PutBlocksRows, PutBlocksError<SE, TE>>
where
    DbT: PutBlocksRowsDbT<SE, <DbT as LowLevelWalletRead>::AccountRef>,
    DbT::TxRef: Eq + Hash,
    P: consensus::Parameters,
{
    if blocks.is_empty() {
        return Ok(PutBlocksRows::default());
    }

    let initial_block = blocks.first().expect("blocks is known to be nonempty");
    let mut initial_block_sequential = from_state.block_height() + 1 == initial_block.height();
    {
        initial_block_sequential &= from_state.final_sapling_tree().tree_size()
            + u64::try_from(initial_block.sapling().commitments().len()).unwrap()
            == u64::from(initial_block.sapling().final_tree_size());
    }
    #[cfg(feature = "orchard")]
    {
        initial_block_sequential &= from_state.final_orchard_tree().tree_size()
            + u64::try_from(initial_block.orchard().commitments().len()).unwrap()
            == u64::from(initial_block.orchard().final_tree_size());
        initial_block_sequential &= from_state.final_ironwood_tree().tree_size()
            + u64::try_from(initial_block.ironwood().commitments().len()).unwrap()
            == u64::from(initial_block.ironwood().final_tree_size());
    }
    if !initial_block_sequential {
        return Err(PutBlocksError::NonSequentialBlocks {
            prev_height: from_state.block_height(),
            block_height: initial_block.height(),
        });
    }

    let spend_tracking_floor = spend_tracking_floor(
        wallet_db
            .block_fully_scanned_height()
            .map_err(PutBlocksError::Storage)?,
        from_state.block_height(),
        blocks.last().map(|block| block.height()),
    );

    let mut sapling_commitments = vec![];
    #[cfg(feature = "orchard")]
    let mut orchard_commitments = vec![];
    #[cfg(feature = "orchard")]
    let mut ironwood_commitments = vec![];
    let mut last_scanned_height = None;
    let mut note_positions = vec![];

    #[cfg(feature = "transparent-inputs")]
    let mut tx_refs = HashSet::new();

    for block in blocks.into_iter() {
        if last_scanned_height
            .iter()
            .any(|prev| block.height() != *prev + 1)
        {
            return Err(PutBlocksError::NonSequentialBlocks {
                prev_height: last_scanned_height.expect("last scanned height is known"),
                block_height: block.height(),
            });
        }

        // Insert the block into the database.
        wallet_db
            .put_block_meta(
                block.height(),
                block.block_hash(),
                block.block_time(),
                block.sapling().final_tree_size(),
                block.sapling().commitments().len().try_into().unwrap(),
                #[cfg(feature = "orchard")]
                block.orchard().final_tree_size(),
                #[cfg(feature = "orchard")]
                block.orchard().commitments().len().try_into().unwrap(),
                #[cfg(feature = "orchard")]
                block.ironwood().final_tree_size(),
                #[cfg(feature = "orchard")]
                block.ironwood().commitments().len().try_into().unwrap(),
            )
            .map_err(|error| match error {
                PutBlockMetaError::HashMismatch { stored } => {
                    PutBlocksError::Continuity(ScanError::BlockHashMismatch {
                        at_height: block.height(),
                        stored,
                        scanned: block.block_hash(),
                    })
                }
                PutBlockMetaError::Storage(error) => PutBlocksError::Storage(error),
            })?;

        for tx in block.transactions() {
            let tx_ref = wallet_db
                .put_tx_meta(tx, block.height())
                .map_err(PutBlocksError::Storage)?;

            #[cfg(feature = "transparent-inputs")]
            tx_refs.insert(tx_ref);

            wallet_db
                .queue_tx_retrieval(std::iter::once(tx.txid()), None)
                .map_err(PutBlocksError::Storage)?;

            // The scan has determined that this transaction involves the wallet, so record the
            // transparent addresses its data names. Which involvement directions the scan could
            // observe depends on whether the block was compact or full; the record is an
            // idempotent upsert, so a later observation at higher fidelity completes it.
            #[cfg(feature = "transparent-inputs")]
            wallet_db
                .put_transparent_address_observations(tx_ref, tx.transparent_address_observations())
                .map_err(PutBlocksError::Storage)?;

            // Mark notes and transparent outputs as spent, and remove them from the scanning
            // cache. Only spends of outputs the wallet already knew of appear here; those it
            // could not yet recognize are handled by the spend map below.
            let _ = mark_notes_spent(
                wallet_db,
                tx_ref,
                #[cfg(feature = "transparent-inputs")]
                tx.transparent_spends().iter().map(|spend| spend.outpoint()),
                tx.sapling_spends().iter().map(|spend| spend.nf()),
                #[cfg(feature = "orchard")]
                tx.orchard_spends().iter().map(|spend| spend.nf()),
                #[cfg(feature = "orchard")]
                tx.ironwood_spends().iter().map(|spend| spend.nf()),
            )
            .map_err(PutBlocksError::Storage)?;

            put_shielded_outputs(
                wallet_db,
                params,
                tx_ref,
                None,
                tx.sapling_outputs(),
                // Check whether this note was spent in a later block range that
                // we previously scanned.
                |wallet_db, output| {
                    Ok(output
                        .nf()
                        .map(|nf| wallet_db.detect_sapling_spend(nf))
                        .transpose()?
                        .flatten())
                },
                |wallet_db, output, tx_ref, spent_in| {
                    wallet_db.put_received_sapling_note(
                        output,
                        tx_ref,
                        Some(block.height()),
                        spent_in,
                    )
                },
                |_account_id| (),
            )
            .map_err(PutBlocksError::Storage)?;

            #[cfg(feature = "orchard")]
            put_shielded_outputs(
                wallet_db,
                params,
                tx_ref,
                None,
                tx.orchard_outputs(),
                // Check whether this note was spent in a later block range that
                // we previously scanned.
                |wallet_db, output| {
                    Ok(output
                        .nf()
                        .map(|nf| wallet_db.detect_orchard_spend(nf))
                        .transpose()?
                        .flatten())
                },
                |wallet_db, output, tx_ref, spent_in| {
                    wallet_db.put_received_orchard_note(
                        output,
                        tx_ref,
                        Some(block.height()),
                        spent_in,
                    )
                },
                |_account_id| (),
            )
            .map_err(PutBlocksError::Storage)?;

            #[cfg(feature = "orchard")]
            put_shielded_outputs(
                wallet_db,
                params,
                tx_ref,
                None,
                tx.ironwood_outputs(),
                // Check whether this note was spent in a later block range that
                // we previously scanned.
                |wallet_db, output| {
                    Ok(output
                        .nf()
                        .map(|nf| wallet_db.detect_ironwood_spend(nf))
                        .transpose()?
                        .flatten())
                },
                |wallet_db, output, tx_ref, spent_in| {
                    wallet_db.put_received_ironwood_note(
                        output,
                        tx_ref,
                        Some(block.height()),
                        spent_in,
                    )
                },
                |_account_id| (),
            )
            .map_err(PutBlocksError::Storage)?;

            // Record the transparent outputs of the transaction that pay this wallet. As for
            // the shielded pools above, only the receive side is recorded here; the sent
            // outputs of a transaction the wallet funded are recorded when the complete
            // transaction data arrives via `put_decrypted_tx`, which this scan has queued for
            // retrieval. The gap-address regeneration that follows the block loop observes
            // these receives, so no separate notification is needed.
            #[cfg(feature = "transparent-inputs")]
            for output in tx.transparent_outputs() {
                put_received_transparent_output(
                    wallet_db,
                    tx_ref,
                    output,
                    block.height(),
                    |_, _| (),
                )
                .map_err(PutBlocksError::Storage)?;
            }
        }

        // Insert this block's unmatched nullifiers and transparent prevouts into the spend maps,
        // unless the height lies below the spend-tracking floor.
        if should_track_spends(spend_tracking_floor, block.height()) {
            wallet_db
                .track_block_sapling_nullifiers(block.height(), block.sapling().nullifier_map())
                .map_err(PutBlocksError::Storage)?;

            #[cfg(feature = "orchard")]
            wallet_db
                .track_block_orchard_nullifiers(block.height(), block.orchard().nullifier_map())
                .map_err(PutBlocksError::Storage)?;

            #[cfg(feature = "orchard")]
            wallet_db
                .track_block_ironwood_nullifiers(block.height(), block.ironwood().nullifier_map())
                .map_err(PutBlocksError::Storage)?;

            #[cfg(feature = "transparent-inputs")]
            wallet_db
                .track_block_transparent_spends(block.height(), block.transparent_spend_map())
                .map_err(PutBlocksError::Storage)?;
        }

        note_positions.extend(block.transactions().iter().flat_map(|wtx| {
            let iter = wtx
                .sapling_outputs()
                .iter()
                .map(|out| (ShieldedPool::Sapling, out.note_commitment_tree_position()));
            #[cfg(feature = "orchard")]
            let iter = iter.chain(
                wtx.orchard_outputs()
                    .iter()
                    .map(|out| (ShieldedPool::Orchard, out.note_commitment_tree_position())),
            );
            #[cfg(feature = "orchard")]
            let iter = iter.chain(
                wtx.ironwood_outputs()
                    .iter()
                    .map(|out| (ShieldedPool::Ironwood, out.note_commitment_tree_position())),
            );

            iter
        }));

        last_scanned_height = Some(block.height());
        let block_commitments = block.into_commitments();
        trace!(
            "Sapling commitments for {:?}: {:?}",
            last_scanned_height,
            block_commitments
                .sapling
                .iter()
                .map(|(_, r)| *r)
                .collect::<Vec<_>>()
        );
        #[cfg(feature = "orchard")]
        trace!(
            "Orchard commitments for {:?}: {:?}",
            last_scanned_height,
            block_commitments
                .orchard
                .iter()
                .map(|(_, r)| *r)
                .collect::<Vec<_>>()
        );

        sapling_commitments.extend(block_commitments.sapling);
        #[cfg(feature = "orchard")]
        orchard_commitments.extend(block_commitments.orchard);
        #[cfg(feature = "orchard")]
        ironwood_commitments.extend(block_commitments.ironwood);
    }

    #[cfg(feature = "transparent-inputs")]
    for (account_id, key_scope) in wallet_db
        .find_involved_accounts(tx_refs)
        .map_err(PutBlocksError::Storage)?
    {
        if let Some(t_key_scope) = key_scope {
            generate_transparent_gap_addresses(
                wallet_db,
                gap_limits,
                account_id,
                t_key_scope,
                UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
            )
            .map_err(PutBlocksError::GapAddresses)?;
        }
    }

    // Prune the nullifier and transparent spend maps of entries we no longer need.
    wallet_db
        .prune_tracked_spends(PRUNING_DEPTH)
        .map_err(PutBlocksError::Storage)?;

    Ok(PutBlocksRows {
        sapling_commitments,
        #[cfg(feature = "orchard")]
        orchard_commitments,
        #[cfg(feature = "orchard")]
        ironwood_commitments,
        note_positions,
        last_scanned_height,
    })
}

/// Adds information about a sequence of scanned blocks to the provided data store.
///
/// This is equivalent to persisting the row-level data via [`put_blocks_rows`] and then
/// updating the note commitment trees with the returned commitments.
///
/// # Parameters
/// - `wallet_db`: A handle to the underlying data store.
/// - `from_state`: The note commitment tree state as of the end of the last block prior to the
///   first block in the provided block vector; [`PutBlocksError::NonSequentialBlocks`] will be
///   returned if this invariant is violated.
/// - `blocks`: The scanned block data to be added to the data store. This vector must contain
///   data for blocks in sequentially increasing height order;
///   [`PutBlocksError::NonSequentialBlocks`] will be returned if this invariant is violated.
/// - `anchor_retention`: If `Some(retention)`, the checkpoints the policy
///   [retains](AnchorRetention::retains) — those at or above its floor that fall on its interval —
///   are kept as durable anchors, exempting them from automatic pruning of excess checkpoints.
///   A checkpoint is CREATED at every retained height in the scanned range that would not
///   otherwise receive one: scanning only checkpoints a block at its last note commitment, so a
///   boundary block containing no shielded outputs in any pool would otherwise leave a permanent
///   hole in the retained grid, and the anchor there could never be proved against. `None`
///   disables anchor retention.
/// - `chain_tip`: The wallet's view of the chain tip, if known. `Checkpoint` retention is used
///   only within `PRUNING_DEPTH` blocks of the later of this height and the last block in
///   `blocks`: every scanned height inside that window receives a checkpoint in every tree,
///   whether or not a block there carries a commitment, so that an anchor exists at the
///   confirmations-policy depth. A block-end checkpoint below the window is not created, since
///   it would be pruned as soon as the window advanced; its commitment keeps only the marking
///   that protects a wallet note. Retained anchor heights are checkpointed regardless.
pub fn put_blocks<DbT, P, SE, TE>(
    wallet_db: &mut DbT,
    params: &P,
    #[cfg(feature = "transparent-inputs")] gap_limits: GapLimits,
    from_state: &ChainState,
    blocks: Vec<ScannedBlock<<DbT as LowLevelWalletRead>::AccountId>>,
    chain_tip: Option<BlockHeight>,
    anchor_retention: Option<&AnchorRetention>,
) -> Result<(), PutBlocksError<SE, TE>>
where
    DbT: PutBlocksDbT<SE, TE, <DbT as LowLevelWalletRead>::AccountRef>,
    DbT::TxRef: Eq + Hash,
    P: consensus::Parameters,
{
    let rows = put_blocks_rows(
        wallet_db,
        params,
        #[cfg(feature = "transparent-inputs")]
        gap_limits,
        from_state,
        blocks,
    )?;

    let mut sapling_commitments = rows.sapling_commitments;
    #[cfg(feature = "orchard")]
    let mut orchard_commitments = rows.orchard_commitments;
    #[cfg(feature = "orchard")]
    let mut ironwood_commitments = rows.ironwood_commitments;
    let note_positions = rows.note_positions;
    let last_scanned_height = rows.last_scanned_height;

    // We will have a start position and a last scanned height in all cases where
    // `blocks` is non-empty.
    if let Some(last_scanned_height) = last_scanned_height {
        let mut checkpoints = batch_checkpoints(
            from_state,
            last_scanned_height,
            chain_tip,
            anchor_retention,
            &sapling_commitments,
            #[cfg(feature = "orchard")]
            &orchard_commitments,
            #[cfg(feature = "orchard")]
            &ironwood_commitments,
        );
        let checkpoint_floor = checkpoints.checkpoint_floor;

        assign_block_end_retention(
            &mut sapling_commitments,
            Position::from(from_state.final_sapling_tree().tree_size()),
            checkpoint_floor,
            anchor_retention,
            &mut checkpoints.sapling,
        );
        #[cfg(feature = "orchard")]
        assign_block_end_retention(
            &mut orchard_commitments,
            Position::from(from_state.final_orchard_tree().tree_size()),
            checkpoint_floor,
            anchor_retention,
            &mut checkpoints.orchard,
        );
        #[cfg(feature = "orchard")]
        assign_block_end_retention(
            &mut ironwood_commitments,
            Position::from(from_state.final_ironwood_tree().tree_size()),
            checkpoint_floor,
            anchor_retention,
            &mut checkpoints.ironwood,
        );

        // Create subtrees from the note commitments in parallel.
        const CHUNK_SIZE: usize = 1024;
        let sapling_subtrees = build_subtrees::<_, SAPLING_SHARD_HEIGHT>(
            Position::from(from_state.final_sapling_tree().tree_size()),
            &sapling_commitments,
            CHUNK_SIZE,
        );

        #[cfg(feature = "orchard")]
        let orchard_subtrees = build_subtrees::<_, ORCHARD_SHARD_HEIGHT>(
            Position::from(from_state.final_orchard_tree().tree_size()),
            &orchard_commitments,
            CHUNK_SIZE,
        );

        // The Ironwood note commitment tree is Orchard-shaped and so uses the Orchard shard
        // height, but is a distinct pool with its own tree.
        #[cfg(feature = "orchard")]
        let ironwood_subtrees = build_subtrees::<_, ORCHARD_SHARD_HEIGHT>(
            Position::from(from_state.final_ironwood_tree().tree_size()),
            &ironwood_commitments,
            CHUNK_SIZE,
        );

        // Update the Sapling note commitment tree with all newly read note commitments
        {
            let mut sapling_subtrees = sapling_subtrees.into_iter();
            let mut missing_checkpoints = checkpoints.sapling.into_iter();
            wallet_db.with_sapling_tree_mut(|sapling_tree| {
                update_tree(
                    "Sapling",
                    from_state.final_sapling_tree(),
                    from_state.block_height(),
                    checkpoint_floor,
                    sapling_tree,
                    anchor_retention,
                    &mut sapling_subtrees,
                    &mut missing_checkpoints,
                )
                .map_err(|error| {
                    PutBlocksError::tree_update(
                        ShieldedPool::Sapling,
                        from_state.block_height(),
                        last_scanned_height,
                        error,
                    )
                })
            })?;
        }

        // Update the Orchard note commitment tree with all newly read note commitments
        #[cfg(feature = "orchard")]
        {
            let mut orchard_subtrees = orchard_subtrees.into_iter();
            let mut missing_checkpoints = checkpoints.orchard.into_iter();
            wallet_db.with_orchard_tree_mut(|orchard_tree| {
                update_tree(
                    "Orchard",
                    from_state.final_orchard_tree(),
                    from_state.block_height(),
                    checkpoint_floor,
                    orchard_tree,
                    anchor_retention,
                    &mut orchard_subtrees,
                    &mut missing_checkpoints,
                )
                .map_err(|error| {
                    PutBlocksError::tree_update(
                        ShieldedPool::Orchard,
                        from_state.block_height(),
                        last_scanned_height,
                        error,
                    )
                })
            })?;
        }

        // Update the Ironwood note commitment tree with all newly read note commitments
        #[cfg(feature = "orchard")]
        {
            let mut ironwood_subtrees = ironwood_subtrees.into_iter();
            let mut missing_checkpoints = checkpoints.ironwood.into_iter();
            wallet_db.with_ironwood_tree_mut(|ironwood_tree| {
                update_tree(
                    "Ironwood",
                    from_state.final_ironwood_tree(),
                    from_state.block_height(),
                    checkpoint_floor,
                    ironwood_tree,
                    anchor_retention,
                    &mut ironwood_subtrees,
                    &mut missing_checkpoints,
                )
                .map_err(|error| {
                    PutBlocksError::tree_update(
                        ShieldedPool::Ironwood,
                        from_state.block_height(),
                        last_scanned_height,
                        error,
                    )
                })
            })?;
        }

        wallet_db
            .notify_scan_complete(
                Range {
                    start: from_state.block_height() + 1,
                    end: last_scanned_height + 1,
                },
                &note_positions,
            )
            .map_err(PutBlocksError::Storage)?;
    }

    Ok(())
}

#[cfg(not(feature = "transparent-inputs"))]
type GapError<DbT> = <DbT as LowLevelWalletRead>::Error;

/// A trait alias capturing the database capabilities required by [`store_decrypted_tx`].
#[cfg(not(feature = "transparent-inputs"))]
pub trait StoreDecryptedTxDbT: LowLevelWalletWrite {}

#[cfg(not(feature = "transparent-inputs"))]
impl<T: LowLevelWalletWrite> StoreDecryptedTxDbT for T {}

#[cfg(feature = "transparent-inputs")]
type GapError<DbT> = GapAddressesError<<DbT as LowLevelWalletRead>::Error>;

/// A trait alias capturing the database capabilities required by [`store_decrypted_tx`].
///
/// The `transparent-inputs` feature is enabled in this build, so this additionally requires
/// [`AddressStore`] so that transparent gap addresses can be regenerated after storing a
/// decrypted transaction.
///
/// [`AddressStore`]: zcash_keys::keys::transparent::gap_limits::AddressStore
#[cfg(feature = "transparent-inputs")]
pub trait StoreDecryptedTxDbT:
    LowLevelWalletWrite
    + AddressStore<
        Error = <Self as LowLevelWalletRead>::Error,
        AccountRef = <Self as LowLevelWalletRead>::AccountRef,
    >
where
    <Self as LowLevelWalletRead>::Error: From<GapError<Self>>,
{
}

#[cfg(feature = "transparent-inputs")]
impl<
    T: LowLevelWalletWrite
        + AddressStore<
            Error = <T as LowLevelWalletRead>::Error,
            AccountRef = <T as LowLevelWalletRead>::AccountRef,
        >,
> StoreDecryptedTxDbT for T
where
    <T as LowLevelWalletRead>::Error: From<GapError<T>>,
{
}

/// Persists a decrypted transaction to the wallet database.
///
/// This function stores a transaction that has been decrypted by the wallet, including:
/// - The transaction data and any computed fee (if all inputs are known)
/// - Received shielded notes (Sapling and Orchard)
/// - Sent outputs with recipient information
/// - Transparent outputs received by or sent from the wallet
/// - Nullifier tracking for spent notes
///
/// The function also queues requests for retrieval of any unknown transparent inputs,
/// which may be needed to compute the transaction fee or track wallet history.
///
/// Call this with a transaction-scoped store so a failure rolls back the entire
/// update, including the transaction record, spend links, and retrieval requests.
///
/// # Parameters
/// - `wallet_db`: The wallet database to update.
/// - `params`: The network parameters.
/// - `chain_tip_height`: The current chain tip height, used as the observation height for
///   unmined transactions.
/// - `d_tx`: The decrypted transaction to store.
///
/// # Returns
/// Returns `Ok(())` if the transaction was successfully stored, or an error if a database
/// operation failed.
pub fn store_decrypted_tx<DbT, P>(
    wallet_db: &mut DbT,
    params: &P,
    #[cfg(feature = "transparent-inputs")] gap_limits: GapLimits,
    chain_tip_height: BlockHeight,
    d_tx: DecryptedTransaction<Transaction, <DbT as LowLevelWalletRead>::AccountId>,
) -> Result<(), <DbT as LowLevelWalletRead>::Error>
where
    DbT: StoreDecryptedTxDbT,
    <DbT as LowLevelWalletRead>::AccountId: core::fmt::Debug,
    <DbT as LowLevelWalletRead>::Error: From<BalanceError> + From<GapError<DbT>>,
    P: consensus::Parameters,
{
    let funding_accounts = wallet_db.get_funding_accounts(d_tx.tx())?;

    // TODO(#1305): Correctly track accounts that fund each transaction output.
    let funding_account = funding_accounts.iter().next().copied();
    if funding_accounts.len() > 1 {
        warn!(
            "More than one wallet account detected as funding transaction {:?}, selecting {:?}",
            d_tx.tx().txid(),
            funding_account.unwrap()
        )
    }

    let wallet_transparent_outputs =
        detect_wallet_transparent_outputs::<_, _, <DbT as LowLevelWalletRead>::Error>(
            params,
            d_tx.tx(),
            d_tx.mined_height(),
            funding_account,
            #[cfg(feature = "transparent-inputs")]
            |address| wallet_db.find_account_for_transparent_address(address),
        )?;

    #[cfg(feature = "transparent-inputs")]
    let wallet_transparent_outputs = {
        let mut outputs = wallet_transparent_outputs;
        let tx = d_tx.tx();
        for (index, output) in tx
            .transparent_bundle()
            .iter()
            .flat_map(|bundle| bundle.outputs_with_index())
        {
            // Only format-0 PQ outputs are represented in the typed transparent bundle.
            let Some(coin) = output.pq() else {
                continue;
            };
            let receiver = PqP2shReceiver::from_parts(
                PqScheme::from_u8(coin.scheme().to_byte()),
                *coin.commitment().as_bytes(),
            );
            if let Some(account) = wallet_db.find_account_for_pq_p2sh_receiver(&receiver)? {
                let outpoint = OutPoint::new(tx.txid().into(), index);
                let output = WalletTransparentOutput::from_pq_parts(
                    outpoint,
                    coin.clone(),
                    receiver,
                    d_tx.mined_height(),
                    Some(account),
                    None,
                    funding_account,
                )
                .expect("receiver reconstructed from the output");
                outputs.push(output);
            }
        }
        outputs
    };

    // Backends may already hold a PQ coin (e.g. from a UTXO query) without implementing receiver
    // lookup. Retain enhancement and prevout retrieval for that case.
    #[cfg(feature = "transparent-inputs")]
    let has_recorded_pq_output = wallet_transparent_outputs.is_empty()
        && !wallet_db
            .detect_accounts_transparent(pq_output_outpoints(d_tx.tx()).iter())?
            .is_empty();
    #[cfg(not(feature = "transparent-inputs"))]
    let has_recorded_pq_output = false;

    // If there is no wallet involvement, we don't need to store the transaction, so just return
    // here.
    if funding_account.is_none()
        && wallet_transparent_outputs.is_empty()
        && !has_recorded_pq_output
        && !d_tx.has_decrypted_outputs()
    {
        wallet_db.delete_retrieval_queue_entries(d_tx.tx().txid())?;
        return Ok(());
    }

    info!("Storing decrypted transaction with id {}", d_tx.tx().txid());
    let observed_height = d_tx.mined_height().unwrap_or(chain_tip_height + 1);

    // If the transaction is fully shielded, or all transparent inputs are available, set the
    // fee value.
    let fee = determine_fee(wallet_db, d_tx.tx())?;

    let tx_ref = wallet_db.put_tx_data(d_tx.tx(), fee, None, None, observed_height)?;
    if let Some(height) = d_tx.mined_height() {
        wallet_db.set_transaction_status(d_tx.tx().txid(), TransactionStatus::Mined(height))?;
    }

    // Complete transaction data is in hand, so both involvement directions can be recorded: the
    // addresses paid by the outputs, and the addresses revealed by the inputs' `scriptSig`s.
    #[cfg(feature = "transparent-inputs")]
    wallet_db.put_transparent_address_observations(
        tx_ref,
        &crate::wallet::transparent_address_observations(d_tx.tx()),
    )?;

    // Record how the transaction classifies against ZIP 318, so that a wallet can label a
    // migration transaction in its history without a migration plan, which does not survive a
    // seed restore. This is the one moment at which the parsed transaction and the decrypted
    // outputs are both in hand; a store recomputing it later would have neither.
    //
    // The SPECIFIED parameters are used rather than the store's own. The only value a wallet
    // overrides is the anchor bucket interval, and this evidence source cannot evaluate the anchor
    // clause at all (resolving an anchor to a height needs the retained boundary checkpoints), so
    // the override cannot change the answer. Deliberately not read from the store: `LowLevelWalletRead`
    // does not expose it, and adding a second accessor for a grid the store is the authority on is
    // exactly how two call sites come to disagree. Thread the store's parameters in here if a
    // future clause ever consults the grid.
    #[cfg(feature = "orchard")]
    {
        let migration_params = PoolMigrationParams::new(
            zcash_protocol::zip318::BlockSpacing::for_network(params),
            AnchorRetentionInterval::default(),
        );
        let classification = crate::data_api::zip318::classify_decrypted_tx(
            d_tx.tx(),
            d_tx.orchard_outputs(),
            d_tx.ironwood_outputs(),
            &migration_params,
        );
        wallet_db.put_zip318_classification(tx_ref, classification)?;
    }

    let has_wallet_shielded_spend = mark_notes_spent(
        wallet_db,
        tx_ref,
        #[cfg(feature = "transparent-inputs")]
        d_tx.tx().transparent_spends(),
        d_tx.tx()
            .sapling_bundle()
            .iter()
            .flat_map(|b| b.shielded_spends().iter())
            .map(|spend| spend.nullifier()),
        #[cfg(feature = "orchard")]
        d_tx.tx()
            .orchard_bundle()
            .iter()
            .flat_map(|b| b.actions().iter())
            .map(|action| action.nullifier()),
        #[cfg(feature = "orchard")]
        d_tx.tx()
            .ironwood_bundle()
            .iter()
            .flat_map(|b| b.actions().iter())
            .map(|action| action.nullifier()),
    )?;

    // A flag used to determine whether it is necessary to query for transactions that
    // provided transparent inputs to this transaction, in order to be able to correctly
    // recover transparent transaction history.
    #[cfg(feature = "transparent-inputs")]
    let mut tx_has_wallet_outputs = false;
    #[cfg(feature = "transparent-inputs")]
    {
        tx_has_wallet_outputs |= !d_tx.sapling_outputs().is_empty();

        #[cfg(feature = "orchard")]
        {
            tx_has_wallet_outputs |= !d_tx.orchard_outputs().is_empty();
            tx_has_wallet_outputs |= !d_tx.ironwood_outputs().is_empty();
        }

        // Two cases handled here:
        // - If the wallet created the transparent output, we need to ensure
        //   that any transparent inputs belonging to the wallet will be
        //   discovered.
        // - Even if we know the funding account, we don't know that we have
        //   information for all of the transparent inputs to the transaction.
        tx_has_wallet_outputs |= !wallet_transparent_outputs.is_empty();
        tx_has_wallet_outputs |= has_recorded_pq_output;
    }

    // The set of account/scope pairs for which to update the gap limit.
    #[cfg(feature = "transparent-inputs")]
    let mut gap_update_set = HashSet::new();

    put_shielded_outputs(
        wallet_db,
        params,
        tx_ref,
        funding_account,
        d_tx.sapling_outputs(),
        |_, _| Ok(None),
        |wallet_db, output, tx_ref, spent_in| {
            wallet_db.put_received_sapling_note(output, tx_ref, d_tx.mined_height(), spent_in)
        },
        |_account_id| {
            #[cfg(feature = "transparent-inputs")]
            gap_update_set.insert((_account_id, TransparentKeyScope::EXTERNAL));
        },
    )?;

    #[cfg(feature = "orchard")]
    put_shielded_outputs(
        wallet_db,
        params,
        tx_ref,
        funding_account,
        d_tx.orchard_outputs(),
        |_, _| Ok(None),
        |wallet_db, output, tx_ref, spent_in| {
            wallet_db.put_received_orchard_note(output, tx_ref, d_tx.mined_height(), spent_in)
        },
        |_account_id| {
            #[cfg(feature = "transparent-inputs")]
            gap_update_set.insert((_account_id, TransparentKeyScope::EXTERNAL));
        },
    )?;

    // Ironwood outputs are Orchard-shaped but belong to a distinct pool; store them in the
    // Ironwood tables rather than misfiling them alongside Orchard notes.
    #[cfg(feature = "orchard")]
    put_shielded_outputs(
        wallet_db,
        params,
        tx_ref,
        funding_account,
        d_tx.ironwood_outputs(),
        |_, _| Ok(None),
        |wallet_db, output, tx_ref, spent_in| {
            wallet_db.put_received_ironwood_note(output, tx_ref, d_tx.mined_height(), spent_in)
        },
        |_account_id| {
            #[cfg(feature = "transparent-inputs")]
            gap_update_set.insert((_account_id, TransparentKeyScope::EXTERNAL));
        },
    )?;

    put_transparent_outputs(
        wallet_db,
        params,
        tx_ref,
        &wallet_transparent_outputs,
        #[cfg(feature = "transparent-inputs")]
        observed_height,
        #[cfg(feature = "transparent-inputs")]
        |account_id, t_key_scope| {
            gap_update_set.insert((account_id, t_key_scope));
        },
    )?;

    // Regenerate the gap limit addresses.
    #[cfg(feature = "transparent-inputs")]
    for (account_id, key_scope) in gap_update_set {
        generate_transparent_gap_addresses(
            wallet_db,
            gap_limits,
            account_id,
            key_scope,
            UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
        )?;
    }

    // For each transaction that spends a transparent output of this transaction and does not
    // already have a known fee value, set the fee if possible.
    for (spending_tx_ref, spending_tx) in wallet_db.get_unknown_fee_spenders_of(tx_ref)? {
        if let Some(fee) = determine_fee(wallet_db, &spending_tx)? {
            wallet_db.update_tx_fee(spending_tx_ref, fee)?;
        }
    }

    // If the transaction has outputs that belong to the wallet as well as transparent
    // inputs, we may need to download the transactions corresponding to the transparent
    // prevout references to determine whether the transaction was created (at least in
    // part) by this wallet.
    #[cfg(feature = "transparent-inputs")]
    if tx_has_wallet_outputs {
        wallet_db.queue_transparent_input_retrieval(tx_ref, &d_tx)?
    }

    // Receiving complete transaction data satisfies enhancement intent, but must not erase a
    // durable status-observation intent created when the transaction was sent.
    wallet_db.delete_retrieval_queue_entries(d_tx.tx().txid())?;

    // A shielded bundle is observable through compact-block scanning only when this wallet can
    // match one of its real nullifiers or decrypt one of its outputs. Transactions without either
    // capability require explicit status observation by txid.
    if d_tx.mined_height().is_none() && !(has_wallet_shielded_spend || d_tx.has_decrypted_outputs())
    {
        wallet_db.queue_tx_status(d_tx.tx().txid())?;
    }

    Ok(())
}

/// Returns the legacy transparent outputs of `tx` for which the wallet should store records: those
/// paying an address of a wallet account, and, when `funding_account` is given, those paying
/// anyone else.
///
/// Each returned output carries the account that received it (`None` for a recipient outside the
/// wallet), the key scope at which the receiving address was derived, and `funding_account`. An
/// output whose script names no address the wallet understands is omitted.
///
/// `find_account_for_address` resolves a transparent address to the wallet account controlling
/// it, and the key scope at which it was derived.
pub fn detect_wallet_transparent_outputs<P, AccountId, E>(
    params: &P,
    tx: &Transaction,
    mined_height: Option<BlockHeight>,
    funding_account: Option<AccountId>,
    #[cfg(feature = "transparent-inputs")] find_account_for_address: impl Fn(
        &TransparentAddress,
    ) -> Result<
        Option<(AccountId, Option<TransparentKeyScope>)>,
        E,
    >,
) -> Result<Vec<WalletTransparentOutput<AccountId>>, E>
where
    P: consensus::Parameters,
    AccountId: Copy + core::fmt::Debug + std::hash::Hash + std::cmp::Eq,
{
    let mut result = vec![];
    // Each legacy output keeps its index in the shared transparent outpoint space.
    for (output_index, txout) in tx
        .transparent_bundle()
        .iter()
        .flat_map(|b| b.outputs_with_index())
        .filter_map(|(index, output)| output.legacy().map(|txout| (index, txout)))
    {
        let script_kind = txout.script_kind();
        if let Some(address) = script_kind
            .as_ref()
            .and_then(TransparentAddress::from_script_kind)
        {
            debug!(
                "{:?} output {} has recipient {}",
                tx.txid(),
                output_index,
                address.encode(params)
            );

            #[allow(unused_mut)]
            let mut detected = false;

            // If the output belongs to the wallet, add it to `transparent_received_outputs`.
            #[cfg(feature = "transparent-inputs")]
            if let Some((account_uuid, key_scope)) = find_account_for_address(&address)? {
                debug!(
                    "{:?} output {} belongs to account {:?}",
                    tx.txid(),
                    output_index,
                    account_uuid
                );
                result.push(
                    WalletTransparentOutput::from_parts(
                        OutPoint::new(tx.txid().into(), output_index),
                        txout.clone(),
                        mined_height,
                        Some(account_uuid),
                        key_scope,
                        funding_account,
                    )
                    .expect("txout.recipient_address extraction previously checked"),
                );
                detected = true;
            } else {
                debug!(
                    "Address {} is not recognized as belonging to any of our accounts.",
                    address.encode(params)
                );
            }

            if !detected {
                // If a transaction we observe contains spends from our wallet, we will
                // store its transparent outputs in the same way they would be stored by
                // create_spend_to_address.
                if let Some(account_id) = funding_account {
                    result.push(
                        WalletTransparentOutput::from_parts(
                            OutPoint::new(tx.txid().into(), output_index),
                            txout.clone(),
                            mined_height,
                            None,
                            None,
                            Some(account_id),
                        )
                        .expect("txout.recipient_address extraction previously checked"),
                    );
                }
            }
        } else if let Some(script_kind) = script_kind {
            // `OP_RETURN` (nulldata) outputs are provably-unspendable data carriers with
            // no recipient address; they are never wallet outputs, so skip them silently
            // rather than reporting them as unsupported.
            if !matches!(script_kind, ScriptKind::NullData { .. }) {
                warn!(
                    "Ignoring unsupported script kind '{}' for tx {} output {}",
                    script_kind.as_str(),
                    tx.txid(),
                    output_index
                );
            }
        } else {
            warn!(
                "Unable to determine recipient address for tx {} output {}",
                tx.txid(),
                output_index
            );
        }
    }

    Ok(result)
}

/// Returns the outpoints of the PQ outputs of `tx`.
///
/// Preconditions: None.
///
/// Inputs:
/// - `tx`: the transaction.
///
/// Outputs: one outpoint for each PQ output of `tx`, in the order of the PQ output list. Each
/// outpoint has the index of its output among the legacy and PQ outputs of `tx`. The result is
/// empty if `tx` has no PQ output.
///
/// Side effects: None.
#[cfg(feature = "transparent-inputs")]
fn pq_output_outpoints(tx: &Transaction) -> Vec<OutPoint> {
    let txid_bytes = <[u8; 32]>::from(tx.txid());
    tx.transparent_bundle()
        .iter()
        .flat_map(|bundle| bundle.outputs_with_index())
        .filter(|(_, output)| output.pq().is_some())
        .map(|(output_index, _)| OutPoint::new(txid_bytes, output_index))
        .collect()
}

fn mark_notes_spent<'a, DbT>(
    wallet_db: &mut DbT,
    tx_ref: <DbT as LowLevelWalletRead>::TxRef,
    #[cfg(feature = "transparent-inputs")] transparent_prevouts: impl Iterator<
        Item = &'a transparent::bundle::OutPoint,
    >,
    sapling_nfs: impl Iterator<Item = &'a sapling::Nullifier>,
    #[cfg(feature = "orchard")] orchard_nfs: impl Iterator<Item = &'a orchard::note::Nullifier>,
    #[cfg(feature = "orchard")] ironwood_nfs: impl Iterator<Item = &'a orchard::note::Nullifier>,
) -> Result<bool, <DbT as LowLevelWalletRead>::Error>
where
    DbT: LowLevelWalletWrite,
{
    let mut has_wallet_shielded_spend = false;

    // If any of the utxos spent in the transaction are ours, mark them as spent.
    #[cfg(feature = "transparent-inputs")]
    for outpoint in transparent_prevouts {
        wallet_db.mark_transparent_utxo_spent(outpoint, tx_ref)?;
    }

    // Mark Sapling notes as spent when we observe their nullifiers.
    for nf in sapling_nfs {
        has_wallet_shielded_spend |= wallet_db.mark_sapling_note_spent(nf, tx_ref)?;
    }

    // Mark Orchard notes as spent when we observe their nullifiers.
    #[cfg(feature = "orchard")]
    for nf in orchard_nfs {
        has_wallet_shielded_spend |= wallet_db.mark_orchard_note_spent(nf, tx_ref)?;
    }

    // Mark Ironwood notes as spent when we observe their nullifiers.
    #[cfg(feature = "orchard")]
    for nf in ironwood_nfs {
        has_wallet_shielded_spend |= wallet_db.mark_ironwood_note_spent(nf, tx_ref)?;
    }

    Ok(has_wallet_shielded_spend)
}

/// Stores the wallet's records of the decrypted shielded outputs of one transaction.
///
/// Two kinds of record are stored for each output in `outputs`, which must all belong to the
/// transaction `tx_ref`:
///
/// - A received note, if a wallet account received the output. `put_received_note` stores it,
///   together with the transaction that `detect_note_spent_in` reports as already spending it.
///   `on_external_account` is then called with the receiving account if the output was received
///   at an external address. An output recovered with an outgoing viewing key was not received
///   by the wallet, so it has no received note.
/// - A sent-output record, if [`shielded_sent_output_recipient`] reports the output as a send
///   given `funding_account`, the wallet account known to have funded the transaction. This is
///   the only record stored for an output recovered with an outgoing viewing key.
#[allow(clippy::too_many_arguments)]
fn put_shielded_outputs<DbT, P, Output>(
    wallet_db: &mut DbT,
    params: &P,
    tx_ref: <DbT as LowLevelWalletRead>::TxRef,
    funding_account: Option<DbT::AccountId>,
    outputs: &[Output],
    detect_note_spent_in: impl Fn(
        &mut DbT,
        &Output,
    ) -> Result<
        Option<<DbT as LowLevelWalletRead>::TxRef>,
        <DbT as LowLevelWalletRead>::Error,
    >,
    put_received_note: impl Fn(
        &mut DbT,
        &Output,
        <DbT as LowLevelWalletRead>::TxRef,
        Option<<DbT as LowLevelWalletRead>::TxRef>,
    ) -> Result<(), <DbT as LowLevelWalletRead>::Error>,
    mut on_external_account: impl FnMut(<DbT as LowLevelWalletRead>::AccountId),
) -> Result<(), <DbT as LowLevelWalletRead>::Error>
where
    DbT: LowLevelWalletWrite,
    P: consensus::Parameters,
    Output: ReceivedShieldedOutput<AccountId = <DbT as LowLevelWalletRead>::AccountId>,
{
    for output in outputs {
        // Store the received note of an output that a wallet account received. An outgoing output
        // is one the wallet recovered with an outgoing viewing key, so the wallet did not receive
        // it; the only record stored for it is the sent-output record below.
        match output.transfer_type() {
            TransferType::AccountInternal => {
                let spent_in = detect_note_spent_in(wallet_db, output)?;
                put_received_note(wallet_db, output, tx_ref, spent_in)?;
            }
            TransferType::Incoming => {
                let spent_in = detect_note_spent_in(wallet_db, output)?;
                put_received_note(wallet_db, output, tx_ref, spent_in)?;
                on_external_account(output.account_id());
            }
            TransferType::Outgoing => {}
            TransferType::WalletInternal => unreachable!(
                "TransferType::WalletInternal is only produced for transparent outputs"
            ),
        }

        if let Some((from_account_uuid, recipient, value)) =
            shielded_sent_output_recipient(params, output, funding_account, |account, receiver| {
                wallet_db.select_receiving_address(account, receiver)
            })?
        {
            wallet_db.put_sent_output(
                from_account_uuid,
                tx_ref,
                output.index(),
                &recipient,
                value,
                output.memo(),
            )?;
        }
    }

    Ok(())
}

/// The record a wallet makes for an output one of its accounts sent: the account that funded the
/// output, the recipient it paid, and its value.
pub type SentOutput<AccountId> = (AccountId, Recipient<AccountId>, Zatoshis);

/// Returns the account to record as having sent a decrypted shielded output, the recipient to
/// record against it, and its value; or `None` where the wallet has no send to record.
///
/// An output recovered with an outgoing viewing key is a send from the account holding that key
/// to an external recipient. One decrypted with an account's internal key is a transfer within
/// that account. One decrypted with an account's external key is a send only when a wallet
/// account is known to have funded the transaction, and is then recorded as a transfer to the
/// receiving account, carrying the address it paid even though that address is external.
///
/// A recipient outside the wallet is reported at the wallet address containing the paid receiver
/// where `select_receiving_address` finds one, and at the receiver's own encoding otherwise.
/// `select_receiving_address` is consulted only for an output that names a recipient address: an
/// outgoing output, and an incoming output of a transaction with a known funding account.
///
/// # Panics
///
/// Panics if `output` reports [`TransferType::WalletInternal`], which is produced only for
/// transparent outputs.
pub fn shielded_sent_output_recipient<P, Output, E>(
    params: &P,
    output: &Output,
    funding_account: Option<Output::AccountId>,
    select_receiving_address: impl FnOnce(
        Output::AccountId,
        &Receiver,
    ) -> Result<Option<zcash_address::ZcashAddress>, E>,
) -> Result<Option<SentOutput<Output::AccountId>>, E>
where
    P: consensus::Parameters,
    Output: ReceivedShieldedOutput,
    Output::AccountId: Copy,
{
    Ok(match output.transfer_type() {
        TransferType::Outgoing => {
            let note = output.to_wallet_note();

            let receiver = note.receiver();
            let recipient = Recipient::External {
                recipient_address: select_receiving_address(output.account_id(), &receiver)?
                    .unwrap_or_else(|| receiver.to_zcash_address(params.network_type())),
                output_pool: PoolType::Shielded(note.pool()),
            };

            Some((output.account_id(), recipient, note.value()))
        }
        TransferType::AccountInternal => {
            let note = output.to_wallet_note();
            let value = note.value();

            let recipient = Recipient::InternalShielded {
                receiving_account: output.account_id(),
                external_address: None,
                note: Box::new(note),
            };

            Some((output.account_id(), recipient, value))
        }
        TransferType::Incoming => match funding_account {
            Some(account_id) => {
                let note = output.to_wallet_note();
                let value = note.value();

                // Even if the recipient address is external, record the send as internal.
                let receiver = note.receiver();
                let recipient = Recipient::InternalShielded {
                    receiving_account: output.account_id(),
                    external_address: Some(
                        select_receiving_address(output.account_id(), &receiver)?
                            .unwrap_or_else(|| receiver.to_zcash_address(params.network_type())),
                    ),
                    note: Box::new(note),
                };

                Some((account_id, recipient, value))
            }
            None => None,
        },
        TransferType::WalletInternal => {
            unreachable!("TransferType::WalletInternal is only produced for transparent outputs")
        }
    })
}

/// Records the wallet's receipt of `output` if its recipient address belongs to a wallet
/// account, and queues the resulting outpoint for transparent spend detection.
///
/// An output whose recipient address belongs to no wallet account is ignored; recording such an
/// output as a send is the caller's responsibility.
///
/// `observation_height` is the height as of which the output was observed: the height of the
/// containing block for an output discovered in a mined block, or the caller's best estimate of
/// the chain tip for one discovered in an unmined transaction. The output is never recorded as
/// known-unspent, because neither observing it in a block nor receiving complete data for the
/// transaction that created it establishes that it is still a member of the UTXO set; only a
/// query of that set can do so.
///
/// `on_received` is invoked with the receiving account and key scope when the output is recorded,
/// so that a caller which does not otherwise track address use can extend the transparent address
/// gap for that account.
#[cfg(feature = "transparent-inputs")]
fn put_received_transparent_output<DbT>(
    wallet_db: &mut DbT,
    tx_ref: <DbT as LowLevelWalletRead>::TxRef,
    output: &WalletTransparentOutput<<DbT as LowLevelWalletRead>::AccountId>,
    observation_height: BlockHeight,
    mut on_received: impl FnMut(<DbT as LowLevelWalletRead>::AccountId, TransparentKeyScope),
) -> Result<(), <DbT as LowLevelWalletRead>::Error>
where
    DbT: LowLevelWalletWrite,
{
    if output.recipient_account().is_none() {
        return Ok(());
    }

    let (account_id, _) = wallet_db.put_transparent_output(output, observation_height, false)?;

    if let Some(t_key_scope) = output.recipient_key_scope() {
        on_received(account_id, t_key_scope);
    }

    // Queue this outpoint for explicit transparent-spend detection.
    //
    // Unlike shielded notes -- whose spends are detected naturally during
    // scanning via nullifier matching -- transparent spends are only found
    // when the wallet already knows which outpoints to watch. For receives at
    // ordinary transparent addresses this is handled by indexer-driven address
    // watches, but for receives at ephemeral addresses (e.g. the middle hop of
    // a ZIP 320 / TEX flow) there is no ongoing watch. A purely-transparent
    // spend of such an output would otherwise go undetected. This is especially
    // a problem in wallet recovery, where transactions can be processed out of
    // order: queuing here ensures the spend is detected even when the receive
    // side is processed first.
    if let Some(address) = output.recipient().legacy() {
        wallet_db.queue_transparent_spend_detection(*address, tx_ref, output.outpoint().n())?;
    }

    Ok(())
}

/// Records both sides of each transparent output of a transaction: the wallet's receipt of
/// those outputs that pay one of its accounts, and, for each output that names a funding
/// account, the corresponding sent output.
///
/// `observation_height` is the height as of which the outputs were observed; see
/// [`put_received_transparent_output`].
#[cfg_attr(
    not(feature = "transparent-inputs"),
    doc = "",
    doc = "[`put_received_transparent_output`]: self"
)]
fn put_transparent_outputs<DbT, P>(
    wallet_db: &mut DbT,
    params: &P,
    tx_ref: <DbT as LowLevelWalletRead>::TxRef,
    outputs: &[WalletTransparentOutput<<DbT as LowLevelWalletRead>::AccountId>],
    #[cfg(feature = "transparent-inputs")] observation_height: BlockHeight,
    #[cfg(feature = "transparent-inputs")] mut on_received: impl FnMut(
        <DbT as LowLevelWalletRead>::AccountId,
        TransparentKeyScope,
    ),
) -> Result<(), <DbT as LowLevelWalletRead>::Error>
where
    DbT: LowLevelWalletWrite,
    P: consensus::Parameters,
{
    for output in outputs {
        // Receive side: record the output as received whenever its recipient
        // address belongs to a wallet account.
        #[cfg(feature = "transparent-inputs")]
        put_received_transparent_output(
            wallet_db,
            tx_ref,
            output,
            observation_height,
            &mut on_received,
        )?;

        // Send side: record the output as sent for the wallet account that
        // funded the transaction, if any. If the recipient is also a wallet
        // account, the send is recorded as an internal transfer.
        if let Some((from_account, recipient)) =
            transparent_sent_output_recipient(params, output, |account, receiver| {
                wallet_db.select_receiving_address(account, receiver)
            })?
        {
            wallet_db.put_sent_output(
                from_account,
                tx_ref,
                output.index(),
                &recipient,
                output.value(),
                None,
            )?;
        }
    }

    Ok(())
}

/// Returns the account that funded a transparent output and the recipient to record against it,
/// or `None` if no wallet account is known to have funded it.
///
/// An output paying an address of a wallet account is an internal transfer; one paying any other
/// address is a send to an external recipient, reported at the wallet address containing the
/// paid receiver where `select_receiving_address` finds one and at the bare transparent address
/// otherwise.
///
/// `select_receiving_address` returns the most likely wallet address containing the given
/// receiver, or `None` if the receiver belongs to no address of that account. It is consulted in
/// every feature configuration. The `transparent-inputs` feature governs only whether an output
/// can be recognized as paying a wallet account: without it none is, so every output is recorded
/// as a send to an external recipient, still reported at the address containing the receiver.
///
/// An output to a post-quantum receiver is always reported as a send to an external recipient,
/// since [`Recipient::InternalTransparent`] holds only a legacy address. The address lookup uses
/// the receiving account if known, or the funding account otherwise.
#[cfg_attr(
    not(feature = "transparent-inputs"),
    doc = "",
    doc = "[`Recipient::InternalTransparent`]: Recipient"
)]
pub fn transparent_sent_output_recipient<AccountId, P, E>(
    params: &P,
    output: &WalletTransparentOutput<AccountId>,
    select_receiving_address: impl FnOnce(
        AccountId,
        &Receiver,
    ) -> Result<Option<zcash_address::ZcashAddress>, E>,
) -> Result<Option<(AccountId, Recipient<AccountId>)>, E>
where
    AccountId: Copy,
    P: consensus::Parameters,
{
    let Some(&from_account) = output.funding_account() else {
        return Ok(None);
    };

    let receiver = match output.recipient() {
        TransparentReceiver::Legacy(address) => Receiver::Transparent(address),
        TransparentReceiver::PqP2sh(receiver) => Receiver::PqP2sh(receiver),
    };
    let recipient = match (output.recipient_account(), output.recipient()) {
        #[cfg(feature = "transparent-inputs")]
        (Some(&receiving_account), TransparentReceiver::Legacy(recipient_address)) => {
            Recipient::InternalTransparent {
                receiving_account,
                recipient_address,
            }
        }
        #[cfg(not(feature = "transparent-inputs"))]
        (Some(_), TransparentReceiver::Legacy(_)) => Recipient::External {
            recipient_address: receiver.to_zcash_address(params.network_type()),
            output_pool: PoolType::TRANSPARENT,
        },
        (None, _) | (Some(_), TransparentReceiver::PqP2sh(_)) => {
            let lookup_account = output.recipient_account().copied().unwrap_or(from_account);
            let recipient_address = select_receiving_address(lookup_account, &receiver)?
                .unwrap_or_else(|| receiver.to_zcash_address(params.network_type()));

            Recipient::External {
                recipient_address,
                output_pool: PoolType::TRANSPARENT,
            }
        }
    };

    Ok(Some((from_account, recipient)))
}

#[cfg(test)]
mod sent_output_tests {
    use std::convert::Infallible;

    use proptest::prelude::*;
    use zcash_address::{
        ToAddress as _, ZcashAddress,
        unified::{
            Address as UnifiedAddress, DataTypecode, Encoding as _, Receiver, Revision, Uitem,
            testing::arb_unified_address_for_typecodes,
        },
    };
    use zcash_keys::address::{Address, TransparentReceiver};
    use zcash_protocol::{
        PoolType,
        consensus::{MAIN_NETWORK, Parameters},
        value::testing::arb_zatoshis,
    };

    use super::transparent_sent_output_recipient;
    use crate::wallet::{Recipient, testing::arb_pq_wallet_output};

    proptest! {
        #[test]
        fn a_sent_pq_output_is_reported_at_its_receiver(
            output in arb_pq_wallet_output::<u32>(arb_zatoshis()),
        ) {
            let exp_funding_account = output.funding_account().copied();
            let exp_address = Address::from(output.recipient()).to_zcash_address(&MAIN_NETWORK);

            let sent = transparent_sent_output_recipient(&MAIN_NETWORK, &output, |_, _| {
                Ok::<_, Infallible>(None)
            })
            .unwrap();
            let funding_account = sent.as_ref().map(|(account, _)| *account);

            prop_assert_eq!(funding_account, exp_funding_account);
            if let Some((_, recipient)) = sent {
                let Recipient::External { recipient_address, output_pool } = recipient else {
                    panic!("a PQ output has an external recipient");
                };
                prop_assert_eq!(recipient_address, exp_address);
                prop_assert_eq!(output_pool, PoolType::TRANSPARENT);
            }
        }

        #[test]
        fn a_sent_pq_output_uses_the_receiving_accounts_full_address(
            output in arb_pq_wallet_output::<u32>(arb_zatoshis()).prop_filter(
                "both accounts are known and distinct",
                |output| matches!(
                    (output.funding_account(), output.recipient_account()),
                    (Some(funder), Some(recipient)) if funder != recipient
                ),
            ),
            mut items in arb_unified_address_for_typecodes([DataTypecode::Orchard].into()),
        ) {
            let exp_funding_account = *output.funding_account().unwrap();
            let receiving_account = *output.recipient_account().unwrap();
            let TransparentReceiver::PqP2sh(receiver) = output.recipient() else {
                panic!("the output pays a PQ receiver");
            };
            items.push(Uitem::Data(Receiver::PqP2sh(receiver)));
            let address = UnifiedAddress::try_from_items(Revision::R2, items).unwrap();
            let exp_address = ZcashAddress::from_unified(MAIN_NETWORK.network_type(), address);
            let exp_output_pool = PoolType::TRANSPARENT;

            let (funding_account, recipient) =
                transparent_sent_output_recipient(&MAIN_NETWORK, &output, |account, _| {
                    Ok::<_, Infallible>((account == receiving_account).then(|| exp_address.clone()))
                })
                .unwrap()
                .expect("the output has a funding account");

            let Recipient::External { recipient_address, output_pool } = recipient else {
                panic!("a PQ output has an external recipient");
            };
            prop_assert_eq!(recipient_address, exp_address);
            prop_assert_eq!(funding_account, exp_funding_account);
            prop_assert_eq!(output_pool, exp_output_pool);
        }
    }
}

/// Creates subtrees from note commitments in parallel.
///
/// Returns each located subtree together with the map from checkpointed block height to
/// note commitment tree position within that subtree.
///
/// This function hashes the parent nodes of each subtree through
/// [`Hashable::combine_pairs`], with at most one call for each level of the subtree.
pub fn build_subtrees<H, const SHARD_HEIGHT: u8>(
    start_position: Position,
    commitments: &[(H, Retention<BlockHeight>)],
    chunk_size: usize,
) -> Vec<(LocatedPrunableTree<H>, BTreeMap<BlockHeight, Position>)>
where
    H: Clone + PartialEq + Hashable + Send + Sync,
{
    commitments
        .par_chunks(chunk_size)
        .enumerate()
        .filter_map(|(i, chunk)| {
            let start = start_position + (i * chunk_size) as u64;

            LocatedPrunableTree::from_leaves(start, SHARD_HEIGHT.into(), chunk)
        })
        .map(|res| (res.subtree, res.checkpoints))
        .collect()
}

/// Produces an overall set of checkpoints from a list of subtrees.
pub fn checkpoint_positions<H>(
    subtrees: &[(LocatedPrunableTree<H>, BTreeMap<BlockHeight, Position>)],
) -> BTreeMap<BlockHeight, Position> {
    subtrees
        .iter()
        .flat_map(|(_, checkpoints)| checkpoints.iter())
        .map(|(k, v)| (*k, *v))
        .collect()
}

/// Produces the checkpoints that must be added to a pool's note commitment tree so that it
/// gains a checkpoint at each of the requested heights. A height in `created_checkpoints` is
/// skipped, since inserting the batch's subtrees creates its checkpoint. Any other height
/// receives a checkpoint at the position recorded in `block_end_positions` for the nearest block
/// at or below it that carries a commitment, or at the provided frontier's position when no
/// such block precedes it in the batch.
pub fn ensure_checkpoints<'a, H, I: Iterator<Item = &'a BlockHeight>, const DEPTH: u8>(
    ensure_heights: I,
    created_checkpoints: &BTreeSet<BlockHeight>,
    block_end_positions: &BTreeMap<BlockHeight, Position>,
    state_final_tree: &Frontier<H, DEPTH>,
) -> Vec<(BlockHeight, Checkpoint)> {
    ensure_heights
        .filter(|ensure_height| !created_checkpoints.contains(ensure_height))
        .map(|ensure_height| {
            let checkpoint = block_end_positions
                .range::<BlockHeight, _>(..=*ensure_height)
                .last()
                .map_or_else(
                    || {
                        state_final_tree
                            .value()
                            .map_or_else(Checkpoint::tree_empty, |t| {
                                Checkpoint::at_position(t.position())
                            })
                    },
                    |(_, position)| Checkpoint::at_position(*position),
                );
            (*ensure_height, checkpoint)
        })
        .collect::<Vec<_>>()
}

/// The number of trailing blocks in a batch whose spend-map entries are always retained,
/// even when [`put_blocks_rows`] can prove that insertion is skippable. This keeps the
/// maps' contents aligned with a [`LowLevelWalletWrite::prune_tracked_spends`] pruning
/// depth of the same value, and comfortably exceeds the maximum reorg depth the wallet
/// tolerates.
///
/// [`LowLevelWalletWrite::prune_tracked_spends`]: super::LowLevelWalletWrite::prune_tracked_spends
pub const SPEND_MAP_RETENTION_BLOCKS: u32 = 100;

/// Derives the spend-tracking floor for one [`put_blocks_rows`] batch (see the
/// "Spend tracking" section of its documentation).
///
/// Returns `Some` only when the batch extends the contiguous fully-scanned frontier
/// (`fully_scanned == Some(from_state_height)`) and is long enough that a floor above
/// `from_state_height` retains the full [`SPEND_MAP_RETENTION_BLOCKS`] trailing
/// window; every out-of-order or short batch derives `None` and tracks fully.
fn spend_tracking_floor(
    fully_scanned: Option<BlockHeight>,
    from_state_height: BlockHeight,
    batch_end: Option<BlockHeight>,
) -> Option<BlockHeight> {
    if fully_scanned == Some(from_state_height) {
        batch_end.and_then(|last| {
            let floor =
                BlockHeight::from(u32::from(last).saturating_sub(SPEND_MAP_RETENTION_BLOCKS));
            (floor > from_state_height + 1).then_some(floor)
        })
    } else {
        None
    }
}

/// Returns whether the spends observed in a block at `block_height` should be inserted into
/// the spend maps.
///
/// Tracking is skipped only when a `spend_tracking_floor` was derived and
/// `block_height` lies strictly below it; with no floor, every block's spends are
/// tracked. See the "Spend tracking" section of [`put_blocks_rows`].
fn should_track_spends(
    spend_tracking_floor: Option<BlockHeight>,
    block_height: BlockHeight,
) -> bool {
    spend_tracking_floor.is_none_or(|floor| block_height >= floor)
}

/// Returns whether the checkpoint at `height` should be retained as a durable anchor: anchor
/// retention is enabled at all (`anchor_retention` is `Some`) and its policy
/// [retains](AnchorRetention::retains) `height`.
fn should_retain_anchor(anchor_retention: Option<&AnchorRetention>, height: BlockHeight) -> bool {
    anchor_retention.is_some_and(|retention| retention.retains(height))
}

/// Retains `height` as a durable anchor checkpoint when [`should_retain_anchor`] holds.
fn retain_anchor_checkpoint<S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<S, DEPTH, SHARD_HEIGHT>,
    anchor_retention: Option<&AnchorRetention>,
    height: BlockHeight,
) -> Result<(), ShardTreeError<S::Error>>
where
    S: ShardStore<CheckpointId = BlockHeight>,
    S::H: Clone + PartialEq + Hashable,
{
    if should_retain_anchor(anchor_retention, height) {
        tree.ensure_retained(height)?;
    }
    Ok(())
}

/// Given the checkpoint heights present in each of the three shielded pools' note commitment
/// trees, in the order (Sapling, Orchard, Ironwood), returns for each pool the set of checkpoint
/// heights it must ensure so that every pool ends up checkpointed at every height that is
/// checkpointed in any pool.
///
/// The set returned for a given pool is the union of the checkpoint heights of the other two
/// pools. Consequently the union of a pool's existing checkpoint heights with the heights returned
/// for it equals the union of all three pools' checkpoint heights, so all three trees end up
/// checkpointed at the same set of heights. When one pool has no checkpoints, the sets returned for
/// the other two reduce to each other's heights, matching the prior two-pool behavior.
pub fn cross_pool_ensure_heights(
    sapling: &BTreeSet<BlockHeight>,
    orchard: &BTreeSet<BlockHeight>,
    ironwood: &BTreeSet<BlockHeight>,
) -> [BTreeSet<BlockHeight>; 3] {
    let union = |a: &BTreeSet<BlockHeight>, b: &BTreeSet<BlockHeight>| {
        a.union(b).copied().collect::<BTreeSet<BlockHeight>>()
    };
    [
        union(orchard, ironwood),
        union(sapling, ironwood),
        union(sapling, orchard),
    ]
}

/// Given the checkpoint heights present in each of the three shielded pools' note commitment trees,
/// in the order (Sapling, Orchard, Ironwood), returns for each pool the complete set of checkpoint
/// heights it must ensure for a batch of scanned blocks covering `range`.
///
/// This is the whole of the rule, and the set a caller passes to [`ensure_checkpoints`]. It is the
/// union of two obligations, and satisfying only the first is a silent correctness bug:
///
/// 1. **Cross-pool alignment** ([`cross_pool_ensure_heights`]): every pool must be checkpointed at
///    every height that is checkpointed in any pool, so anchors align across trees.
/// 2. **Anchor retention**: every height `anchor_retention` retains within `range`. Scanning
///    checkpoints a block only at its last note commitment, so a grid boundary landing on a block
///    with no shielded output in ANY pool is never checkpointed by (1) either — and a retention
///    policy can only keep alive a checkpoint that EXISTS. [`AnchorRetention`] is a promise to
///    preserve a checkpoint, never to create one: omit this step and a consumer marks boundary
///    heights that never materialize, leaving anything anchored to them permanently unprovable.
///
/// Obligation (2) has no effect when `anchor_retention` is `None`, so a caller with no retention
/// policy gets exactly [`cross_pool_ensure_heights`].
///
/// [`put_blocks`] calls this. It is public so that a consumer maintaining its note commitment trees
/// by other means — accumulating updates in memory and flushing in bulk, or building shards out of
/// band — composes the same set rather than rediscovering the rule, which is why the two obligations
/// live behind one function instead of at each call site.
pub fn batch_ensure_heights(
    sapling: &BTreeSet<BlockHeight>,
    orchard: &BTreeSet<BlockHeight>,
    ironwood: &BTreeSet<BlockHeight>,
    anchor_retention: Option<&AnchorRetention>,
    range: std::ops::RangeInclusive<BlockHeight>,
    window_heights: &BTreeSet<BlockHeight>,
) -> [BTreeSet<BlockHeight>; 3] {
    let mut ensure = cross_pool_ensure_heights(sapling, orchard, ironwood);

    for pool in ensure.iter_mut() {
        pool.extend(window_heights.iter().copied());
    }

    if let Some(retention) = anchor_retention {
        let retained = retention.retained_in_range(range);
        for pool in ensure.iter_mut() {
            pool.extend(retained.iter().copied());
        }
    }

    ensure
}

/// Updates the given note commitment tree with all newly read note commitments starting
/// at the block `frontier_height + 1`.
///
/// `missing_checkpoints` supplies the checkpoints that no commitment in `subtrees` creates. Each
/// is added whatever its height. The frontier's leaf is inserted as follows:
///
/// - If `frontier_height` is above `checkpoint_floor`, or `anchor_retention` retains it, the
///   frontier is checkpointed at `frontier_height`.
/// - Otherwise, if an entry of `missing_checkpoints` lies at the frontier's position, the
///   frontier carries the checkpoint for the lowest such entry, so the tree keeps the leaf that
///   the other entries at that position refer to.
/// - Otherwise the frontier's leaf is kept as a reference only.
///
/// If `anchor_retention` is `Some`, every checkpoint the policy
/// [retains](AnchorRetention::retains) is kept as a durable anchor.
///
/// This is generic over the [`ShardStore`] backing the tree, so stores that maintain their note
/// commitment trees by other means (for example, accumulating updates in memory and flushing
/// them in bulk) can reuse the exact tree-update logic that [`put_blocks`] applies.
#[allow(clippy::too_many_arguments)]
pub fn update_tree<S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    protocol: &'static str,
    frontier: &Frontier<S::H, DEPTH>,
    frontier_height: BlockHeight,
    checkpoint_floor: BlockHeight,
    tree: &mut ShardTree<S, DEPTH, SHARD_HEIGHT>,
    anchor_retention: Option<&AnchorRetention>,
    subtrees: impl Iterator<Item = (LocatedPrunableTree<S::H>, BTreeMap<BlockHeight, Position>)>,
    missing_checkpoints: impl Iterator<Item = (BlockHeight, Checkpoint)>,
) -> Result<(), ShardTreeError<S::Error>>
where
    S: ShardStore<CheckpointId = BlockHeight>,
    S::H: Clone + PartialEq + Hashable,
{
    debug!(
        "{protocol} initial tree size at {frontier_height:?}: {:?}",
        frontier.tree_size()
    );
    let mut missing_checkpoints = missing_checkpoints.collect::<Vec<_>>();

    // Inside the checkpoint window the frontier is inserted with `Checkpoint` retention, so
    // that the tree can be truncated back to this point. Below the window, the frontier carries
    // the lowest missing checkpoint at its position, if there is one; that entry is then created
    // with the frontier, so the tree keeps the leaf the other entries at the position refer to.
    // Otherwise the frontier's leaf is kept as a reference only.
    let frontier_checkpoint = if frontier_height > checkpoint_floor
        || should_retain_anchor(anchor_retention, frontier_height)
    {
        Some(frontier_height)
    } else {
        let frontier_position = frontier.value().map(|leaf| leaf.position());
        missing_checkpoints
            .iter()
            .enumerate()
            .filter(|(_, (_, checkpoint))| {
                frontier_position.is_some() && checkpoint.position() == frontier_position
            })
            .min_by_key(|(_, (height, _))| *height)
            .map(|(entry_index, _)| entry_index)
            .map(|entry_index| missing_checkpoints.remove(entry_index).0)
    };
    let frontier_retention =
        frontier_checkpoint.map_or(Retention::Reference, |id| Retention::Checkpoint {
            id,
            marking: Marking::Reference,
        });
    if let Some(id) = frontier_checkpoint {
        retain_anchor_checkpoint(tree, anchor_retention, id)?;
    }
    tree.insert_frontier(frontier.clone(), frontier_retention)?;

    for (subtree, checkpoints) in subtrees {
        // Register anchor retention for this batch's checkpoint heights *before* `insert_tree`,
        // which prunes down to `max_checkpoints` during insertion. A batch larger than the
        // checkpoint budget would otherwise prune an anchor before it could be retained, so
        // retention must be recorded first; `ShardTree::ensure_retained` accepts a checkpoint
        // height whose checkpoint does not yet exist.
        for height in checkpoints.keys() {
            retain_anchor_checkpoint(tree, anchor_retention, *height)?;
        }
        tree.insert_tree(subtree, checkpoints)?;
    }

    // Add each remaining checkpoint. A checkpoint created above, at the same position, keeps
    // the leaf that each of these refers to, so they are added at any height, including below
    // the tree's oldest checkpoint.
    for (height, checkpoint) in missing_checkpoints {
        debug!(
            "Adding missing {protocol} checkpoint for height: {:?}: {:?}",
            height,
            checkpoint.position()
        );
        retain_anchor_checkpoint(tree, anchor_retention, height)?;
        tree.store_mut()
            .add_checkpoint(height, checkpoint)
            .map_err(ShardTreeError::Storage)?;
    }

    Ok(())
}

/// The checkpoint floor of a batch of scanned blocks ending at `last_scanned_height`: the
/// height at and below which no block end of the batch keeps its own checkpoint.
///
/// `Checkpoint` retention is used only within [`PRUNING_DEPTH`] blocks of the later of
/// `chain_tip` (the wallet's view of the chain tip, if known) and `last_scanned_height`. A
/// block-end checkpoint below that window would be pruned as soon as the window advanced, so
/// such a commitment keeps only the marking that protects a wallet note. Retained anchor
/// heights are checkpointed regardless ([`keeps_checkpoint`]).
pub fn checkpoint_floor(
    chain_tip: Option<BlockHeight>,
    last_scanned_height: BlockHeight,
) -> BlockHeight {
    let reference_tip = chain_tip.map_or(last_scanned_height, |tip| tip.max(last_scanned_height));
    reference_tip.saturating_sub(PRUNING_DEPTH)
}

/// Whether a block end at `height` keeps its own checkpoint: it does inside the checkpoint
/// window (above `checkpoint_floor`, see [`checkpoint_floor`]), and at a height the
/// anchor-retention policy retains.
pub fn keeps_checkpoint(
    checkpoint_floor: BlockHeight,
    anchor_retention: Option<&AnchorRetention>,
    height: BlockHeight,
) -> bool {
    height > checkpoint_floor || should_retain_anchor(anchor_retention, height)
}

/// The checkpoints that a batch of scanned blocks adds to the wallet's note commitment trees
/// beyond those its own commitments create, as [`put_blocks`] computes them before it builds
/// the batch's subtrees ([`batch_checkpoints`]).
#[derive(Debug)]
pub struct BatchCheckpoints {
    /// The batch's checkpoint floor ([`checkpoint_floor`]).
    pub checkpoint_floor: BlockHeight,
    /// The checkpoints to add to the Sapling tree, each at the tree position it refers to.
    pub sapling: Vec<(BlockHeight, Checkpoint)>,
    /// The checkpoints to add to the Orchard tree.
    #[cfg(feature = "orchard")]
    pub orchard: Vec<(BlockHeight, Checkpoint)>,
    /// The checkpoints to add to the Ironwood tree.
    #[cfg(feature = "orchard")]
    pub ironwood: Vec<(BlockHeight, Checkpoint)>,
}

/// Computes the checkpoints that the batch of scanned blocks above `from_state` through
/// `last_scanned_height` must add to each note commitment tree beyond those its own
/// commitments create. Each `*_commitments` slice is a pool's commitment stream for the batch
/// as [`put_blocks_rows`] returns it, with the scanner's `Checkpoint` retention still on every
/// block end: the stream is read before any demotion, so that a checkpoint ensured below the
/// window (a retained anchor) still lands on the right tree state.
///
/// Every tree gains a checkpoint at every height that is checkpointed in any of the other
/// trees, so that anchors align across trees. Every scanned height inside the checkpoint window
/// ([`checkpoint_floor`]) is checkpointed in every tree, whether or not a block there carries a
/// commitment, so that an anchor exists at the confirmations-policy depth. The heights the
/// anchor-retention policy retains within the batch are checkpointed likewise: a grid boundary
/// landing on a block with no shielded outputs in ANY pool would otherwise never be
/// checkpointed at all, and a retention policy can only keep alive a checkpoint that exists.
/// An ensured checkpoint carries the tree state as of the last commitment at or before its
/// height, which is exactly the state an anchor at that height commits to. A height whose
/// block end keeps its own checkpoint ([`keeps_checkpoint`]) is left to that block end.
///
/// This is the checkpoint planning of [`put_blocks`], exposed so that a store that maintains
/// its note commitment trees by other means (accumulating updates in memory and flushing them
/// in bulk, or building shards out of band) applies the same rule rather than rediscovering
/// it. Such a caller assigns the block-end retentions of the commitments it builds with
/// [`assign_block_end_retention`], then hands the entries that remain to [`update_tree`].
pub fn batch_checkpoints<SH, #[cfg(feature = "orchard")] OH>(
    from_state: &ChainState,
    last_scanned_height: BlockHeight,
    chain_tip: Option<BlockHeight>,
    anchor_retention: Option<&AnchorRetention>,
    sapling_commitments: &[(SH, Retention<BlockHeight>)],
    #[cfg(feature = "orchard")] orchard_commitments: &[(OH, Retention<BlockHeight>)],
    #[cfg(feature = "orchard")] ironwood_commitments: &[(OH, Retention<BlockHeight>)],
) -> BatchCheckpoints {
    let checkpoint_floor = checkpoint_floor(chain_tip, last_scanned_height);

    // The tree position at the end of every block that carries a commitment.
    let sapling_block_ends = block_end_positions(
        Position::from(from_state.final_sapling_tree().tree_size()),
        sapling_commitments,
    );
    #[cfg(feature = "orchard")]
    let orchard_block_ends = block_end_positions(
        Position::from(from_state.final_orchard_tree().tree_size()),
        orchard_commitments,
    );
    #[cfg(feature = "orchard")]
    let ironwood_block_ends = block_end_positions(
        Position::from(from_state.final_ironwood_tree().tree_size()),
        ironwood_commitments,
    );

    // Every block end that keeps its own checkpoint.
    let created_heights = |block_ends: &BTreeMap<BlockHeight, Position>| {
        block_ends
            .keys()
            .copied()
            .filter(|height| keeps_checkpoint(checkpoint_floor, anchor_retention, *height))
            .collect::<BTreeSet<BlockHeight>>()
    };
    let sapling_created = created_heights(&sapling_block_ends);
    #[cfg(feature = "orchard")]
    let orchard_created = created_heights(&orchard_block_ends);
    #[cfg(feature = "orchard")]
    let ironwood_created = created_heights(&ironwood_block_ends);
    #[cfg(not(feature = "orchard"))]
    let (orchard_created, ironwood_created) = (BTreeSet::new(), BTreeSet::new());

    let window_heights = (u32::from(from_state.block_height()) + 1
        ..=u32::from(last_scanned_height))
        .map(BlockHeight::from)
        .filter(|height| *height > checkpoint_floor)
        .collect::<BTreeSet<BlockHeight>>();

    let [ensure_sapling, ensure_orchard, ensure_ironwood] = batch_ensure_heights(
        &sapling_created,
        &orchard_created,
        &ironwood_created,
        anchor_retention,
        from_state.block_height() + 1..=last_scanned_height,
        &window_heights,
    );
    #[cfg(not(feature = "orchard"))]
    let _ = (ensure_orchard, ensure_ironwood);

    BatchCheckpoints {
        checkpoint_floor,
        sapling: ensure_checkpoints(
            ensure_sapling.iter(),
            &sapling_created,
            &sapling_block_ends,
            from_state.final_sapling_tree(),
        ),
        #[cfg(feature = "orchard")]
        orchard: ensure_checkpoints(
            ensure_orchard.iter(),
            &orchard_created,
            &orchard_block_ends,
            from_state.final_orchard_tree(),
        ),
        #[cfg(feature = "orchard")]
        ironwood: ensure_checkpoints(
            ensure_ironwood.iter(),
            &ironwood_created,
            &ironwood_block_ends,
            from_state.final_ironwood_tree(),
        ),
    }
}

/// Returns the tree position at the end of each block in `commitments` that carries a
/// commitment, keyed by block height. The scanner marks a block's last commitment with
/// `Checkpoint` retention, which is what identifies the block end here.
fn block_end_positions<H>(
    start_position: Position,
    commitments: &[(H, Retention<BlockHeight>)],
) -> BTreeMap<BlockHeight, Position> {
    commitments
        .iter()
        .enumerate()
        .filter_map(|(i, (_, retention))| match retention {
            Retention::Checkpoint { id, .. } => Some((*id, start_position + i as u64)),
            _ => None,
        })
        .collect()
}

/// Sets the retention of each block-end commitment in `commitments`, the first of which is at
/// `start_position`.
///
/// A block end that [keeps its checkpoint](keeps_checkpoint) under `checkpoint_floor` and
/// `anchor_retention` is left as it is. Any other block end gives up its checkpoint, except
/// where an entry of `missing_checkpoints` lies at its position: the commitment then carries
/// the checkpoint for the lowest such height, and that entry is removed from
/// `missing_checkpoints`. The commitment and its checkpoint are then inserted together, so the
/// tree keeps the leaf that the remaining entries at that position refer to. A commitment that
/// gives up its checkpoint keeps only its marking: a wallet note's commitment stays `Marked`, a
/// referenced commitment stays `Reference`, and any other commitment becomes `Ephemeral`.
///
/// `missing_checkpoints` is a batch's [`BatchCheckpoints`] for the pool. A store that builds
/// only part of a batch's commitments now (and the rest out of band) assigns each part it
/// builds, from that part's first position; an entry at a position it does not build stays in
/// `missing_checkpoints`, and [`update_tree`] adds it as a checkpoint of the store.
pub fn assign_block_end_retention<H>(
    commitments: &mut [(H, Retention<BlockHeight>)],
    start_position: Position,
    checkpoint_floor: BlockHeight,
    anchor_retention: Option<&AnchorRetention>,
    missing_checkpoints: &mut Vec<(BlockHeight, Checkpoint)>,
) {
    for (index, (_, retention)) in commitments.iter_mut().enumerate() {
        if let Retention::Checkpoint { id, marking } = retention
            && !keeps_checkpoint(checkpoint_floor, anchor_retention, *id)
        {
            let position = start_position + index as u64;
            let carried = missing_checkpoints
                .iter()
                .enumerate()
                .filter(|(_, (_, checkpoint))| checkpoint.position() == Some(position))
                .min_by_key(|(_, (height, _))| *height)
                .map(|(entry_index, _)| entry_index);
            *retention = match carried {
                Some(entry_index) => Retention::Checkpoint {
                    id: missing_checkpoints.remove(entry_index).0,
                    marking: *marking,
                },
                None => match marking {
                    Marking::Marked => Retention::Marked,
                    Marking::Reference => Retention::Reference,
                    Marking::None => Retention::Ephemeral,
                },
            };
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "orchard")]
    use {super::cross_pool_ensure_heights, std::collections::BTreeSet};

    use core::num::NonZeroU32;
    use std::{
        collections::BTreeMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use incrementalmerkletree::{Hashable, Level, Marking, Position, Retention};
    use proptest::prelude::*;
    use shardtree::{
        LocatedPrunableTree,
        testing::{arb_char_str, arb_leaves_sized},
    };
    use zcash_protocol::consensus::BlockHeight;

    #[cfg(feature = "orchard")]
    use super::batch_ensure_heights;
    use super::{
        SPEND_MAP_RETENTION_BLOCKS, build_subtrees, should_retain_anchor, should_track_spends,
        spend_tracking_floor,
    };
    use crate::data_api::{
        SAPLING_SHARD_HEIGHT,
        anchor_retention::{AnchorRetention, AnchorRetentionInterval},
    };

    /// A range scanned after a gap of unscanned history (or below the frontier, or with no
    /// frontier at all) must track every nullifier: a skipped entry could belong to a note
    /// in the gap whose spentness would then be undetectable once the gap is scanned.
    #[test]
    fn out_of_order_ranges_track_fully() {
        let h = BlockHeight::from;
        // Frontier far below this range's start: gap ⇒ no floor.
        assert_eq!(
            spend_tracking_floor(Some(h(1_000)), h(500_000), Some(h(510_000))),
            None
        );
        // No frontier at all ⇒ no floor.
        assert_eq!(
            spend_tracking_floor(None, h(500_000), Some(h(510_000))),
            None
        );
        // Frontier above the range start (re-scan below the frontier) ⇒ no floor.
        assert_eq!(
            spend_tracking_floor(Some(h(600_000)), h(500_000), Some(h(510_000))),
            None
        );
    }

    /// Extending the contiguous frontier skips inserts below the trailing retention
    /// window and keeps the window itself; batches no longer than the window (and empty
    /// batches) track fully.
    #[test]
    fn frontier_batches_retain_the_trailing_window() {
        let from = BlockHeight::from(500_000);
        let last = BlockHeight::from(510_000);
        let floor = spend_tracking_floor(Some(from), from, Some(last)).expect("frontier ⇒ floor");
        assert_eq!(
            u32::from(last) - u32::from(floor),
            SPEND_MAP_RETENTION_BLOCKS
        );

        let short = BlockHeight::from(500_000 + SPEND_MAP_RETENTION_BLOCKS / 2);
        assert_eq!(spend_tracking_floor(Some(from), from, Some(short)), None);
        assert_eq!(spend_tracking_floor(Some(from), from, None), None);
    }

    #[test]
    fn spend_tracking_floor_gating() {
        let floor = BlockHeight::from(1000);

        // With no floor, every block's spends are tracked.
        assert!(should_track_spends(None, BlockHeight::from(0)));
        assert!(should_track_spends(None, BlockHeight::from(999)));

        // At or above the floor: tracked.
        assert!(should_track_spends(Some(floor), BlockHeight::from(1000)));
        assert!(should_track_spends(Some(floor), BlockHeight::from(1001)));

        // Strictly below the floor: skipped.
        assert!(!should_track_spends(Some(floor), BlockHeight::from(999)));
        assert!(!should_track_spends(Some(floor), BlockHeight::from(0)));
    }

    /// The gating semantics hold identically at the ZIP 318 interval and at a non-default one, so
    /// a wallet configured with a short interval retains exactly its own grid.
    #[test]
    fn anchor_retention_gating() {
        for interval in [
            AnchorRetentionInterval::ZIP_318,
            AnchorRetentionInterval::custom(NonZeroU32::new(12).expect("nonzero")),
        ] {
            let blocks = interval.block_count().get();
            let floor = BlockHeight::from(4 * blocks);
            let policy = AnchorRetention::new(
                floor,
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                interval,
            );
            let retention = Some(&policy);

            // With retention disabled, nothing is retained, even on the interval.
            assert!(!should_retain_anchor(None, BlockHeight::from(8 * blocks)));

            // On the interval and at or above the floor: retained.
            assert!(should_retain_anchor(
                retention,
                BlockHeight::from(4 * blocks)
            ));
            assert!(should_retain_anchor(
                retention,
                BlockHeight::from(8 * blocks)
            ));

            // On the interval but below the floor: not retained.
            assert!(!should_retain_anchor(
                retention,
                BlockHeight::from(3 * blocks)
            ));

            // At or above the floor but not on the interval: not retained.
            assert!(!should_retain_anchor(
                retention,
                BlockHeight::from(4 * blocks + 1)
            ));
            assert!(!should_retain_anchor(
                retention,
                BlockHeight::from(5 * blocks - 1)
            ));
        }
    }

    #[cfg(feature = "orchard")]
    prop_compose! {
        /// An arbitrary set of note-commitment-tree checkpoint block heights.
        fn arb_heights()(
            heights in proptest::collection::vec(0u32..100, 0..20),
        ) -> BTreeSet<BlockHeight> {
            heights.into_iter().map(BlockHeight::from).collect()
        }
    }

    #[cfg(feature = "orchard")]
    fn union(a: &BTreeSet<BlockHeight>, b: &BTreeSet<BlockHeight>) -> BTreeSet<BlockHeight> {
        a.union(b).copied().collect()
    }

    proptest! {
        /// After reconciliation every pool is checkpointed at exactly the union of all three
        /// pools' checkpoint heights, so the three note commitment trees end up with an identical
        /// set of checkpoint heights. This is the invariant that keeps cross-pool rewinds
        /// consistent.
        #[test]
        #[cfg(feature = "orchard")]
        fn ensure_heights_align_all_pools(
            sapling in arb_heights(),
            orchard in arb_heights(),
            ironwood in arb_heights(),
        ) {
            let [ensure_sapling, ensure_orchard, ensure_ironwood] =
                cross_pool_ensure_heights(&sapling, &orchard, &ironwood);

            let total = union(&union(&sapling, &orchard), &ironwood);

            prop_assert_eq!(union(&sapling, &ensure_sapling), total.clone());
            prop_assert_eq!(union(&orchard, &ensure_orchard), total.clone());
            prop_assert_eq!(union(&ironwood, &ensure_ironwood), total);

            // The heights ensured for a pool are exactly the union of the other two pools'
            // checkpoint heights.
            prop_assert_eq!(ensure_sapling, union(&orchard, &ironwood));
            prop_assert_eq!(ensure_orchard, union(&sapling, &ironwood));
            prop_assert_eq!(ensure_ironwood, union(&sapling, &orchard));
        }

        /// With no Ironwood checkpoints (the pre-Ironwood-activation reality), reconciliation of
        /// the Sapling and Orchard trees is unchanged from the prior two-pool behavior: each
        /// ensures the other's heights, and the empty Ironwood tree ensures the union of both.
        #[test]
        #[cfg(feature = "orchard")]
        fn ensure_heights_degrade_to_two_pools(
            sapling in arb_heights(),
            orchard in arb_heights(),
        ) {
            let [ensure_sapling, ensure_orchard, ensure_ironwood] =
                cross_pool_ensure_heights(&sapling, &orchard, &BTreeSet::new());

            prop_assert_eq!(ensure_sapling, orchard.clone());
            prop_assert_eq!(ensure_orchard, sapling.clone());
            prop_assert_eq!(ensure_ironwood, union(&sapling, &orchard));
        }
    }

    /// THE anchor-retention obligation: a retained boundary landing on a block with no shielded
    /// output in ANY pool must still be ensured in every pool.
    ///
    /// Cross-pool alignment cannot supply this one — it unions heights that some pool already
    /// checkpointed, and here no pool did. Retention cannot supply it either: a policy preserves a
    /// checkpoint, it never creates one. So the boundary is checkpointed by this step or by nothing,
    /// and "by nothing" is silent — the wallet keeps scanning, balances stay correct, and only a
    /// transaction pre-signed against that boundary ever notices, by being unprovable forever.
    #[cfg(feature = "orchard")]
    #[test]
    fn retained_boundary_on_a_commitment_free_block_is_ensured() {
        let h = BlockHeight::from;
        // Interval 12, so 1_200 is a boundary. Every pool's commitments sit elsewhere, which is the
        // ordinary case on a sparse chain: most blocks carry no shielded output at all.
        let retention = AnchorRetention::new(
            h(1_000),
            zcash_protocol::zip318::BlockSpacing::UNIFORM,
            AnchorRetentionInterval::custom(NonZeroU32::new(12).unwrap()),
        );

        let (sap_cp, orch_cp, iw_cp) = (
            BTreeSet::from([h(1_198)]),
            BTreeSet::from([h(1_205)]),
            BTreeSet::new(),
        );

        // CONTROL, so this test can never pass for the wrong reason: cross-pool alignment alone
        // does NOT produce 1200. Were the retention union ever dropped, the assertions below would
        // fail rather than silently agree with a weaker implementation.
        for heights in cross_pool_ensure_heights(&sap_cp, &orch_cp, &iw_cp) {
            assert!(
                !heights.contains(&h(1_200)),
                "cross-pool alignment must not supply the boundary; the union is what does"
            );
        }

        let [sapling, orchard, ironwood] = batch_ensure_heights(
            &sap_cp,
            &orch_cp,
            &iw_cp,
            Some(&retention),
            h(1_150)..=h(1_250),
            &BTreeSet::new(),
        );

        for (pool, heights) in [
            ("sapling", &sapling),
            ("orchard", &orchard),
            ("ironwood", &ironwood),
        ] {
            assert!(
                heights.contains(&h(1_200)),
                "{pool} must ensure the retained boundary 1200, got {heights:?}"
            );
        }
    }

    /// The retention step is additive, never substitutive: with no policy the result is EXACTLY
    /// `cross_pool_ensure_heights`. This is what makes the composition safe to adopt at every call
    /// site — a consumer that does not pre-sign against boundaries sees byte-identical behaviour.
    #[cfg(feature = "orchard")]
    #[test]
    fn no_retention_policy_is_exactly_cross_pool() {
        let h = BlockHeight::from;
        let sapling = BTreeSet::from([h(100), h(140)]);
        let orchard = BTreeSet::from([h(120)]);
        let ironwood = BTreeSet::from([h(160)]);

        assert_eq!(
            batch_ensure_heights(
                &sapling,
                &orchard,
                &ironwood,
                None,
                h(1)..=h(1_000),
                &BTreeSet::new()
            ),
            cross_pool_ensure_heights(&sapling, &orchard, &ironwood)
        );
    }

    /// A shard height below the height of a chunk of the `build_subtrees` tests. With this
    /// height, `build_subtrees` keeps nodes that it prunes with [`SAPLING_SHARD_HEIGHT`].
    const LOW_SHARD_HEIGHT: u8 = 2;

    /// Builds the subtree of each chunk of `leaves` on one thread, with
    /// [`LocatedPrunableTree::from_iter`]. [`build_subtrees`] must return the same value.
    fn subtrees_from_iter<H, const SHARD_HEIGHT: u8>(
        start_position: Position,
        leaves: &[(H, Retention<BlockHeight>)],
        chunk_size: usize,
    ) -> Vec<(LocatedPrunableTree<H>, BTreeMap<BlockHeight, Position>)>
    where
        H: Clone + PartialEq + Hashable,
    {
        leaves
            .chunks(chunk_size)
            .enumerate()
            .filter_map(|(i, chunk)| {
                let start = start_position + (i * chunk_size) as u64;
                let end = start + chunk.len() as u64;

                LocatedPrunableTree::from_iter(
                    start..end,
                    SHARD_HEIGHT.into(),
                    chunk.iter().cloned(),
                )
            })
            .map(|built| (built.subtree, built.checkpoints))
            .collect()
    }

    /// Checks that [`build_subtrees`] returns the value of [`subtrees_from_iter`] for the
    /// same leaves.
    fn check_build_subtrees<const SHARD_HEIGHT: u8>(
        start_position: Position,
        leaves: &[(String, Retention<BlockHeight>)],
        chunk_size: usize,
    ) -> Result<(), TestCaseError> {
        prop_assert_eq!(
            build_subtrees::<_, SHARD_HEIGHT>(start_position, leaves, chunk_size),
            subtrees_from_iter::<_, SHARD_HEIGHT>(start_position, leaves, chunk_size)
        );
        Ok(())
    }

    proptest! {
        /// `build_subtrees` returns the subtree and the checkpoint positions of each chunk of
        /// commitments, as `LocatedPrunableTree::from_iter` builds them from that chunk.
        #[test]
        fn build_subtrees_builds_the_subtree_of_each_chunk(
            start in 0u64..200,
            leaves in arb_leaves_sized(arb_char_str(), 80),
            chunk_size in 1usize..=20,
        ) {
            let start_position = Position::from(start);
            let leaves = leaves
                .into_iter()
                .map(|(leaf, retention)| {
                    let retention = retention.map(|id| {
                        BlockHeight::from(u32::try_from(*id).expect("the leaf count fits in a u32"))
                    });
                    (leaf, retention)
                })
                .collect::<Vec<_>>();

            check_build_subtrees::<LOW_SHARD_HEIGHT>(start_position, &leaves, chunk_size)?;
            check_build_subtrees::<SAPLING_SHARD_HEIGHT>(start_position, &leaves, chunk_size)?;
        }
    }

    /// A node that counts the calls of [`Hashable::combine`] and the calls of
    /// [`Hashable::combine_pairs`].
    ///
    /// All threads share the two counters, so only one test may use this type.
    #[derive(Clone, Debug, PartialEq)]
    struct CountingNode(String);

    /// The number of calls of `CountingNode::combine`.
    static COMBINE_CALLS: AtomicUsize = AtomicUsize::new(0);

    /// The number of calls of `CountingNode::combine_pairs`.
    static COMBINE_PAIRS_CALLS: AtomicUsize = AtomicUsize::new(0);

    impl Hashable for CountingNode {
        fn empty_leaf() -> Self {
            CountingNode(String::empty_leaf())
        }

        fn combine(level: Level, a: &Self, b: &Self) -> Self {
            COMBINE_CALLS.fetch_add(1, Ordering::Relaxed);
            CountingNode(String::combine(level, &a.0, &b.0))
        }

        fn combine_pairs<'a, I>(level: Level, pairs: I) -> Vec<Self>
        where
            Self: 'a,
            I: IntoIterator<Item = (&'a Self, &'a Self)>,
        {
            COMBINE_PAIRS_CALLS.fetch_add(1, Ordering::Relaxed);
            pairs
                .into_iter()
                .map(|(a, b)| CountingNode(String::combine(level, &a.0, &b.0)))
                .collect()
        }
    }

    /// `build_subtrees` hashes the parent nodes of each chunk only through
    /// `Hashable::combine_pairs`, with at most one call for each level of the chunk. A node
    /// type with a batch hash can then hash each level in one batch.
    #[test]
    fn build_subtrees_hashes_each_level_of_a_chunk_with_one_call() {
        const CHUNK_COUNT: usize = 3;
        const CHUNK_SIZE: usize = 8;
        // A chunk of 8 leaves has parent nodes at 3 levels.
        const CHUNK_LEVELS: usize = 3;

        let leaf_count = CHUNK_COUNT * CHUNK_SIZE;
        let leaves = (0..leaf_count)
            .map(|i| {
                let retention = if i + 1 == leaf_count {
                    Retention::Checkpoint {
                        id: BlockHeight::from(1),
                        marking: Marking::None,
                    }
                } else {
                    Retention::Ephemeral
                };
                (CountingNode(i.to_string()), retention)
            })
            .collect::<Vec<_>>();
        let start_position = Position::from(0);

        let expected =
            subtrees_from_iter::<_, SAPLING_SHARD_HEIGHT>(start_position, &leaves, CHUNK_SIZE);
        let combine_calls = COMBINE_CALLS.load(Ordering::Relaxed);
        let combine_pairs_calls = COMBINE_PAIRS_CALLS.load(Ordering::Relaxed);
        assert!(
            combine_calls > 0,
            "the subtrees of these leaves have parent nodes that are hashed"
        );

        let subtrees =
            build_subtrees::<_, SAPLING_SHARD_HEIGHT>(start_position, &leaves, CHUNK_SIZE);

        assert_eq!(subtrees, expected);
        assert_eq!(
            COMBINE_CALLS.load(Ordering::Relaxed),
            combine_calls,
            "`build_subtrees` must not call `Hashable::combine`"
        );
        let batch_calls = COMBINE_PAIRS_CALLS.load(Ordering::Relaxed) - combine_pairs_calls;
        assert!(
            (1..=CHUNK_COUNT * CHUNK_LEVELS).contains(&batch_calls),
            "`build_subtrees` called `Hashable::combine_pairs` {batch_calls} times"
        );
    }
}
