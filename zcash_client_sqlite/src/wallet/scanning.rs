use incrementalmerkletree::{Address, Position};
use rusqlite::{self, OptionalExtension, named_params, types::Value};
use std::{
    cmp::{max, min},
    collections::BTreeSet,
    ops::Range,
    rc::Rc,
};
use tracing::{debug, trace};

use zcash_client_backend::data_api::{
    SAPLING_SHARD_HEIGHT,
    scanning::{ScanPriority, ScanRange, spanning_tree::SpanningTree},
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight, NetworkUpgrade},
};

use crate::{
    PRUNING_DEPTH, SAPLING_TABLES_PREFIX, TableConstants, VERIFY_LOOKAHEAD,
    error::SqliteClientError,
    wallet::{block_height_extrema, chain_tip_height, init::WalletMigrationError},
};

use super::{common::table_constants, wallet_birthday};

#[cfg(feature = "orchard")]
use {
    crate::{IRONWOOD_TABLES_PREFIX, ORCHARD_TABLES_PREFIX},
    zcash_client_backend::data_api::{IRONWOOD_SHARD_HEIGHT, ORCHARD_SHARD_HEIGHT},
};

use ScanPriority::*;
#[cfg(not(feature = "orchard"))]
use zcash_protocol::PoolType;

pub(crate) fn priority_code(priority: &ScanPriority) -> i64 {
    match priority {
        Ignored => 0,
        Scanned => 10,
        Historic => 20,
        OpenAdjacent => 30,
        FoundNote => 40,
        PriorityRecovery => 45,
        ChainTip => 50,
        Anchor => 55,
        Verify => 60,
    }
}

pub(crate) fn parse_priority_code(code: i64) -> Option<ScanPriority> {
    match code {
        0 => Some(Ignored),
        10 => Some(Scanned),
        20 => Some(Historic),
        30 => Some(OpenAdjacent),
        40 => Some(FoundNote),
        45 => Some(PriorityRecovery),
        50 => Some(ChainTip),
        55 => Some(Anchor),
        60 => Some(Verify),
        _ => None,
    }
}

/// Decodes a `scan_queue` row selected as `(block_range_start, block_range_end, priority)`.
fn scan_range_from_row<E: WalletError>(row: &rusqlite::Row<'_>) -> Result<ScanRange, E> {
    let start = row.get::<_, u32>(0).map_err(E::db_error)?;
    let end = row.get::<_, u32>(1).map_err(E::db_error)?;
    let code = row.get::<_, i64>(2).map_err(E::db_error)?;
    let priority = parse_priority_code(code)
        .ok_or_else(|| E::corrupt(format!("scan priority not recognized: {code}")))?;

    Ok(ScanRange::from_parts(
        BlockHeight::from(start)..BlockHeight::from(end),
        priority,
    ))
}

/// Returns the highest height below the chain-tip pruning window. Heights strictly greater than
/// this value, up through `chain_tip`, are within the window. Concretely, this is
/// `chain_tip - PRUNING_DEPTH`, saturating at zero.
pub(crate) fn pruning_floor(chain_tip: BlockHeight) -> BlockHeight {
    BlockHeight::from(u32::from(chain_tip).saturating_sub(PRUNING_DEPTH))
}

/// Returns true when every `scan_queue` range overlapping the portion of the chain-tip
/// pruning window at or below `policy_anchor` has `Scanned` priority (or `Ignored`, below the
/// wallet birthday, where no block needs a scan). By the invariants of
/// [`TABLE_SCAN_QUEUE`](super::db::TABLE_SCAN_QUEUE), this means that every block of that
/// portion at or above the wallet birthday is scanned. This is the wallet-level precondition for treating any stabilized
/// note as spendable: as long as a range above `Scanned` remains in that region, the cap
/// state needed to witness stabilized notes against the anchor can't be reliably
/// reconstructed.
///
/// `policy_anchor` is the anchor height the confirmations policy implies at the current
/// chain tip (`target_height - min_confirmations`), regardless of whether the wallet has
/// scanned to that height yet. Not-yet-scanned ranges strictly *above* the policy anchor
/// — such as the `ChainTip` range that `update_chain_tip` queues over
/// `(max_scanned, new_tip]` when the tip advances by fewer than `min_confirmations`
/// blocks — cannot participate in a witness against the anchor's root, so they do not
/// gate spendability. Once the tip has advanced far enough that the policy anchor itself
/// lies in unscanned territory, the overlap check fails and the wallet reports zero
/// spendable value until it has scanned to the policy anchor.
pub(crate) fn prunable_window_fully_scanned(
    conn: &rusqlite::Connection,
    chain_tip: BlockHeight,
    policy_anchor: BlockHeight,
) -> Result<bool, SqliteClientError> {
    // The gated region is the half-open range `(pruning_floor, upper]` with
    // `upper = min(policy_anchor, chain_tip)`, i.e. heights `pruning_floor + 1 ..= upper`.
    // A `scan_queue` range `[start, end)` overlaps the region iff `start <= upper` and
    // `end >= pruning_floor + 2` (equivalently, `end > pruning_floor + 1`). Without the
    // `+ 1` we'd match a range whose `end` is exactly `pruning_floor + 1` — that range
    // covers only `pruning_floor`, which is *not* in the region.
    let window_lower_inclusive = u32::from(pruning_floor(chain_tip)) + 1;
    let upper_end = u32::from(std::cmp::min(policy_anchor, chain_tip))
        .checked_add(1)
        .ok_or_else(|| {
            SqliteClientError::CorruptedData("chain tip height overflows u32".to_owned())
        })?;
    let scanned_code = priority_code(&ScanPriority::Scanned);
    conn.query_row(
        "SELECT NOT EXISTS(
             SELECT 1 FROM scan_queue
             WHERE block_range_start < :upper_end
               AND block_range_end > :window_lower_inclusive
               AND priority > :scanned_priority
         )",
        named_params![
            ":upper_end": upper_end,
            ":window_lower_inclusive": window_lower_inclusive,
            ":scanned_priority": scanned_code,
        ],
        |row| row.get(0),
    )
    .map_err(SqliteClientError::from)
}

/// Returns whether every block in `range` is covered by a `scan_queue` entry of `Scanned`
/// priority. An empty range is fully scanned; heights absent from the queue count as
/// unscanned.
pub(crate) fn range_fully_scanned(
    conn: &rusqlite::Connection,
    range: std::ops::RangeInclusive<BlockHeight>,
) -> Result<bool, SqliteClientError> {
    if range.is_empty() {
        return Ok(true);
    }
    let start_inclusive = i64::from(u32::from(*range.start()));
    let end_exclusive = i64::from(u32::from(*range.end())) + 1;
    let scanned_code = priority_code(&ScanPriority::Scanned);
    // Queue entries are pairwise disjoint, so the clipped lengths sum to the covered length.
    let covered: i64 = conn.query_row(
        "SELECT IFNULL(
             SUM(MIN(block_range_end, :end_exclusive) - MAX(block_range_start, :start_inclusive)),
             0
         )
         FROM scan_queue
         WHERE priority = :scanned_priority
           AND block_range_start < :end_exclusive
           AND block_range_end > :start_inclusive",
        named_params![
            ":start_inclusive": start_inclusive,
            ":end_exclusive": end_exclusive,
            ":scanned_priority": scanned_code,
        ],
        |row| row.get(0),
    )?;
    Ok(covered == end_exclusive - start_inclusive)
}

/// Gives the unscanned ranges in the chain-tip pruning window [`ScanPriority::Anchor`]
/// priority, so that the wallet scans the window before it continues normal forward sync.
///
/// The window is `(max(chain_tip - PRUNING_DEPTH, wallet_birthday - 1), chain_tip]`, so it
/// never includes a block below the wallet birthday. If either `chain_tip_height` or
/// `wallet_birthday` is unset, this function does nothing. `Scanned`, `Verify`, and `Ignored`
/// ranges in the window keep their priority. Heights in the window that no `scan_queue` range
/// covers are not added to the queue.
///
/// This must be called after operations that mutate `scan_queue` priorities or shift
/// `chain_tip_height` in ways that can leave the pruning window with non-`Scanned` overlap:
/// a chain tip update, rewind, truncate-to-height, truncate-to-chain-state, account import,
/// and lowering an account's birthday to earlier recognized activity are the current triggers.
pub(crate) fn mark_anchor_priority_window(
    conn: &rusqlite::Transaction<'_>,
) -> Result<(), SqliteClientError> {
    let chain_tip = match super::chain_tip_height(conn)? {
        Some(h) => h,
        None => return Ok(()),
    };

    let wallet_birthday = match wallet_birthday(conn)? {
        Some(h) => h,
        None => return Ok(()),
    };

    let chain_tip_u32 = u32::from(chain_tip);
    let pruning_floor_u32 = u32::from(pruning_floor(chain_tip));
    let birthday_u32 = u32::from(wallet_birthday);
    // The window's inclusive lower bound is the larger of `pruning_floor + 1` and
    // `wallet_birthday`; we never set Anchor priority on pre-birthday blocks (which are
    // `Ignored` and must stay that way).
    let window_start = std::cmp::max(pruning_floor_u32 + 1, birthday_u32);
    // `chain_tip_exclusive` is the half-open upper bound of the scan range — i.e.
    // `chain_tip + 1`, so the chain tip itself is included in the window.
    let chain_tip_exclusive = chain_tip_u32.checked_add(1).ok_or_else(|| {
        SqliteClientError::CorruptedData("chain tip height overflows u32".to_owned())
    })?;
    if window_start >= chain_tip_exclusive {
        return Ok(());
    }

    let range = BlockHeight::from(window_start)..BlockHeight::from(chain_tip_exclusive);

    // The parts of the window that the scan queue holds with a priority above `Scanned` and
    // below `Anchor`, each with `Anchor` priority. The query excludes every other range, so
    // those ranges keep their priority: `Ignored` and `Scanned` ranges are not scanned again,
    // and the wallet scans `Verify` ranges before `Anchor` ranges.
    let anchor_ranges = conn
        .prepare_cached(
            "SELECT max(block_range_start, :window_start), min(block_range_end, :window_end)
             FROM scan_queue
             WHERE block_range_start < :window_end
               AND block_range_end > :window_start
               AND priority > :scanned_priority
               AND priority < :anchor_priority
             ORDER BY block_range_start",
        )?
        .query_and_then(
            named_params![
                ":window_start": window_start,
                ":window_end": chain_tip_exclusive,
                ":scanned_priority": priority_code(&ScanPriority::Scanned),
                ":anchor_priority": priority_code(&ScanPriority::Anchor),
            ],
            |row| {
                Ok::<_, rusqlite::Error>(ScanRange::from_parts(
                    BlockHeight::from(row.get::<_, u32>(0)?)
                        ..BlockHeight::from(row.get::<_, u32>(1)?),
                    ScanPriority::Anchor,
                ))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;

    if anchor_ranges.is_empty() {
        return Ok(());
    }
    replace_queue_entries::<SqliteClientError>(conn, &range, anchor_ranges.into_iter(), false)
}

pub(crate) fn suggest_scan_ranges(
    conn: &rusqlite::Connection,
    min_priority: ScanPriority,
) -> Result<Vec<ScanRange>, SqliteClientError> {
    let mut stmt_scan_ranges = conn.prepare_cached(
        "SELECT block_range_start, block_range_end, priority
         FROM scan_queue
         WHERE priority >= :min_priority
         ORDER BY priority DESC, block_range_end DESC",
    )?;

    stmt_scan_ranges
        .query_and_then(
            named_params![":min_priority": priority_code(&min_priority)],
            scan_range_from_row::<SqliteClientError>,
        )?
        .collect()
}

pub(crate) fn insert_queue_entries<'a>(
    conn: &rusqlite::Connection,
    entries: impl Iterator<Item = &'a ScanRange>,
) -> Result<(), rusqlite::Error> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO scan_queue (block_range_start, block_range_end, priority)
        VALUES (:block_range_start, :block_range_end, :priority)",
    )?;

    for entry in entries {
        trace!("Inserting queue entry {}", entry);
        if !entry.is_empty() {
            stmt.execute(named_params![
                ":block_range_start": u32::from(entry.block_range().start),
                ":block_range_end": u32::from(entry.block_range().end),
                ":priority": priority_code(&entry.priority())
            ])?;
        }
    }

    Ok(())
}

/// A trait that abstracts over the construction of wallet errors.
///
/// In order to make it possible to use [`replace_queue_entries`] in database migrations as well as
/// in code that returns `SqliteClientError`, it is necessary for that method to be polymorphic in
/// the error type.
pub(crate) trait WalletError {
    fn db_error(err: rusqlite::Error) -> Self;
    fn corrupt(message: String) -> Self;
}

impl WalletError for SqliteClientError {
    fn db_error(err: rusqlite::Error) -> Self {
        SqliteClientError::DbError(err)
    }

    fn corrupt(message: String) -> Self {
        SqliteClientError::CorruptedData(message)
    }
}

impl WalletError for WalletMigrationError {
    fn db_error(err: rusqlite::Error) -> Self {
        WalletMigrationError::DbError(err)
    }

    fn corrupt(message: String) -> Self {
        WalletMigrationError::CorruptedData(message)
    }
}

pub(crate) fn replace_queue_entries<E: WalletError>(
    conn: &rusqlite::Transaction<'_>,
    query_range: &Range<BlockHeight>,
    entries: impl Iterator<Item = ScanRange>,
    force_rescans: bool,
) -> Result<(), E> {
    let (to_create, to_delete_ends) = {
        let mut suggested_stmt = conn
            .prepare_cached(
                "SELECT block_range_start, block_range_end, priority
                 FROM scan_queue
                 -- Ignore ranges that do not overlap and are not adjacent to the query range.
                 WHERE NOT (block_range_start > :end OR :start > block_range_end)
                 ORDER BY block_range_end",
            )
            .map_err(E::db_error)?;

        let mut rows = suggested_stmt
            .query(named_params![
                ":start": u32::from(query_range.start),
                ":end": u32::from(query_range.end),
            ])
            .map_err(E::db_error)?;

        // Iterate over the ranges in the scan queue that overlap the range that we have
        // identified as needing to be fully scanned. For each such range add it to the
        // spanning tree (these should all be nonoverlapping ranges, but we might coalesce
        // some in the process).
        let mut to_create: Option<SpanningTree> = None;
        let mut to_delete_ends: Vec<Value> = vec![];
        while let Some(row) = rows.next().map_err(E::db_error)? {
            let entry = scan_range_from_row::<E>(row)?;
            to_delete_ends.push(Value::from(u32::from(entry.block_range().end)));
            to_create = if let Some(cur) = to_create {
                Some(cur.insert(entry, force_rescans))
            } else {
                Some(SpanningTree::Leaf(entry))
            };
        }

        // Update the tree that we read from the database, or if we didn't find any ranges
        // start with the scanned range.
        for entry in entries {
            to_create = if let Some(cur) = to_create {
                Some(cur.insert(entry, force_rescans))
            } else {
                Some(SpanningTree::Leaf(entry))
            };
        }

        (to_create, to_delete_ends)
    };

    if let Some(tree) = to_create {
        let ends_ptr = Rc::new(to_delete_ends);
        conn.execute(
            "DELETE FROM scan_queue WHERE block_range_end IN rarray(:ends)",
            named_params![":ends": ends_ptr],
        )
        .map_err(E::db_error)?;

        let scan_ranges = tree.into_vec();
        insert_queue_entries(conn, scan_ranges.iter()).map_err(E::db_error)?;
    }

    Ok(())
}

/// Queues `range` for re-scanning at [`ScanPriority::Historic`], overriding any record that
/// part of it has already been scanned.
///
/// The merge is performed with forced rescans enabled, so a [`ScanPriority::Scanned`] entry
/// does not dominate the inserted range; entries whose priority exceeds
/// [`ScanPriority::Historic`] still do, and are preserved. Nothing outside the `scan_queue`
/// table is touched.
///
/// An empty range is a no-op.
pub(crate) fn queue_rescan(
    conn: &rusqlite::Transaction<'_>,
    range: Range<BlockHeight>,
) -> Result<(), SqliteClientError> {
    if range.is_empty() {
        return Ok(());
    }

    replace_queue_entries::<SqliteClientError>(
        conn,
        &range,
        Some(ScanRange::from_parts(range.clone(), Historic)).into_iter(),
        true,
    )
}

/// Raises the unscanned blocks of the `pool` shards that hold the blocks from `from` up to,
/// but not including, `to` to [`ScanPriority::PriorityRecovery`]. With `to` set to `None`, the
/// blocks end at the chain tip.
///
/// A shard starts in the block that completes the previous shard, or at the activation of
/// the pool, and ends in the block that completes it. The shard that is not yet complete
/// ends at the chain tip. Blocks below the wallet birthday and blocks above the chain tip are
/// left out.
///
/// The merge is performed without forced rescans, so [`ScanPriority::Scanned`] entries and
/// entries of higher priority are preserved.
pub(crate) fn queue_recovery<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    pool: ShieldedPool,
    from: BlockHeight,
    to: Option<BlockHeight>,
) -> Result<(), SqliteClientError> {
    if to.is_some_and(|to| to <= from) {
        return Ok(());
    }

    let TableConstants { table_prefix, .. } = table_constants::<SqliteClientError>(pool)?;
    let activation = params.activation_height(match pool {
        ShieldedPool::Sapling => NetworkUpgrade::Sapling,
        ShieldedPool::Orchard => NetworkUpgrade::Nu5,
        ShieldedPool::Ironwood => NetworkUpgrade::Nu6_3,
    });
    // The scan queue ends at the chain tip that the wallet knows. The subtree roots can be
    // newer than that chain tip, so no shard is raised above it. The next chain tip update
    // queues the blocks above it.
    let chain_tip = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;

    // No block below the activation of the pool holds a note of the pool.
    let Some(activation) = activation else {
        return Ok(());
    };
    let from = from.max(activation);
    if from > chain_tip || to.is_some_and(|to| to <= from) {
        return Ok(());
    }

    // The shard that holds `from` starts in the block that completes the shard before it.
    let start = conn
        .query_row(
            &format!(
                "SELECT MAX(subtree_end_height)
                 FROM {table_prefix}_tree_shards
                 WHERE subtree_end_height < :from"
            ),
            named_params![":from": u32::from(from)],
            |row| row.get::<_, Option<u32>>(0),
        )?
        .map_or(activation, BlockHeight::from);

    // The block that completes a shard also starts the next shard, so the last requested
    // block can hold notes of both. The raised blocks end in the first block above it that
    // completes a shard. A shard that is not yet complete has no such block.
    let end = match to {
        Some(to) => conn
            .query_row(
                &format!(
                    "SELECT MIN(subtree_end_height)
                     FROM {table_prefix}_tree_shards
                     WHERE subtree_end_height > :last"
                ),
                named_params![":last": u32::from(to) - 1],
                |row| row.get::<_, Option<u32>>(0),
            )?
            .map_or(chain_tip, |end| BlockHeight::from(end).min(chain_tip)),
        None => chain_tip,
    };

    let range = wallet_birthday(conn)?.map_or(start, |birthday| start.max(birthday))..(end + 1);
    if range.is_empty() {
        return Ok(());
    }

    replace_queue_entries::<SqliteClientError>(
        conn,
        &range,
        Some(ScanRange::from_parts(range.clone(), PriorityRecovery)).into_iter(),
        false,
    )
}

/// Drops the scan work queued below `height`, leaving the queue's coverage contiguous.
///
/// This is the inverse of [`replace_queue_entries`], and cannot be expressed in terms of
/// it: the spanning tree's dominance rule exists to stop a merge from *lowering* the
/// priority of a queued range, which is precisely what pruning must do.
///
/// With `Some(priority)`, the following entries are retained whole, even where they straddle
/// `height`:
///
/// - entries at or above that priority;
/// - `Ignored` entries, which record the regions that the store deliberately skips;
/// - `Scanned` entries that end at or above `height`.
///
/// Any other `Scanned` entry covers only blocks below the wallet birthday, and is relabelled as
/// [`ScanPriority::Ignored`].
///
/// With `None`, nothing below `height` is retained, irrespective of priority.
///
/// Pruned coverage is only ever *relabelled*, never removed, wherever a retained entry
/// still sits below it: such regions are rewritten as [`ScanPriority::Ignored`] and
/// coalesced with their neighbours. Deleting them instead would leave a hole that
/// [`replace_queue_entries`] refills as [`ScanPriority::Historic`] the next time a
/// spanning-tree merge covers it, resurrecting the very work being pruned.
///
/// With `Some(_)`, the same holds above a relabelled `Scanned` entry. The end of the queue is
/// the store's only record of the chain tip, and the wallet can be rewound to any block that it
/// has scanned, so the queue must keep covering those blocks. Only coverage beneath the lowest
/// entry that must remain covered is deleted outright, since raising the queue's floor cannot
/// open an interior gap.
///
/// `height` must not exceed the wallet birthday. Every `Ignored` range and every removed range
/// then lies below the wallet birthday, so the queue keeps covering every block from the
/// wallet birthday to the chain tip with ranges that are not `Ignored`.
///
/// Returns the number of queue entries that were removed or altered, or
/// [`SqliteClientError::PruneAboveWalletBirthday`] without changing the queue if `height` is
/// above the wallet birthday.
pub(crate) fn prune_scan_queue_below(
    conn: &rusqlite::Transaction<'_>,
    height: BlockHeight,
    retain_with_priority: Option<ScanPriority>,
) -> Result<u64, SqliteClientError> {
    if let Some(wallet_birthday) = wallet_birthday(conn)?
        && height > wallet_birthday
    {
        return Err(SqliteClientError::PruneAboveWalletBirthday {
            requested_height: height,
            wallet_birthday,
        });
    }

    let is_retained = |entry: &ScanRange| {
        let priority = entry.priority();
        let range_end = entry.block_range().end;
        retain_with_priority.is_some_and(|retain| {
            priority >= retain
                || priority == ScanPriority::Ignored
                || (priority == ScanPriority::Scanned && range_end >= height)
        })
    };
    let must_remain_covered = |entry: &ScanRange| {
        let is_scanned = entry.priority() == ScanPriority::Scanned;
        is_retained(entry) || (retain_with_priority.is_some() && is_scanned)
    };

    // Every entry this operation can touch starts below `height`; the queue's non-overlap
    // invariant leaves the remainder unaffected. Reading them up front keeps the no-op
    // case read-only, so callers probing at every wallet open never contend for the write
    // lock.
    let existing = {
        let mut stmt = conn.prepare_cached(
            "SELECT block_range_start, block_range_end, priority FROM scan_queue
             WHERE block_range_start < :height
             ORDER BY block_range_start",
        )?;

        stmt.query_and_then(
            named_params![":height": u32::from(height)],
            scan_range_from_row::<SqliteClientError>,
        )?
        .collect::<Result<Vec<_>, _>>()?
    };

    // The lowest entry that must remain covered is the floor of the region that does.
    let fill_from = existing
        .iter()
        .find(|entry| must_remain_covered(entry))
        .map(|entry| entry.block_range().start);

    let replacement = existing
        .iter()
        .flat_map(|entry| {
            let range = entry.block_range();
            if is_retained(entry) {
                vec![entry.clone()]
            } else {
                // Only the part below `height` is pruned; any remainder keeps its priority.
                let pruned = ScanRange::from_parts(
                    range.start..min(range.end, height),
                    ScanPriority::Ignored,
                );
                let kept = (range.end > height)
                    .then(|| ScanRange::from_parts(height..range.end, entry.priority()));

                match fill_from {
                    Some(floor) if pruned.block_range().end > floor => {
                        Some(pruned).into_iter().chain(kept).collect()
                    }
                    _ => kept.into_iter().collect(),
                }
            }
        })
        .fold(Vec::<ScanRange>::new(), |mut acc, entry| {
            match acc.last() {
                Some(prev)
                    if prev.priority() == entry.priority()
                        && prev.block_range().end == entry.block_range().start =>
                {
                    let merged = ScanRange::from_parts(
                        prev.block_range().start..entry.block_range().end,
                        prev.priority(),
                    );
                    acc.pop();
                    acc.push(merged);
                }
                _ => acc.push(entry),
            }
            acc
        });

    if replacement == existing {
        return Ok(0);
    }

    conn.execute(
        "DELETE FROM scan_queue WHERE block_range_start < :height",
        named_params![":height": u32::from(height)],
    )?;
    insert_queue_entries(conn, replacement.iter())?;

    Ok(existing
        .iter()
        .filter(|entry| !replacement.contains(entry))
        .count() as u64)
}

fn extend_range(
    conn: &rusqlite::Transaction<'_>,
    range: &Range<BlockHeight>,
    required_subtree_indices: BTreeSet<u64>,
    pool: ShieldedPool,
    fallback_start_height: Option<BlockHeight>,
    birthday_height: Option<BlockHeight>,
) -> Result<Option<Range<BlockHeight>>, SqliteClientError> {
    let TableConstants { table_prefix, .. } = table_constants::<SqliteClientError>(pool)?;

    // we'll either have both min and max bounds, or we'll have neither
    let subtree_index_bounds = required_subtree_indices
        .iter()
        .min()
        .zip(required_subtree_indices.iter().max());

    let mut shard_end_stmt = conn.prepare_cached(&format!(
        "SELECT subtree_end_height
                FROM {table_prefix}_tree_shards
                WHERE shard_index = :shard_index"
    ))?;

    let mut shard_end = |index: u64| -> Result<Option<BlockHeight>, rusqlite::Error> {
        Ok(shard_end_stmt
            .query_row(named_params![":shard_index": index], |row| {
                row.get::<_, Option<u32>>(0)
                    .map(|opt| opt.map(BlockHeight::from))
            })
            .optional()?
            .flatten())
    };

    // If no notes belonging to the wallet were found, we don't need to extend the scanning
    // range suggestions to include the associated subtrees, and our bounds are just the
    // scanned range. Otherwise, ensure that all shard ranges starting from the wallet
    // birthday are included.
    subtree_index_bounds
        .map(|(min_idx, max_idx)| {
            let range_min = if *min_idx > 0 {
                // get the block height of the end of the previous shard
                shard_end(*min_idx - 1)?
            } else {
                // our lower bound is going to be the fallback height
                fallback_start_height
            };

            // bound the minimum to the wallet birthday
            let range_min = range_min.map(|h| birthday_height.map_or(h, |b| std::cmp::max(b, h)));

            // Get the block height for the end of the current shard, and make it an
            // exclusive end bound.
            let range_max = shard_end(*max_idx)?.map(|end| end + 1);

            Ok::<Range<BlockHeight>, rusqlite::Error>(Range {
                start: range.start.min(range_min.unwrap_or(range.start)),
                end: range.end.max(range_max.unwrap_or(range.end)),
            })
        })
        .transpose()
        .map_err(SqliteClientError::from)
}

pub(crate) fn scan_complete<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    range: Range<BlockHeight>,
    wallet_note_positions: &[(ShieldedPool, Position)],
) -> Result<(), SqliteClientError> {
    // Read the wallet birthday (if known).
    // TODO: use per-pool birthdays?
    let wallet_birthday = wallet_birthday(conn)?;

    // Determine the range of block heights for which we will be updating the scan queue.
    let extended_range = {
        // If notes have been detected in the scan, we need to extend any adjacent un-scanned
        // ranges starting from the wallet birthday to include the blocks needed to complete
        // the note commitment tree subtrees containing the positions of the discovered notes.
        // We will query by subtree index to find these bounds.
        let mut required_sapling_subtrees = BTreeSet::new();
        #[cfg(feature = "orchard")]
        let mut required_orchard_subtrees = BTreeSet::new();
        // Ironwood note commitments are Orchard-shaped and use the Orchard shard height, but are
        // tracked in a separate commitment tree.
        #[cfg(feature = "orchard")]
        let mut required_ironwood_subtrees = BTreeSet::new();
        for (protocol, position) in wallet_note_positions {
            match protocol {
                ShieldedPool::Sapling => {
                    required_sapling_subtrees.insert(
                        Address::above_position(SAPLING_SHARD_HEIGHT.into(), *position).index(),
                    );
                }
                ShieldedPool::Orchard => {
                    #[cfg(feature = "orchard")]
                    required_orchard_subtrees.insert(
                        Address::above_position(ORCHARD_SHARD_HEIGHT.into(), *position).index(),
                    );

                    #[cfg(not(feature = "orchard"))]
                    return Err(SqliteClientError::UnsupportedPoolType(PoolType::Shielded(
                        *protocol,
                    )));
                }
                ShieldedPool::Ironwood => {
                    #[cfg(feature = "orchard")]
                    required_ironwood_subtrees.insert(
                        Address::above_position(IRONWOOD_SHARD_HEIGHT.into(), *position).index(),
                    );

                    #[cfg(not(feature = "orchard"))]
                    return Err(SqliteClientError::UnsupportedPoolType(PoolType::Shielded(
                        *protocol,
                    )));
                }
            }
        }

        let extended_range = extend_range(
            conn,
            &range,
            required_sapling_subtrees,
            ShieldedPool::Sapling,
            params.activation_height(NetworkUpgrade::Sapling),
            wallet_birthday,
        )?;

        #[cfg(feature = "orchard")]
        let extended_range = extend_range(
            conn,
            extended_range.as_ref().unwrap_or(&range),
            required_orchard_subtrees,
            ShieldedPool::Orchard,
            params.activation_height(NetworkUpgrade::Nu5),
            wallet_birthday,
        )?
        .or(extended_range);

        // Ironwood's commitment tree activates at NU6.3.
        #[cfg(feature = "orchard")]
        let extended_range = extend_range(
            conn,
            extended_range.as_ref().unwrap_or(&range),
            required_ironwood_subtrees,
            ShieldedPool::Ironwood,
            params.activation_height(NetworkUpgrade::Nu6_3),
            wallet_birthday,
        )?
        .or(extended_range);

        #[allow(clippy::let_and_return)]
        extended_range
    };

    let query_range = extended_range.clone().unwrap_or_else(|| range.clone());

    // A range scanned above everything the queue covers must not leave the heights between
    // the prior chain tip and the range absent from the queue. Widening the replacement to
    // start at the prior chain tip makes the spanning tree backfill that gap as `Historic`.
    let query_range = match chain_tip_height(conn)? {
        Some(prior_tip) if prior_tip + 1 < query_range.start => (prior_tip + 1)..query_range.end,
        _ => query_range,
    };

    let scanned = ScanRange::from_parts(range.clone(), ScanPriority::Scanned);

    // If any of the extended range actually extends beyond the scanned range, we need to
    // scan that extension in order to make the found note(s) spendable. We need to avoid
    // creating empty ranges here, as that acts as an optimization barrier preventing
    // `SpanningTree` from merging non-empty scanned ranges on either side.
    let extended_before = extended_range
        .as_ref()
        .map(|extended| ScanRange::from_parts(extended.start..range.start, ScanPriority::FoundNote))
        .filter(|range| !range.is_empty());
    let extended_after = extended_range
        .map(|extended| ScanRange::from_parts(range.end..extended.end, ScanPriority::FoundNote))
        .filter(|range| !range.is_empty());

    let replacement = Some(scanned)
        .into_iter()
        .chain(extended_before)
        .chain(extended_after);

    replace_queue_entries::<SqliteClientError>(conn, &query_range, replacement, false)?;

    // Check for any newly stabilized notes, and mark them as stabilized
    mark_stabilized_notes(conn)?;

    Ok(())
}

/// An SQL condition that holds when every block after a note's own block `t.block` is scanned,
/// through the end of the note's shard when the shard is complete, and through the chain tip
/// when it is not. The enclosing query binds `t` to the note's transaction, `shard` to the
/// note's `*_tree_shards` row, and the `:scanned_priority` parameter.
///
/// The note's block is at or above the wallet birthday, so by the invariants of
/// [`TABLE_SCAN_QUEUE`](super::db::TABLE_SCAN_QUEUE), a block that no range above `Scanned`
/// priority covers is scanned.
const NOTE_SCANNED_ABOVE_CONDITION: &str = "NOT EXISTS (
    SELECT 1 FROM scan_queue q
    WHERE q.priority > :scanned_priority
      AND q.block_range_end > t.block + 1
      AND (shard.subtree_end_height IS NULL
           OR q.block_range_start <= shard.subtree_end_height)
)";

/// Records each note's **settled height** in `witness_settled_height`: the height through
/// which the note's witness data is settled. Every block from the note's own block through that
/// height has been scanned, and the height is either at or below the pruning floor or the end
/// of the note's completed shard, so the spendability rule re-verifies nothing at or below it.
/// Once written it is monotonically non-decreasing, except that a truncation of wallet data
/// (a chain reorg or explicit rewind) clears any stored value above the truncation height.
/// This function never clears a value; [`truncate_to_height_internal`] does that.
///
/// [`truncate_to_height_internal`]: super::truncate_to_height_internal
///
/// Three arms:
///
/// - **First-time stabilize** (NULL → settled height) for notes scanned above their own
///   block, meaning that every block after the note's own block is scanned, through the
///   shard's end for a completed shard and through the chain tip for the open one: for a note in a completed shard, the
///   shard's `subtree_end_height`, the height at which its leaf-to-shard-root path was
///   finalized; for a note in the still-open chain-tip shard, the pruning floor, or the note's
///   own `t.block` when the note was mined above it. Blocks before the note's own block are
///   irrelevant: the frontier inserted when that block was scanned supplies the left side of
///   the note's witness.
///
/// - **Promote on shard completion** (active → completed): once the containing shard has
///   completed and reached the pruning floor, advance to `subtree_end_height`. Bounded — it
///   never fires again — because `t.block ≤ subtree_end_height` always holds.
///
/// - **Promote within the chain tip** (→ pruning floor): for a note whose shard has not
///   completed-and-buried, advance to the pruning floor once every block between the stored
///   height and the pruning floor has been scanned. Everything at or below the pruning floor
///   is buried and cannot be reopened by a reorg, so this bounds the contiguous-scan range
///   the spendability rule must re-check for the note to the chain-tip pruning window.
pub(crate) fn mark_stabilized_notes(
    conn: &rusqlite::Transaction<'_>,
) -> Result<(), SqliteClientError> {
    // The three arms run as separate `UPDATE`s rather than a single `CASE WHEN` query: their
    // gates (`IS NULL`; `< subtree_end_height` for a buried shard; `< pruning_floor` with a
    // clean contiguous scan) are semantically distinct and each compiles to an index-friendly
    // predicate. A combined query would duplicate the shard lookup and bury the intent inside
    // a `CASE`. The extra round-trip is cheap relative to scan work.
    fn first_time_stabilize(
        conn: &rusqlite::Transaction<'_>,
        pool: &str,
        shard_height: u8,
        pruning_floor: u32,
    ) -> Result<(), SqliteClientError> {
        // For a note with no stored value that is scanned above its own block, write the
        // settled height: the completed shard's `subtree_end_height`, or for the open
        // shard the pruning floor, never below the note's own `t.block`. `t.block` rather than
        // `t.mined_height` because `block` is FK-bound to `blocks` and is only non-NULL once the
        // wallet has processed the block.
        let scanned_above = NOTE_SCANNED_ABOVE_CONDITION;
        let sql = format!(
            "UPDATE {pool}_received_notes AS rn
             SET witness_settled_height = IFNULL(shard.subtree_end_height, max(t.block, :pruning_floor))
             FROM transactions t, {pool}_tree_shards shard
             WHERE t.id_tx = rn.transaction_id
               AND shard.shard_index = (rn.commitment_tree_position >> :shard_height)
               AND rn.witness_settled_height IS NULL
               AND rn.commitment_tree_position IS NOT NULL
               AND t.block IS NOT NULL
               AND {scanned_above}"
        );
        conn.execute(
            &sql,
            named_params![
                ":pruning_floor": pruning_floor,
                ":shard_height": shard_height,
                ":scanned_priority": priority_code(&ScanPriority::Scanned),
            ],
        )?;
        Ok(())
    }

    fn promote_on_completion(
        conn: &rusqlite::Transaction<'_>,
        pool: &str,
        shard_height: u8,
        pruning_floor: u32,
    ) -> Result<(), SqliteClientError> {
        // The join to `shards` is itself the completion-check gate — only completed shards at
        // or below the pruning floor contribute a row, and the note must be scanned above its
        // own block through the shard's end. The `<` predicate
        // makes this a no-op for rows already at `subtree_end_height` (e.g. notes that hit the
        // completed-shard arm in the same call).
        let scanned_above = NOTE_SCANNED_ABOVE_CONDITION;
        let sql = format!(
            "UPDATE {pool}_received_notes AS rn
             SET witness_settled_height = shard.subtree_end_height
             FROM {pool}_tree_shards AS shard, transactions t
             WHERE rn.witness_settled_height < shard.subtree_end_height
               AND rn.commitment_tree_position IS NOT NULL
               AND shard.subtree_end_height <= :pruning_floor
               AND (rn.commitment_tree_position >> :shard_height) = shard.shard_index
               AND t.id_tx = rn.transaction_id
               AND t.block IS NOT NULL
               AND {scanned_above}"
        );
        conn.execute(
            &sql,
            named_params![
                ":pruning_floor": pruning_floor,
                ":shard_height": shard_height,
                ":scanned_priority": priority_code(&ScanPriority::Scanned),
            ],
        )?;
        Ok(())
    }

    fn promote_in_chain_tip(
        conn: &rusqlite::Transaction<'_>,
        pool: &str,
        shard_height: u8,
        pruning_floor: u32,
    ) -> Result<(), SqliteClientError> {
        // For a note whose shard has *not* completed-and-buried (so
        // `promote_on_completion` does not apply), advance the settled height
        // to the pruning floor once the wallet has contiguously scanned every
        // block between the current settled height and the pruning floor.
        // Everything at or below the pruning floor is buried and cannot be
        // reopened by a reorg, so this advance is durable; it bounds the
        // contiguous-scan range the spendability rule must re-check for this
        // note to the chain-tip pruning window.
        //
        // The first `NOT EXISTS` excludes completed-and-buried shards — those
        // notes are advanced to `subtree_end_height` by `promote_on_completion`
        // instead. The second checks that no `scan_queue` range still awaiting
        // a scan overlaps the half-open height range `(witness_settled_height,
        // pruning_floor]`. "Awaiting a scan" is `priority > Scanned` (`Historic`
        // and above); `Ignored` sorts *below* `Scanned` and denotes pre-birthday
        // ranges whose tree state is supplied by the birthday frontier rather
        // than by scanning, so it is not a gap and must not gate the promotion.
        // The invariants of `TABLE_SCAN_QUEUE` make this check exact at and above
        // the wallet birthday.
        let scanned_priority = priority_code(&ScanPriority::Scanned);
        let sql = format!(
            "UPDATE {pool}_received_notes AS rn
             SET witness_settled_height = :pruning_floor
             WHERE rn.witness_settled_height IS NOT NULL
               AND rn.witness_settled_height < :pruning_floor
               AND rn.commitment_tree_position IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM {pool}_tree_shards shard
                   WHERE shard.shard_index
                           = (rn.commitment_tree_position >> :shard_height)
                     AND shard.subtree_end_height IS NOT NULL
                     AND shard.subtree_end_height <= :pruning_floor
               )
               AND NOT EXISTS (
                   SELECT 1 FROM scan_queue q
                   WHERE q.priority > :scanned_priority
                     AND q.block_range_start <= :pruning_floor
                     AND q.block_range_end > rn.witness_settled_height + 1
               )"
        );
        conn.execute(
            &sql,
            named_params![
                ":pruning_floor": pruning_floor,
                ":shard_height": shard_height,
                ":scanned_priority": scanned_priority,
            ],
        )?;
        Ok(())
    }

    if let Some(chain_tip) = chain_tip_height(conn)? {
        let pruning_floor = u32::from(pruning_floor(chain_tip));

        first_time_stabilize(
            conn,
            SAPLING_TABLES_PREFIX,
            SAPLING_SHARD_HEIGHT,
            pruning_floor,
        )?;
        promote_on_completion(
            conn,
            SAPLING_TABLES_PREFIX,
            SAPLING_SHARD_HEIGHT,
            pruning_floor,
        )?;
        promote_in_chain_tip(
            conn,
            SAPLING_TABLES_PREFIX,
            SAPLING_SHARD_HEIGHT,
            pruning_floor,
        )?;
        #[cfg(feature = "orchard")]
        {
            first_time_stabilize(
                conn,
                ORCHARD_TABLES_PREFIX,
                ORCHARD_SHARD_HEIGHT,
                pruning_floor,
            )?;
            promote_on_completion(
                conn,
                ORCHARD_TABLES_PREFIX,
                ORCHARD_SHARD_HEIGHT,
                pruning_floor,
            )?;
            promote_in_chain_tip(
                conn,
                ORCHARD_TABLES_PREFIX,
                ORCHARD_SHARD_HEIGHT,
                pruning_floor,
            )?;

            first_time_stabilize(
                conn,
                IRONWOOD_TABLES_PREFIX,
                IRONWOOD_SHARD_HEIGHT,
                pruning_floor,
            )?;
            promote_on_completion(
                conn,
                IRONWOOD_TABLES_PREFIX,
                IRONWOOD_SHARD_HEIGHT,
                pruning_floor,
            )?;
            promote_in_chain_tip(
                conn,
                IRONWOOD_TABLES_PREFIX,
                IRONWOOD_SHARD_HEIGHT,
                pruning_floor,
            )?;
        }
    }

    Ok(())
}

fn tip_shard_end_height(
    conn: &rusqlite::Transaction<'_>,
    protocol: ShieldedPool,
) -> Result<Option<BlockHeight>, SqliteClientError> {
    let TableConstants { table_prefix, .. } = table_constants::<SqliteClientError>(protocol)?;
    conn.query_row(
        &format!("SELECT MAX(subtree_end_height) FROM {table_prefix}_tree_shards"),
        [],
        |row| Ok(row.get::<_, Option<u32>>(0)?.map(BlockHeight::from)),
    )
    .map_err(SqliteClientError::from)
}

/// Extends the scan queue through `height` when it lies above the known chain tip, so that the
/// queue stays contiguous when the wallet learns of a block above the tip through a path other
/// than [`update_chain_tip`]. A wallet with no known chain tip is left unchanged.
pub(crate) fn extend_chain_tip_to<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    height: BlockHeight,
) -> Result<(), SqliteClientError> {
    if let Some(chain_tip) = chain_tip_height(conn)?
        && chain_tip < height
    {
        update_chain_tip(conn, params, height)?;
    }
    Ok(())
}

pub(crate) fn update_chain_tip<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    new_tip: BlockHeight,
) -> Result<(), SqliteClientError> {
    // If the caller provided a chain tip that is before Sapling activation, do nothing.
    let sapling_activation = match params.activation_height(NetworkUpgrade::Sapling) {
        Some(h) if h <= new_tip => h,
        _ => return Ok(()),
    };

    // Read the previous max scanned height from the blocks table
    let max_scanned = block_height_extrema(conn)?.map(|range| *range.end());

    // Read the wallet birthday (if known).
    let wallet_birthday = wallet_birthday(conn)?;

    // If the chain tip is below the prior max scanned height, then the caller has caught
    // the chain in the middle of a reorg. Do nothing; the caller will continue using the
    // old scan ranges and either:
    // - encounter an error trying to fetch the blocks (and thus trigger the same handling
    //   logic as if this happened with the old linear scanning code); or
    // - encounter a discontinuity error in `scan_cached_blocks`, at which point they will
    //   call `WalletDb::truncate_to_height` as part of their reorg handling which will
    //   resolve the problem.
    //
    // We don't check the shard height, as normal usage would have the caller update the
    // shard state prior to this call, so it is possible and expected to be in a situation
    // where we should update the tip-related scan ranges but not the shard-related ones.
    match max_scanned {
        Some(h) if new_tip < h => return Ok(()),
        _ => (),
    };

    // `ScanRange` uses an exclusive upper bound.
    let chain_end = new_tip + 1;

    // Read the maximum height from each of the shards tables. The minimum across the pools gives
    // the start of a height range that covers the last incomplete shard of every pool, so that
    // none is left behind. The Ironwood pool is included: post-NU6.3 it is sparse, so its last
    // shard can end well below the Sapling and Orchard tips.
    let sapling_shard_tip = tip_shard_end_height(conn, ShieldedPool::Sapling)?;
    #[cfg(feature = "orchard")]
    let orchard_shard_tip = tip_shard_end_height(conn, ShieldedPool::Orchard)?;
    #[cfg(feature = "orchard")]
    let ironwood_shard_tip = tip_shard_end_height(conn, ShieldedPool::Ironwood)?;

    #[cfg(feature = "orchard")]
    let min_shard_tip = [sapling_shard_tip, orchard_shard_tip, ironwood_shard_tip]
        .into_iter()
        .flatten()
        .min();
    #[cfg(not(feature = "orchard"))]
    let min_shard_tip = sapling_shard_tip;

    // Create a scanning range for the fragment of the last shard leading up to new tip.
    // We set a lower bound at the wallet birthday (if known), because account creation
    // requires specifying a tree frontier that ensures we don't need tree information
    // prior to the birthday.
    let tip_shard_entry = min_shard_tip.filter(|h| h < &chain_end).map(|h| {
        let min_to_scan = wallet_birthday.filter(|b| b > &h).unwrap_or(h);
        ScanRange::from_parts(min_to_scan..chain_end, ScanPriority::ChainTip)
    });

    // Create scan ranges to either validate potentially invalid blocks at the wallet's
    // view of the chain tip, or connect the prior tip to the new tip.
    let tip_entry = max_scanned.map_or_else(
        || {
            // No blocks have been scanned, so we need to anchor the start of the new scan
            // range to something else.
            wallet_birthday.map_or_else(
                // We don't have a wallet birthday, which means we have no accounts yet.
                // We can therefore ignore all blocks up to the chain tip.
                || ScanRange::from_parts(sapling_activation..chain_end, ScanPriority::Ignored),
                // We have a wallet birthday, so mark all blocks between that and the
                // chain tip as `Historic` (performing wallet recovery).
                |wallet_birthday| {
                    ScanRange::from_parts(wallet_birthday..chain_end, ScanPriority::Historic)
                },
            )
        },
        |max_scanned| {
            // The scan range starts at the block after the max scanned height. Since
            // `scan_cached_blocks` retrieves the metadata for the block being connected to
            // (if it exists), the connectivity of the scan range to the max scanned block
            // will always be checked if relevant.
            let min_unscanned = max_scanned + 1;

            // If we don't have shard metadata, this means we're doing linear scanning, so
            // create a scan range from the prior tip to the current tip with `Historic`
            // priority.
            if tip_shard_entry.is_none() {
                ScanRange::from_parts(min_unscanned..chain_end, ScanPriority::Historic)
            } else {
                // Determine the height to which we expect new blocks retrieved from the
                // block source to be stable and not subject to being reorg'ed.
                let stable_height = pruning_floor(new_tip);

                // If the wallet's max scanned height is above the stable height,
                // prioritize the range between it and the new tip as `ChainTip`.
                if max_scanned > stable_height {
                    // We are in the steady-state case, where a wallet is close to the
                    // chain tip and just needs to catch up.
                    //
                    // This overlaps the `tip_shard_entry` range and so will be coalesced
                    // with it.
                    ScanRange::from_parts(min_unscanned..chain_end, ScanPriority::ChainTip)
                } else {
                    // In this case, the max scanned height is considered stable relative
                    // to the chain tip. However, it may be stable or unstable relative to
                    // the prior chain tip, which we could determine by looking up the
                    // prior chain tip height from the scan queue. For simplicity we merge
                    // these two cases together, and proceed as though the max scanned
                    // block is unstable relative to the prior chain tip.
                    //
                    // To confirm its stability, prioritize the `VERIFY_LOOKAHEAD` blocks
                    // above the max scanned height as `Verify`:
                    //
                    // - We use `Verify` to ensure that a connectivity check is performed,
                    //   along with any required rewinds, before any `ChainTip` ranges
                    //   (from this or any prior `update_chain_tip` call) are scanned.
                    //
                    // - We prioritize `VERIFY_LOOKAHEAD` blocks because this is expected
                    //   to be 12.5 minutes, within which it is reasonable for a user to
                    //   have potentially received a transaction (if they opened their
                    //   wallet to provide an address to someone else, or spent their own
                    //   funds creating a change output), without necessarily having left
                    //   their wallet open long enough for the transaction to be mined and
                    //   the corresponding block to be scanned.
                    //
                    // - We limit the range to at most the stable region, to prevent any
                    //   `Verify` ranges from being susceptible to reorgs, and potentially
                    //   interfering with subsequent `Verify` ranges defined by future
                    //   calls to `update_chain_tip`. Any gap between `stable_height` and
                    //   `shard_start_height` will be filled by the scan range merging
                    //   logic with a `Historic` range.
                    //
                    // If `max_scanned == stable_height` then this is a zero-length range.
                    // In this case, any non-empty `(stable_height+1)..shard_start_height`
                    // will be marked `Historic`, minimising the prioritised blocks at the
                    // chain tip and allowing for other ranges (for example, `FoundNote`)
                    // to take priority.
                    ScanRange::from_parts(
                        min_unscanned..min(stable_height + 1, min_unscanned + VERIFY_LOOKAHEAD),
                        ScanPriority::Verify,
                    )
                }
            }
        },
    );
    if let Some(entry) = &tip_shard_entry {
        debug!("{} will update latest shard", entry);
    }
    debug!("{} will connect prior scanned state to new tip", tip_entry);

    let query_range = match tip_shard_entry.as_ref() {
        Some(se) => Range {
            start: min(se.block_range().start, tip_entry.block_range().start),
            end: max(se.block_range().end, tip_entry.block_range().end),
        },
        None => tip_entry.block_range().clone(),
    };

    // persist the updated scan queue entries
    replace_queue_entries::<SqliteClientError>(
        conn,
        &query_range,
        tip_shard_entry.into_iter().chain(Some(tip_entry)),
        false,
    )?;

    // Nothing is spendable until the pruning window is scanned through the policy anchor, so
    // schedule the window ahead of the rest of the unscanned range.
    mark_anchor_priority_window(conn)?;

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{cmp::min, iter, num::NonZeroU8, ops::Range};

    use incrementalmerkletree::{Hashable, Position, frontier::Frontier};

    use rusqlite::named_params;
    use sapling::Nullifier;
    use secrecy::{Secret, SecretVec};
    use tempfile::NamedTempFile;
    use zcash_client_backend::data_api::{
        Account as _, AccountBirthday, AccountPurpose, Ratio, WalletRead, WalletWrite,
        chain::{ChainState, CommitmentTreeRoot},
        scanning::{ScanPriority, ScanRange, spanning_tree::testing::scan_range},
        testing::{
            AddressType, FakeCompactOutput, InitialChainState, TestBuilder, TestState,
            pool::ShieldedPoolTester, sapling::SaplingPoolTester,
        },
        wallet::ConfirmationsPolicy,
    };
    use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{
        consensus::{BlockHeight, Network, NetworkUpgrade, Parameters},
        local_consensus::LocalNetwork,
        value::Zatoshis,
    };

    use crate::{
        AccountUuid, PRUNING_DEPTH, VERIFY_LOOKAHEAD, WalletDb,
        error::SqliteClientError,
        testing::{
            BlockCache,
            db::{TestDb, TestDbFactory, test_clock, test_rng},
        },
        wallet::{
            init::WalletMigrator,
            scanning::{
                insert_queue_entries, mark_stabilized_notes, priority_code, pruning_floor,
                replace_queue_entries, suggest_scan_ranges,
            },
        },
    };

    /// `extend_range` for the Ironwood pool must query the `ironwood_tree_shards` table (rather
    /// than the Orchard tree), extending the scan range to cover the subtrees containing the
    /// discovered notes.
    #[cfg(feature = "orchard")]
    #[test]
    fn extend_range_uses_ironwood_tree_shards() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE ironwood_tree_shards (
                shard_index INTEGER PRIMARY KEY,
                subtree_end_height INTEGER
            );
            INSERT INTO ironwood_tree_shards (shard_index, subtree_end_height)
            VALUES (0, 100), (1, 200);",
        )
        .unwrap();

        let tx = conn.transaction().unwrap();
        let range = BlockHeight::from_u32(50)..BlockHeight::from_u32(60);
        let required = BTreeSet::from([1u64]);

        let extended = super::extend_range(
            &tx,
            &range,
            required,
            ShieldedPool::Ironwood,
            Some(BlockHeight::from_u32(10)),
            Some(BlockHeight::from_u32(5)),
        )
        .unwrap();

        // Subtree 1 spans from the end of subtree 0 (height 100) to its own end (height 200), so
        // the scan range is extended to cover [50, 201).
        assert_eq!(
            extended,
            Some(BlockHeight::from_u32(50)..BlockHeight::from_u32(201))
        );
    }

    use ScanPriority::*;
    #[cfg(feature = "orchard")]
    use {
        incrementalmerkletree::Level,
        orchard::tree::MerkleHashOrchard,
        rusqlite::Connection,
        std::{collections::BTreeSet, convert::Infallible},
        zcash_client_backend::{
            data_api::{
                WalletCommitmentTrees, testing::orchard::OrchardPoolTester,
                wallet::input_selection::GreedyInputSelector,
            },
            fees::{DustOutputPolicy, StandardFeeRule, standard},
            wallet::OvkPolicy,
        },
        zcash_protocol::{ShieldedPool, memo::Memo},
    };

    #[test]
    fn sapling_scan_complete() {
        scan_complete::<SaplingPoolTester>();
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn orchard_scan_complete() {
        scan_complete::<OrchardPoolTester>();
    }

    fn scan_complete<T: ShieldedPoolTester>() {
        // We'll start inserting leaf notes 5 notes after the end of the third subtree, with a gap
        // of 10 blocks. After `scan_cached_blocks`, the scan queue should have a requested scan
        // range of 300..310 with `FoundNote` priority, 310..320 with `Scanned` priority.
        // We set both Sapling and Orchard to the same initial tree size for simplicity.
        let prior_block_hash = BlockHash([0; 32]);
        let initial_sapling_tree_size: u32 = (0x1 << 16) * 3 + 5;
        let initial_orchard_tree_size: u32 = (0x1 << 16) * 3 + 5;
        let initial_height_offset = 310;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|rng, network| {
                let sapling_activation_height =
                    network.activation_height(NetworkUpgrade::Sapling).unwrap();
                // Construct a fake chain state for the end of block 300
                let (prior_sapling_roots, sapling_initial_tree) =
                    Frontier::random_with_prior_subtree_roots(
                        rng,
                        initial_sapling_tree_size.into(),
                        NonZeroU8::new(16).unwrap(),
                    );
                let prior_sapling_roots = prior_sapling_roots
                    .into_iter()
                    .zip(1u32..)
                    .map(|(root, i)| {
                        CommitmentTreeRoot::from_parts(sapling_activation_height + (100 * i), root)
                    })
                    .collect::<Vec<_>>();

                #[cfg(feature = "orchard")]
                let (prior_orchard_roots, orchard_initial_tree) =
                    Frontier::random_with_prior_subtree_roots(
                        rng,
                        initial_orchard_tree_size.into(),
                        NonZeroU8::new(16).unwrap(),
                    );
                #[cfg(feature = "orchard")]
                let prior_orchard_roots = prior_orchard_roots
                    .into_iter()
                    .zip(1u32..)
                    .map(|(root, i)| {
                        CommitmentTreeRoot::from_parts(sapling_activation_height + (100 * i), root)
                    })
                    .collect::<Vec<_>>();

                // No Ironwood notes are involved in this test, so its chain state carries an
                // empty Ironwood tree.

                #[cfg(feature = "orchard")]
                let ironwood_initial_tree = Frontier::empty();

                InitialChainState {
                    chain_state: ChainState::new(
                        sapling_activation_height + initial_height_offset - 1,
                        prior_block_hash,
                        sapling_initial_tree,
                        #[cfg(feature = "orchard")]
                        orchard_initial_tree,
                        #[cfg(feature = "orchard")]
                        ironwood_initial_tree,
                    ),
                    prior_sapling_roots,
                    #[cfg(feature = "orchard")]
                    prior_orchard_roots,
                }
            })
            .with_account_from_sapling_activation(BlockHash([3; 32]))
            .build();

        let sapling_activation_height = st.sapling_activation_height();

        let dfvk = T::test_account_fvk(&st);
        let value = Zatoshis::const_from_u64(50000);
        let initial_height = sapling_activation_height + initial_height_offset;
        st.generate_block_at(
            initial_height,
            prior_block_hash,
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                value,
            )],
            initial_sapling_tree_size,
            initial_orchard_tree_size,
            0,
            false,
        );

        for _ in 1..=10 {
            st.generate_next_block(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10000),
            );
        }

        st.scan_cached_blocks(initial_height, 10);

        // Verify the that adjacent range needed to make the note spendable has been prioritized.
        let sap_active = u32::from(sapling_activation_height);
        assert_matches!(
            suggest_scan_ranges(st.wallet().conn(), Historic),
            Ok(scan_ranges) if scan_ranges == vec![
                scan_range((sap_active + 300)..(sap_active + 310), FoundNote)
            ]
        );

        // Check that the scanned range has been properly persisted.
        assert_matches!(
            suggest_scan_ranges(st.wallet().conn(), Scanned),
            Ok(scan_ranges) if scan_ranges == vec![
                scan_range((sap_active + 300)..(sap_active + 310), FoundNote),
                scan_range((sap_active + 310)..(sap_active + 320), Scanned)
            ]
        );

        // Simulate the wallet going offline for a bit, update the chain tip to 20 blocks in the
        // future.
        assert_matches!(
            st.wallet_mut()
                .update_chain_tip(sapling_activation_height + 340),
            Ok(())
        );

        // Check the scan range again. Every unscanned range we've been offline for lies within the
        // pruning window, so it has `Anchor` priority.
        assert_matches!(
            suggest_scan_ranges(st.wallet().conn(), Historic),
            Ok(scan_ranges) if scan_ranges == vec![
                scan_range((sap_active + 320)..(sap_active + 341), Anchor),
                scan_range((sap_active + 300)..(sap_active + 310), Anchor)
            ]
        );

        // Now simulate a jump ahead more than 100 blocks.
        assert_matches!(
            st.wallet_mut()
                .update_chain_tip(sapling_activation_height + 450),
            Ok(())
        );

        // Check the scan range again, we should see a `Verify` range for the previous wallet
        // tip, then the new pruning window with `Anchor` priority. The ranges given `Anchor`
        // for the previous window keep that priority, and the remaining range is `ChainTip`.
        assert_matches!(
            suggest_scan_ranges(st.wallet().conn(), Historic),
            Ok(scan_ranges) if scan_ranges == vec![
                scan_range((sap_active + 320)..(sap_active + 330), Verify),
                scan_range((sap_active + 351)..(sap_active + 451), Anchor),
                scan_range((sap_active + 330)..(sap_active + 341), Anchor),
                scan_range((sap_active + 300)..(sap_active + 310), Anchor),
                scan_range((sap_active + 341)..(sap_active + 351), ChainTip)
            ]
        );

        // The wallet summary should be requesting the second-to-last root, as the last
        // shard is incomplete.
        assert_eq!(
            st.wallet()
                .get_wallet_summary(ConfirmationsPolicy::MIN)
                .unwrap()
                .map(|s| T::next_subtree_index(&s)),
            Some(2),
        );
    }

    /// Creates wallet and chain state such that:
    /// * Shielded chain history begins at NU5 activation
    /// * Both the Sapling and the Orchard note commitment trees have the following structure:
    /// * The initial 2^16 shard of the note commitment tree covers `initial_shard_blocks` blocks.
    ///   If `insert_prior_roots` is set, the root of the initial shard is inserted into each note
    ///   commitment tree. This can be used to simulate the circumstance where note commitment tree
    ///   roots have been inserted prior to scanning.
    /// * The wallet birthday is located `birthday_offset` blocks into the second shard.
    /// * The note commitment tree contains 2^16+1235 notes at the end of the block prior to the
    ///   wallet birthday.
    pub(crate) fn test_with_nu5_birthday_offset<T: ShieldedPoolTester>(
        initial_shard_blocks: u32,
        birthday_offset: u32,
        prior_block_hash: BlockHash,
        insert_prior_roots: bool,
    ) -> (
        TestState<BlockCache, TestDb, LocalNetwork>,
        T::Fvk,
        AccountBirthday,
        u32,
    ) {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|rng, network| {
                // We set the Sapling and Orchard frontiers at the birthday height to be
                // 1234 notes into the second shard.
                let frontier_position = Position::from((0x1 << 16) + 1234);
                let initial_shard_end =
                    network.activation_height(NetworkUpgrade::Nu5).unwrap() + initial_shard_blocks;
                let birthday_height = initial_shard_end + birthday_offset;

                // Construct a fake chain state for the end of the block with the given
                // birthday_offset from the end of the last shard.
                let (prior_sapling_roots, sapling_initial_tree) =
                    Frontier::random_with_prior_subtree_roots(
                        rng,
                        (frontier_position + 1).into(),
                        NonZeroU8::new(16).unwrap(),
                    );
                #[cfg(feature = "orchard")]
                let (prior_orchard_roots, orchard_initial_tree) =
                    Frontier::random_with_prior_subtree_roots(
                        rng,
                        (frontier_position + 1).into(),
                        NonZeroU8::new(16).unwrap(),
                    );

                // No Ironwood notes are involved in this test, so its chain state carries an
                // empty Ironwood tree.

                #[cfg(feature = "orchard")]
                let ironwood_initial_tree = Frontier::empty();

                InitialChainState {
                    chain_state: ChainState::new(
                        birthday_height,
                        prior_block_hash,
                        sapling_initial_tree,
                        #[cfg(feature = "orchard")]
                        orchard_initial_tree,
                        #[cfg(feature = "orchard")]
                        ironwood_initial_tree,
                    ),
                    prior_sapling_roots: if insert_prior_roots {
                        prior_sapling_roots
                            .into_iter()
                            .map(|root| CommitmentTreeRoot::from_parts(initial_shard_end, root))
                            .collect()
                    } else {
                        vec![]
                    },
                    #[cfg(feature = "orchard")]
                    prior_orchard_roots: if insert_prior_roots {
                        prior_orchard_roots
                            .into_iter()
                            .map(|root| CommitmentTreeRoot::from_parts(initial_shard_end, root))
                            .collect()
                    } else {
                        vec![]
                    },
                }
            })
            .with_account_having_current_birthday()
            .build();

        let birthday = st.test_account().unwrap().birthday().clone();
        let dfvk = T::test_account_fvk(&st);
        let sap_active = st.sapling_activation_height();

        (st, dfvk, birthday, sap_active.into())
    }

    #[test]
    fn sapling_create_account_creates_ignored_range() {
        create_account_creates_ignored_range::<SaplingPoolTester>();
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn orchard_create_account_creates_ignored_range() {
        create_account_creates_ignored_range::<OrchardPoolTester>();
    }

    fn create_account_creates_ignored_range<T: ShieldedPoolTester>() {
        // Use a non-zero birthday offset because Sapling and NU5 are activated at the same height.
        let (st, _, birthday, sap_active) =
            test_with_nu5_birthday_offset::<T>(50, 26, BlockHash([0; 32]), true);
        let birthday_height = birthday.height().into();

        let expected = vec![
            // The range up to the wallet's birthday height is ignored.
            scan_range(sap_active..birthday_height, Ignored),
        ];
        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn update_chain_tip_before_create_account() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .build();
        let sap_active = st.sapling_activation_height();

        // Update the chain tip.
        let new_tip = sap_active + 1000;
        st.wallet_mut().update_chain_tip(new_tip).unwrap();
        let chain_end = u32::from(new_tip + 1);

        let expected = vec![
            // The range up to the chain end is ignored.
            scan_range(sap_active.into()..chain_end, Ignored),
        ];
        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);

        // Now add an account.
        let wallet_birthday = sap_active + 500;
        st.wallet_mut()
            .create_account(
                "",
                &SecretVec::new(vec![0; 32]),
                &AccountBirthday::from_parts(
                    ChainState::empty(wallet_birthday - 1, BlockHash([0; 32])),
                    None,
                ),
                None,
            )
            .unwrap();

        // After `create_account` the scan_queue is rewritten to mark the post-birthday
        // range as `Historic`, and the chain-tip pruning window is then given
        // `Anchor` priority so that a usable spend anchor can be (re-)established as
        // soon as those blocks are scanned.
        let pruning_window_start = u32::from(pruning_floor(new_tip)) + 1;
        let expected = vec![
            // The chain-tip pruning window has Anchor priority.
            scan_range(pruning_window_start..chain_end, Anchor),
            // Between the birthday and the pruning window, the original Historic
            // priority remains.
            scan_range(wallet_birthday.into()..pruning_window_start, Historic),
            // The range up to the wallet's birthday height is ignored.
            scan_range(sap_active.into()..wallet_birthday.into(), Ignored),
        ];
        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn sapling_update_chain_tip_with_no_subtree_roots() {
        update_chain_tip_with_no_subtree_roots::<SaplingPoolTester>();
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn orchard_update_chain_tip_with_no_subtree_roots() {
        update_chain_tip_with_no_subtree_roots::<OrchardPoolTester>();
    }

    fn update_chain_tip_with_no_subtree_roots<T: ShieldedPoolTester>() {
        // Use a non-zero birthday offset because Sapling and NU5 are activated at the same height.
        let (mut st, _, birthday, sap_active) =
            test_with_nu5_birthday_offset::<T>(50, 26, BlockHash([0; 32]), false);

        // Set up the following situation:
        //
        //   prior_tip      new_tip
        //       |<--- 500 --->|
        // wallet_birthday
        let prior_tip = birthday.height();
        let wallet_birthday = birthday.height().into();

        // Update the chain tip.
        let new_tip = prior_tip + 500;
        st.wallet_mut().update_chain_tip(new_tip).unwrap();
        let chain_end = u32::from(new_tip + 1);
        let window_start = chain_end - PRUNING_DEPTH;

        // Verify that the suggested scan ranges match what is expected.
        let expected = vec![
            // The chain-tip pruning window is scanned first.
            scan_range(window_start..chain_end, Anchor),
            // The rest of the range from the wallet's birthday is marked for recovery. Because
            // we don't yet have any chain state, it is marked with `Historic` priority rather
            // than `ChainTip`.
            scan_range(wallet_birthday..window_start, Historic),
            // The range below the wallet's birthday height is ignored.
            scan_range(sap_active..wallet_birthday, Ignored),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn sapling_update_chain_tip_when_never_scanned() {
        update_chain_tip_when_never_scanned::<SaplingPoolTester>();
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn orchard_update_chain_tip_when_never_scanned() {
        update_chain_tip_when_never_scanned::<OrchardPoolTester>();
    }

    fn update_chain_tip_when_never_scanned<T: ShieldedPoolTester>() {
        // Use a non-zero birthday offset because Sapling and NU5 are activated at the same height.
        let (mut st, _, birthday, sap_active) =
            test_with_nu5_birthday_offset::<T>(76, 1000, BlockHash([0; 32]), true);

        // Set up the following situation:
        //
        // last_shard_start      prior_tip      new_tip
        //        |<----- 1000 ----->|<--- 500 --->|
        //                    wallet_birthday
        let prior_tip_height = birthday.height();

        // Update the chain tip.
        let tip_height = prior_tip_height + 500;
        st.wallet_mut().update_chain_tip(tip_height).unwrap();
        let chain_end = u32::from(tip_height + 1);
        let window_start = chain_end - PRUNING_DEPTH;

        // Verify that the suggested scan ranges match what is expected.
        let expected = vec![
            // The chain-tip pruning window is scanned first.
            scan_range(window_start..chain_end, Anchor),
            // The rest of the last (incomplete) shard's range starting from the wallet birthday
            // is marked for catching up to the chain tip, to ensure that if any notes are
            // discovered after the wallet's birthday, they will be spendable.
            scan_range(birthday.height().into()..window_start, ChainTip),
            // The range below the birthday height is ignored.
            scan_range(sap_active..birthday.height().into(), Ignored),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
    }

    /// `update_chain_tip` rewrites the scan queue more than once. An error returned later in the
    /// same transaction must leave none of those rewrites in place.
    #[test]
    fn update_chain_tip_rolls_back_on_error() {
        let (mut st, _, birthday, _) =
            test_with_nu5_birthday_offset::<SaplingPoolTester>(76, 1000, BlockHash([0; 32]), true);
        let tip_height = birthday.height() + 500;

        let queue = |st: &TestState<BlockCache, TestDb, LocalNetwork>| {
            suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap()
        };
        let queue_before = queue(&st);

        let result: Result<(), SqliteClientError> =
            st.wallet_mut().db_mut().transactionally(|wdb| {
                wdb.update_chain_tip(tip_height)?;
                // Fail after the queue rewrites; all of them must roll back.
                Err(SqliteClientError::ChainHeightUnknown)
            });
        assert_matches!(result, Err(SqliteClientError::ChainHeightUnknown));
        assert_eq!(queue(&st), queue_before);

        // The same update, committed, does rewrite the queue.
        st.wallet_mut().update_chain_tip(tip_height).unwrap();
        assert!(
            queue(&st).iter().any(|range| range.priority() == Anchor),
            "a committed update must give the pruning window `Anchor` priority",
        );
    }

    #[test]
    fn sapling_update_chain_tip_unstable_max_scanned() {
        update_chain_tip_unstable_max_scanned::<SaplingPoolTester>();
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn orchard_update_chain_tip_unstable_max_scanned() {
        update_chain_tip_unstable_max_scanned::<OrchardPoolTester>();
    }

    fn update_chain_tip_unstable_max_scanned<T: ShieldedPoolTester>() {
        // Set up the following situation:
        //
        //                                                prior_tip           new_tip
        //        |<------- 10 ------->|<--- 500 --->|<- 40 ->|<-- 70 -->|<- 20 ->|
        // initial_shard_end    wallet_birthday  max_scanned     last_shard_start
        //
        let birthday_offset = 76;
        let birthday_prior_block_hash = BlockHash([0; 32]);
        // We set the Sapling and Orchard frontiers at the birthday block initial state to 1234
        // notes beyond the end of the first shard.
        let frontier_tree_size: u32 = (0x1 << 16) + 1234;
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|rng, network| {
                let birthday_height =
                    network.activation_height(NetworkUpgrade::Nu5).unwrap() + birthday_offset;

                // Construct a fake chain state for the end of the block with the given
                // birthday_offset from the Nu5 birthday.
                let (prior_sapling_roots, sapling_initial_tree) =
                    Frontier::random_with_prior_subtree_roots(
                        rng,
                        frontier_tree_size.into(),
                        NonZeroU8::new(16).unwrap(),
                    );
                // There will only be one prior root
                let prior_sapling_roots = prior_sapling_roots
                    .into_iter()
                    .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 10, root))
                    .collect::<Vec<_>>();

                #[cfg(feature = "orchard")]
                let (prior_orchard_roots, orchard_initial_tree) =
                    Frontier::random_with_prior_subtree_roots(
                        rng,
                        frontier_tree_size.into(),
                        NonZeroU8::new(16).unwrap(),
                    );
                // There will only be one prior root
                #[cfg(feature = "orchard")]
                let prior_orchard_roots = prior_orchard_roots
                    .into_iter()
                    .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 10, root))
                    .collect::<Vec<_>>();

                // No Ironwood notes are involved in this test, so its chain state carries an
                // empty Ironwood tree.

                #[cfg(feature = "orchard")]
                let ironwood_initial_tree = Frontier::empty();

                InitialChainState {
                    chain_state: ChainState::new(
                        birthday_height - 1,
                        birthday_prior_block_hash,
                        sapling_initial_tree,
                        #[cfg(feature = "orchard")]
                        orchard_initial_tree,
                        #[cfg(feature = "orchard")]
                        ironwood_initial_tree,
                    ),
                    prior_sapling_roots,
                    #[cfg(feature = "orchard")]
                    prior_orchard_roots,
                }
            })
            .with_account_having_current_birthday()
            .build();

        let account = st.test_account().cloned().unwrap();
        let dfvk = T::test_account_fvk(&st);
        let sap_active = st.sapling_activation_height();
        let max_scanned = account.birthday().height() + 500;

        // Set up prior chain state. This simulates us having imported a wallet
        // with a birthday 520 blocks below the chain tip.
        let prior_tip = max_scanned + 40;
        st.wallet_mut().update_chain_tip(prior_tip).unwrap();

        let pre_birthday_range = scan_range(
            sap_active.into()..account.birthday().height().into(),
            Ignored,
        );

        // The chain-tip pruning window as of `prior_tip`.
        let prior_window_start = u32::from(prior_tip + 1) - PRUNING_DEPTH;

        // Verify that the suggested scan ranges match what is expected.
        let expected = vec![
            scan_range(prior_window_start..(prior_tip + 1).into(), Anchor),
            scan_range(
                account.birthday().height().into()..prior_window_start,
                ChainTip,
            ),
            pre_birthday_range.clone(),
        ];
        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);

        // Simulate that in the blocks between the wallet birthday and the max_scanned height,
        // there are 10 Sapling notes and 10 Orchard notes created on the chain.
        st.generate_block_at(
            max_scanned,
            BlockHash([1u8; 32]),
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                // 1235 notes into the second shard
                Zatoshis::const_from_u64(10000),
            )],
            frontier_tree_size + 10,
            frontier_tree_size + 10,
            0,
            false,
        );
        st.scan_cached_blocks(max_scanned, 1);

        // Verify that the suggested scan ranges match what is expected.
        let expected = vec![
            scan_range((max_scanned + 1).into()..(prior_tip + 1).into(), Anchor),
            scan_range(prior_window_start..max_scanned.into(), Anchor),
            scan_range(
                account.birthday().height().into()..prior_window_start,
                ChainTip,
            ),
            scan_range(max_scanned.into()..(max_scanned + 1).into(), Scanned),
            pre_birthday_range.clone(),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);

        // Now simulate shutting down, and then restarting 90 blocks later, after a shard
        // has been completed. We have to update both trees, because otherwise we will pick the
        // lesser of the tip shard start heights as where we must scan from.
        let last_shard_start = prior_tip + 70;
        st.put_subtree_roots(
            1,
            &[CommitmentTreeRoot::from_parts(
                last_shard_start,
                // fake a hash, the value doesn't matter
                sapling::Node::empty_leaf(),
            )],
            #[cfg(feature = "orchard")]
            1,
            #[cfg(feature = "orchard")]
            &[CommitmentTreeRoot::from_parts(
                last_shard_start,
                // fake a hash, the value doesn't matter
                MerkleHashOrchard::empty_leaf(),
            )],
        )
        .unwrap();

        // Just inserting the subtree roots doesn't affect the scan ranges.
        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);

        let new_tip = last_shard_start + 20;
        st.wallet_mut().update_chain_tip(new_tip).unwrap();

        // Verify that the suggested scan ranges match what is expected
        let expected = vec![
            // The max scanned block's connectivity is verified by scanning the next 10 blocks.
            scan_range(
                (max_scanned + 1).into()..(max_scanned + 1 + VERIFY_LOOKAHEAD).into(),
                Verify,
            ),
            // The new chain-tip pruning window, which covers the last shard and the gap between
            // the prior tip and it, is scanned first. It joins the part of the prior window above
            // the verification blocks.
            scan_range(
                (max_scanned + 1 + VERIFY_LOOKAHEAD).into()..u32::from(new_tip + 1),
                Anchor,
            ),
            // The part of the prior window below the max scanned block keeps its priority.
            scan_range(prior_window_start..max_scanned.into(), Anchor),
            // The remainder of the second-to-last shard's range is still in the queue.
            scan_range(
                account.birthday().height().into()..prior_window_start,
                ChainTip,
            ),
            // The max scanned block itself is left as-is.
            scan_range(max_scanned.into()..(max_scanned + 1).into(), Scanned),
            // The range below the second-to-last shard is ignored.
            pre_birthday_range,
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn sapling_update_chain_tip_stable_max_scanned() {
        update_chain_tip_stable_max_scanned::<SaplingPoolTester>();
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn orchard_update_chain_tip_stable_max_scanned() {
        update_chain_tip_stable_max_scanned::<OrchardPoolTester>();
    }

    fn update_chain_tip_stable_max_scanned<T: ShieldedPoolTester>() {
        // Set up the following situation:
        //
        //                            prior_tip           new_tip
        //        |<--- 500 --->|<- 20 ->|<-- 50 -->|<- 20 ->|
        // wallet_birthday  max_scanned     last_shard_start
        //
        let birthday_offset = 76;
        let birthday_prior_block_hash = BlockHash([0; 32]);
        // We set the Sapling and Orchard frontiers at the birthday block initial state to 1234
        // notes beyond the end of the first shard.
        let frontier_tree_size: u32 = (0x1 << 16) + 1234;
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|rng, network| {
                let birthday_height =
                    network.activation_height(NetworkUpgrade::Nu5).unwrap() + birthday_offset;

                // Construct a fake chain state for the end of the block with the given
                // birthday_offset from the Nu5 birthday.
                let (prior_sapling_roots, sapling_initial_tree) =
                    Frontier::random_with_prior_subtree_roots(
                        rng,
                        frontier_tree_size.into(),
                        NonZeroU8::new(16).unwrap(),
                    );
                // There will only be one prior root
                let prior_sapling_roots = prior_sapling_roots
                    .into_iter()
                    .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 10, root))
                    .collect::<Vec<_>>();

                #[cfg(feature = "orchard")]
                let (prior_orchard_roots, orchard_initial_tree) =
                    Frontier::random_with_prior_subtree_roots(
                        rng,
                        frontier_tree_size.into(),
                        NonZeroU8::new(16).unwrap(),
                    );
                // There will only be one prior root
                #[cfg(feature = "orchard")]
                let prior_orchard_roots = prior_orchard_roots
                    .into_iter()
                    .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 10, root))
                    .collect::<Vec<_>>();

                // No Ironwood notes are involved in this test, so its chain state carries an
                // empty Ironwood tree.

                #[cfg(feature = "orchard")]
                let ironwood_initial_tree = Frontier::empty();

                InitialChainState {
                    chain_state: ChainState::new(
                        birthday_height - 1,
                        birthday_prior_block_hash,
                        sapling_initial_tree,
                        #[cfg(feature = "orchard")]
                        orchard_initial_tree,
                        #[cfg(feature = "orchard")]
                        ironwood_initial_tree,
                    ),
                    prior_sapling_roots,
                    #[cfg(feature = "orchard")]
                    prior_orchard_roots,
                }
            })
            .with_account_having_current_birthday()
            .build();

        let account = st.test_account().cloned().unwrap();
        let dfvk = T::test_account_fvk(&st);
        let birthday = account.birthday();
        let sap_active = st.sapling_activation_height();

        // If none of the wallet's accounts have a recover-until height, then there
        // is no recovery phase for the wallet, and therefore the denominator in the
        // resulting ratio (the number of notes in the recovery range) is zero.
        let no_recovery = Some(Ratio::new(0, 0));

        // We have scan ranges and a subtree, but have scanned no blocks. Given the number of
        // blocks scanned in the previous subtree, we estimate the number of notes in the current
        // subtree
        let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN);
        assert_eq!(
            summary.as_ref().and_then(|s| s.progress().recovery()),
            no_recovery,
        );
        assert_matches!(
            summary.map(|s| s.progress().scan()),
            Some(ratio) if *ratio.numerator() == 0
        );

        // Set up prior chain state. This simulates us having imported a wallet
        // with a birthday 520 blocks below the chain tip.
        let max_scanned = birthday.height() + 500;
        let prior_tip = max_scanned + 20;
        st.wallet_mut().update_chain_tip(prior_tip).unwrap();

        // The chain-tip pruning window as of `prior_tip`.
        let prior_window_start = u32::from(prior_tip + 1) - PRUNING_DEPTH;

        // Verify that the suggested scan ranges match what is expected.
        let expected = vec![
            scan_range(prior_window_start..(prior_tip + 1).into(), Anchor),
            scan_range(birthday.height().into()..prior_window_start, ChainTip),
            scan_range(sap_active.into()..birthday.height().into(), Ignored),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);

        // Simulate that in the blocks between the wallet birthday and the max_scanned height,
        // there are 10 Sapling notes and 10 Orchard notes created on the chain.
        st.generate_block_at(
            max_scanned,
            BlockHash([1; 32]),
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10000),
            )],
            frontier_tree_size + 10,
            frontier_tree_size + 10,
            0,
            false,
        );
        st.scan_cached_blocks(max_scanned, 1);

        // We have scanned a block, so we now have a starting tree position, 500 blocks above the
        // wallet birthday but before the end of the shard.
        let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN);
        assert_eq!(summary.as_ref().map(|s| T::next_subtree_index(s)), Some(0));

        assert_eq!(
            summary.as_ref().and_then(|s| s.progress().recovery()),
            no_recovery
        );

        // Progress denominator depends on which pools are enabled (which changes the
        // initial tree states), and is extrapolated from the scanned range.
        let expected_denom = 10
            + ((1234 + 10) * (prior_tip - max_scanned)) / (max_scanned - (birthday.height() - 10));
        #[cfg(feature = "orchard")]
        let expected_denom = expected_denom * 2;
        let expected_denom = expected_denom + 1;
        assert_eq!(
            summary.map(|s| s.progress().scan()),
            Some(Ratio::new(1, u64::from(expected_denom)))
        );

        // Now simulate shutting down, and then restarting 70 blocks later, after the
        // shard containing our birthday has been completed in one pool.
        let last_shard_start = prior_tip + 50;
        T::put_subtree_roots(
            &mut st,
            1,
            &[CommitmentTreeRoot::from_parts(
                last_shard_start,
                // fake a hash, the value doesn't matter
                T::empty_tree_leaf(),
            )],
        )
        .unwrap();

        {
            let mut shard_stmt = st
                .wallet_mut()
                .db_mut()
                .conn
                .prepare("SELECT shard_index, subtree_end_height FROM sapling_tree_shards")
                .unwrap();
            assert_eq!(
                (shard_stmt
                    .query_and_then::<_, rusqlite::Error, _, _>([], |row| {
                        Ok((row.get::<_, u32>(0)?, row.get::<_, Option<u32>>(1)?))
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>())
                .unwrap()
                .len(),
                2,
            );
        }

        {
            let mut shard_stmt = st
                .wallet_mut()
                .db_mut()
                .conn
                .prepare("SELECT shard_index, subtree_end_height FROM orchard_tree_shards")
                .unwrap();
            #[cfg(not(feature = "orchard"))]
            let expected_shards = 0;
            #[cfg(feature = "orchard")]
            let expected_shards = 2;
            assert_eq!(
                (shard_stmt
                    .query_and_then::<_, rusqlite::Error, _, _>([], |row| {
                        Ok((row.get::<_, u32>(0)?, row.get::<_, Option<u32>>(1)?))
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>())
                .unwrap()
                .len(),
                expected_shards,
            );
        }

        let new_tip = last_shard_start + 20;
        st.wallet_mut().update_chain_tip(new_tip).unwrap();
        let chain_end = u32::from(new_tip + 1);

        // Verify that the suggested scan ranges match what is expected.
        let expected = vec![
            // The blocks after the max scanned block up to the chain tip lie within the
            // chain-tip pruning window, and are scanned first.
            scan_range((max_scanned + 1).into()..chain_end, Anchor),
            // The new window and the prior one both extend below the max scanned block.
            scan_range(prior_window_start..max_scanned.into(), Anchor),
            // The remainder of the second-to-last shard's range is still in the queue.
            scan_range(birthday.height().into()..prior_window_start, ChainTip),
            // The max scanned block itself is left as-is.
            scan_range(max_scanned.into()..(max_scanned + 1).into(), Scanned),
            // The range below the second-to-last shard is ignored.
            scan_range(sap_active.into()..birthday.height().into(), Ignored),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);

        // We've crossed a subtree boundary, but only in one pool.
        let expected_denom = (1 << 16) * 2
            + ((1 << 16) * (new_tip - last_shard_start))
                / (last_shard_start - (birthday.height() - 10))
            - frontier_tree_size;
        #[cfg(feature = "orchard")]
        let expected_denom = expected_denom
            + (10
                + ((1234 + 10) * (new_tip - max_scanned))
                    / (max_scanned - (birthday.height() - 10)));
        let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN);
        assert_eq!(
            summary.map(|s| s.progress().scan()),
            Some(Ratio::new(1, u64::from(expected_denom)))
        );
    }

    #[test]
    fn replace_queue_entries_merges_previous_range() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let ranges = vec![
            scan_range(150..200, ChainTip),
            scan_range(100..150, Scanned),
            scan_range(0..100, Ignored),
        ];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, ranges);

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            replace_queue_entries::<SqliteClientError>(
                &tx,
                &(BlockHeight::from(150)..BlockHeight::from(160)),
                vec![scan_range(150..160, Scanned)].into_iter(),
                false,
            )
            .unwrap();
            tx.commit().unwrap();
        }

        let expected = vec![
            scan_range(160..200, ChainTip),
            scan_range(100..160, Scanned),
            scan_range(0..100, Ignored),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn replace_queue_entries_merges_subsequent_range() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let ranges = vec![
            scan_range(150..200, ChainTip),
            scan_range(100..150, Scanned),
            scan_range(0..100, Ignored),
        ];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, ranges);

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            replace_queue_entries::<SqliteClientError>(
                &tx,
                &(BlockHeight::from(90)..BlockHeight::from(100)),
                vec![scan_range(90..100, Scanned)].into_iter(),
                false,
            )
            .unwrap();
            tx.commit().unwrap();
        }

        let expected = vec![
            scan_range(150..200, ChainTip),
            scan_range(90..150, Scanned),
            scan_range(0..90, Ignored),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
    }

    /// `queue_rescan` overrides the `Scanned` and `Ignored` bookkeeping entries covering its
    /// range, and leaves entries of higher priority than `Historic` untouched.
    #[test]
    fn queue_rescan_overrides_scanned_and_ignored_ranges() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let ranges = [
            scan_range(200..250, ChainTip),
            scan_range(100..200, Scanned),
            scan_range(0..100, Ignored),
        ];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }

        st.wallet_mut()
            .queue_rescan(BlockHeight::from(50)..BlockHeight::from(220))
            .unwrap();

        let expected = vec![
            // `ChainTip` dominates `Historic`, so the requested range is clipped here.
            scan_range(200..250, ChainTip),
            // Both the `Scanned` and the `Ignored` portions of the requested range are now
            // queued for scanning, and coalesce into a single entry.
            scan_range(50..200, Historic),
            scan_range(0..50, Ignored),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
    }

    /// Records the heights at which the first Sapling shards complete.
    fn put_sapling_shard_ends(conn: &mut rusqlite::Connection, ends: &[u32]) {
        for (index, end) in ends.iter().enumerate() {
            conn.execute(
                "INSERT INTO sapling_tree_shards (shard_index, subtree_end_height)
                 VALUES (:shard_index, :end)",
                named_params![":shard_index": index as u64, ":end": end],
            )
            .unwrap();
        }
    }

    /// `queue_recovery` raises the lower-priority entries of the shards that hold the given
    /// blocks, and leaves `Scanned` entries and entries of higher priority untouched.
    #[test]
    fn queue_recovery_raises_unscanned_shard_ranges_below_chain_tip_priority() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        // The heights of this test are offsets from the activation of Sapling.
        let a = u32::from(st.sapling_activation_height());
        let range =
            |r: std::ops::Range<u32>, priority| scan_range((a + r.start)..(a + r.end), priority);

        let ranges = [
            range(400..450, ChainTip),
            range(300..400, Historic),
            range(250..300, FoundNote),
            range(200..250, Scanned),
            range(100..200, Historic),
            range(0..100, Ignored),
        ];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }
        // Shards 0 to 2 are complete. Shard 3 is not, so it ends at the chain tip.
        put_sapling_shard_ends(st.wallet_mut().conn_mut(), &[a + 149, a + 279, a + 419]);

        // Block 160 is in shard 1. No end is given, so the blocks end at the chain tip.
        st.wallet_mut()
            .queue_recovery(
                zcash_protocol::ShieldedPool::Sapling,
                BlockHeight::from(a + 160),
                None,
            )
            .unwrap();

        // Higher priority first, and the higher range first within a priority.
        let expected = vec![
            range(400..450, ChainTip),
            // Shard 1 starts in block 149. The `FoundNote` and `Historic` parts coalesce
            // into a single entry.
            range(250..400, PriorityRecovery),
            range(149..200, PriorityRecovery),
            range(100..149, Historic),
            range(200..250, Scanned),
            range(0..100, Ignored),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);

        // A later chain tip update keeps the recovery priority.
        st.wallet_mut()
            .update_chain_tip(BlockHeight::from(a + 460))
            .unwrap();
        let actual = suggest_scan_ranges(st.wallet().conn(), PriorityRecovery).unwrap();
        assert!(actual.contains(&range(250..400, PriorityRecovery)));
        assert!(actual.contains(&range(149..200, PriorityRecovery)));
    }

    /// With an end, the raised blocks end in the block that completes the last shard that
    /// holds a requested block. The end itself is not a requested block.
    #[test]
    fn queue_recovery_ends_at_the_last_shard_of_the_last_requested_block() {
        // The heights of this test are offsets from the activation of Sapling.
        let shard_ends = [149, 279, 419];
        let raised = |from: u32, to: u32| {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .build();
            let a = u32::from(st.sapling_activation_height());
            {
                let tx = st.wallet_mut().conn_mut().transaction().unwrap();
                insert_queue_entries(&tx, [scan_range(a..(a + 450), Historic)].iter()).unwrap();
                tx.commit().unwrap();
            }
            put_sapling_shard_ends(st.wallet_mut().conn_mut(), &shard_ends.map(|end| a + end));
            st.wallet_mut()
                .queue_recovery(
                    zcash_protocol::ShieldedPool::Sapling,
                    BlockHeight::from(a + from),
                    Some(BlockHeight::from(a + to)),
                )
                .unwrap();
            suggest_scan_ranges(st.wallet().conn(), PriorityRecovery)
                .unwrap()
                .into_iter()
                .map(|r| {
                    let blocks = r.block_range();
                    (u32::from(blocks.start) - a)..(u32::from(blocks.end) - a)
                })
                .collect::<Vec<_>>()
        };

        // Blocks 160 to 199 are in shard 1.
        assert_eq!(raised(160, 200), vec![149..280]);
        // Block 278 is the last block that is in shard 1 only.
        assert_eq!(raised(160, 279), vec![149..280]);
        // Block 279 completes shard 1 and starts shard 2, so both shards are raised.
        assert_eq!(raised(160, 280), vec![149..420]);
        assert_eq!(raised(279, 280), vec![149..420]);
        // Block 430 is in the shard that is not complete, which ends at the chain tip.
        assert_eq!(raised(430, 440), vec![419..450]);
        // An empty request and a request above the chain tip raise nothing.
        assert_eq!(raised(200, 200), vec![]);
        assert_eq!(raised(500, 600), vec![]);
    }

    /// A request that ends at or below the activation of the pool holds no block of the pool,
    /// and raises nothing.
    #[test]
    fn queue_recovery_raises_nothing_below_activation() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let sap_active = u32::from(st.sapling_activation_height());

        let ranges = [scan_range(0..(sap_active + 100), Historic)];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }
        put_sapling_shard_ends(st.wallet_mut().conn_mut(), &[sap_active + 50]);

        st.wallet_mut()
            .queue_recovery(
                zcash_protocol::ShieldedPool::Sapling,
                BlockHeight::from(0),
                Some(BlockHeight::from(sap_active)),
            )
            .unwrap();

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, ranges);
    }

    /// The first shard starts at the activation of its pool.
    #[test]
    fn queue_recovery_starts_the_first_shard_at_activation() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let sap_active = u32::from(st.sapling_activation_height());

        let ranges = [scan_range(0..(sap_active + 100), Historic)];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }
        put_sapling_shard_ends(st.wallet_mut().conn_mut(), &[sap_active + 50]);

        // A start below the activation of the pool is the same as a start at it.
        st.wallet_mut()
            .queue_recovery(
                zcash_protocol::ShieldedPool::Sapling,
                BlockHeight::from(0),
                Some(BlockHeight::from(sap_active + 10)),
            )
            .unwrap();

        let actual = suggest_scan_ranges(st.wallet().conn(), PriorityRecovery).unwrap();
        assert_eq!(
            actual,
            vec![scan_range(sap_active..(sap_active + 51), PriorityRecovery)]
        );
    }

    /// A wallet that has no subtree roots treats the blocks of the pool as one shard.
    #[test]
    fn queue_recovery_without_subtree_roots_raises_the_pool_up_to_the_chain_tip() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let sap_active = u32::from(st.sapling_activation_height());

        let ranges = [scan_range(0..(sap_active + 100), Historic)];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }

        st.wallet_mut()
            .queue_recovery(
                zcash_protocol::ShieldedPool::Sapling,
                BlockHeight::from(sap_active + 20),
                Some(BlockHeight::from(sap_active + 30)),
            )
            .unwrap();

        let actual = suggest_scan_ranges(st.wallet().conn(), PriorityRecovery).unwrap();
        assert_eq!(
            actual,
            vec![scan_range(sap_active..(sap_active + 100), PriorityRecovery)]
        );
    }

    /// No block below the wallet birthday is raised. A shard that spans the birthday starts
    /// at it.
    #[test]
    fn queue_recovery_leaves_out_blocks_below_the_wallet_birthday() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([3; 32]))
            .build();
        let sap_active = u32::from(st.sapling_activation_height());

        let ranges = [scan_range(sap_active..(sap_active + 300), Historic)];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            tx.execute("DELETE FROM scan_queue", []).unwrap();
            tx.execute(
                "UPDATE accounts SET birthday_height = :birthday",
                named_params![":birthday": sap_active + 120],
            )
            .unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }
        put_sapling_shard_ends(
            st.wallet_mut().conn_mut(),
            &[sap_active + 50, sap_active + 200],
        );

        st.wallet_mut()
            .queue_recovery(
                zcash_protocol::ShieldedPool::Sapling,
                BlockHeight::from(sap_active),
                Some(BlockHeight::from(sap_active + 150)),
            )
            .unwrap();

        let expected = vec![
            scan_range((sap_active + 120)..(sap_active + 201), PriorityRecovery),
            scan_range((sap_active + 201)..(sap_active + 300), Historic),
            scan_range(sap_active..(sap_active + 120), Historic),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
    }

    /// The subtree roots can be newer than the chain tip of the wallet. No block above that
    /// chain tip is queued, so the chain tip of the wallet does not move.
    #[test]
    fn queue_recovery_cuts_a_complete_shard_at_the_chain_tip() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([3; 32]))
            .build();
        let sap_active = u32::from(st.sapling_activation_height());

        let ranges = [scan_range(sap_active..(sap_active + 150), Historic)];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            tx.execute("DELETE FROM scan_queue", []).unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }
        // Shard 1 is complete on the chain, in a block that the wallet has not heard of. Shard 2
        // starts above the chain tip of the wallet.
        put_sapling_shard_ends(
            st.wallet_mut().conn_mut(),
            &[sap_active + 50, sap_active + 200, sap_active + 400],
        );
        let chain_tip = crate::wallet::chain_tip_height(st.wallet().conn()).unwrap();

        st.wallet_mut()
            .queue_recovery(
                zcash_protocol::ShieldedPool::Sapling,
                BlockHeight::from(sap_active),
                Some(BlockHeight::from(sap_active + 300)),
            )
            .unwrap();

        let expected = vec![scan_range(sap_active..(sap_active + 150), PriorityRecovery)];

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            crate::wallet::chain_tip_height(st.wallet().conn()).unwrap(),
            chain_tip
        );
    }

    /// A wallet that does not know the chain tip returns an error.
    #[test]
    fn queue_recovery_needs_the_chain_tip() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        assert_matches!(
            st.wallet_mut().queue_recovery(
                zcash_protocol::ShieldedPool::Sapling,
                BlockHeight::from(100),
                None
            ),
            Err(SqliteClientError::ChainHeightUnknown)
        );
    }

    /// An empty range leaves the scan queue exactly as it was.
    #[test]
    fn queue_rescan_with_empty_range_is_a_noop() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let ranges = vec![
            scan_range(150..200, ChainTip),
            scan_range(100..150, Scanned),
            scan_range(0..100, Ignored),
        ];

        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            insert_queue_entries(&tx, ranges.iter()).unwrap();
            tx.commit().unwrap();
        }

        st.wallet_mut()
            .queue_rescan(BlockHeight::from(120)..BlockHeight::from(120))
            .unwrap();

        let actual = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert_eq!(actual, ranges);
    }

    /// `queue_rescan` re-queues blocks that have already been scanned without removing any of
    /// the wallet state that scanning them produced.
    #[test]
    fn queue_rescan_preserves_scanned_wallet_state() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([3; 32]))
            .build();

        let account_id = st.test_account().unwrap().id();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let value = Zatoshis::const_from_u64(50000);

        let (start_height, _, _) =
            st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        for _ in 1..10 {
            st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        }
        st.scan_cached_blocks(start_height, 10);

        let rescan_range = start_height..(start_height + 10);
        let balance_before = st.get_total_balance(account_id);
        let max_scanned_before = st
            .wallet()
            .block_max_scanned()
            .unwrap()
            .map(|m| m.block_height());
        assert_eq!(max_scanned_before, Some(start_height + 9));

        st.wallet_mut().queue_rescan(rescan_range.clone()).unwrap();

        // The scanned blocks are queued for scanning again.
        let queued = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        assert!(
            queued.iter().any(|r| r.priority() == Historic
                && r.block_range().start <= rescan_range.start
                && r.block_range().end >= rescan_range.end),
            "no Historic range covering {rescan_range:?} in {queued:?}"
        );

        // Nothing that scanning them produced has been removed.
        assert_eq!(st.get_total_balance(account_id), balance_before);
        assert_eq!(
            st.wallet()
                .block_max_scanned()
                .unwrap()
                .map(|m| m.block_height()),
            max_scanned_before
        );
    }

    /// This sets up the case wherein:
    /// * The wallet birthday is in the shard prior to the chain tip
    /// * The user receives funds in the last complete block in the birthday shard,
    ///   in the last note in that block.
    /// * The next block crosses the shard boundary, with two notes in the prior
    ///   shard and two notes in the subsequent shard.
    /// * An additional 110 blocks are scanned, to ensure that the checkpoint
    ///   is pruned.
    ///
    /// The diagram below shows the arrangement. the position of the X indicates the
    /// note commitment for the note belonging to our wallet.
    /// ```
    /// blocks:      |<---- 5000 ---->|<----- 10 ---->|<--- 11 --->|<- 1  ->|<- 1 ->|<----- 110 ----->|
    ///       nu5_activation                       birthday                                       chain_tip
    /// commitments: |<---- 2^16 ---->|<--(2^16-50)-->|<--- 44 --->|<-___X->|<- 4 ->|<----- 110 ------|
    /// shards:      |<--- shard0 --->|<---------------- shard1 --------------->|<-------- shard2 -------->...
    /// ```
    ///
    /// # Parameters:
    /// - `with_birthday_subtree_root`: When this is set to `true`, the wallet state will be
    ///   initialized such that the subtree root containing the wallet birthday has been inserted
    ///   into the note commitment tree.
    #[cfg(feature = "orchard")]
    fn prepare_orchard_block_spanning_test(
        with_birthday_subtree_root: bool,
    ) -> TestState<BlockCache, TestDb, LocalNetwork> {
        let birthday_nu5_offset = 5000;
        let birthday_prior_block_hash = BlockHash([0; 32]);
        // We set the Sapling and Orchard frontiers at the birthday block initial state to 50
        // notes back from the end of the second shard.
        let birthday_tree_size: u32 = (0x1 << 17) - 50;
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|rng, network| {
                let birthday_height =
                    network.activation_height(NetworkUpgrade::Nu5).unwrap() + birthday_nu5_offset;

                let (prior_orchard_roots, orchard_initial_tree) =
                    Frontier::random_with_prior_subtree_roots(
                        rng,
                        birthday_tree_size.into(),
                        NonZeroU8::new(16).unwrap(),
                    );

                // There will only be one prior root. The completion height of the first shard will
                // be 10 blocks prior to the wallet birthday height. This isn't actually enough
                // block space to fit in 2^16-50 note commitments, but that's irrelevant here since
                // we never need to look at those blocks or those notes.
                let prior_orchard_roots = prior_orchard_roots
                    .into_iter()
                    .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 10, root))
                    .collect::<Vec<_>>();

                // The Sapling and Ironwood trees are unused in this test.
                let sapling_initial_tree = Frontier::empty();
                let ironwood_initial_tree = Frontier::empty();

                InitialChainState {
                    chain_state: ChainState::new(
                        birthday_height - 1,
                        birthday_prior_block_hash,
                        sapling_initial_tree,
                        orchard_initial_tree,
                        ironwood_initial_tree,
                    ),
                    prior_sapling_roots: vec![],
                    prior_orchard_roots,
                }
            })
            .with_account_having_current_birthday()
            .build();

        let account = st.test_account().cloned().unwrap();
        let birthday = account.birthday();

        let ofvk = OrchardPoolTester::random_fvk(st.rng_mut());
        let dfvk = OrchardPoolTester::test_account_fvk(&st);

        // Create the cache by adding:
        // * 11 blocks each containing 4 Orchard notes that are not for this wallet
        // * 1 block containing 4 Orchard notes, the last of which belongs to this wallet
        // * 1 block containing 4 Orchard notes not for this wallet, this will cross the shard
        //   boundary
        // * another 110 blocks each containing a single note not for this wallet
        {
            let fake_output = |for_this_wallet| {
                FakeCompactOutput::new(
                    if for_this_wallet {
                        dfvk.clone()
                    } else {
                        ofvk.clone()
                    },
                    AddressType::DefaultExternal,
                    Zatoshis::const_from_u64(100000),
                )
            };

            let mut final_orchard_tree = birthday.orchard_frontier().clone();
            // Generate the birthday block plus 10 more
            for _ in 0..11 {
                let (_, res, _) = st.generate_next_block_multi(&vec![fake_output(false); 4]);
                for c in res.note_commitments().orchard() {
                    final_orchard_tree.append(*c);
                }
            }

            // Generate a block with the last note in the block belonging to the wallet
            let (_, res, _) = st.generate_next_block_multi(&[
                // 3 Orchard notes not for this wallet
                fake_output(false),
                fake_output(false),
                fake_output(false),
                // One Orchard note for this wallet
                fake_output(true),
            ]);
            for c in res.note_commitments().orchard() {
                final_orchard_tree.append(*c);
            }

            // Generate one block spanning the shard boundary
            let (spanning_block_height, res, _) =
                st.generate_next_block_multi(&vec![fake_output(false); 4]);

            // Add two note commitments to the Orchard frontier to complete the 2^16 subtree. We
            // can then add that subtree root to the Orchard frontier, so that we can compute the
            // root of the completed subtree.
            for c in res.note_commitments().orchard().iter().take(2) {
                final_orchard_tree.append(*c);
            }

            assert_eq!(final_orchard_tree.tree_size(), 0x1 << 17);
            assert_eq!(spanning_block_height, birthday.height() + 12);

            // Insert the root of the completed subtree if `with_birthday_subtree_root` is set.
            // This simulates the situation where the subtree roots have all been inserted prior
            // to scanning.
            if with_birthday_subtree_root {
                st.wallet_mut()
                    .put_orchard_subtree_roots(
                        1,
                        &[CommitmentTreeRoot::from_parts(
                            spanning_block_height,
                            final_orchard_tree
                                .value()
                                .unwrap()
                                .root(Some(Level::from(16))),
                        )],
                    )
                    .unwrap();
            }

            // Add blocks up to the chain tip.
            let mut chain_tip_height = spanning_block_height;
            for _ in 0..110 {
                let (h, res, _) = st.generate_next_block_multi(&[fake_output(false)]);
                for c in res.note_commitments().orchard() {
                    final_orchard_tree.append(*c);
                }
                chain_tip_height = h;
            }

            assert_eq!(chain_tip_height, birthday.height() + 122);
        }

        st
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn orchard_block_spanning_tip_boundary_complete() {
        let mut st = prepare_orchard_block_spanning_test(true);
        let account = st.test_account().cloned().unwrap();
        let birthday = account.birthday();

        // set the chain tip to the final block height we expect
        let new_tip = birthday.height() + 122;
        st.wallet_mut().update_chain_tip(new_tip).unwrap();

        // Verify that the suggested scan ranges include the chain-tip pruning window with Anchor
        // priority and the rest of the chain-tip range with ChainTip priority, and that the range
        // from the wallet birthday to the end of the birthday shard has Historic priority.
        let birthday_height = birthday.height().into();
        let window_start = u32::from(new_tip + 1) - PRUNING_DEPTH;
        let expected = vec![
            scan_range(window_start..(new_tip + 1).into(), ScanPriority::Anchor),
            scan_range((birthday_height + 12)..window_start, ScanPriority::ChainTip),
            scan_range(
                birthday_height..(birthday_height + 12),
                ScanPriority::Historic,
            ),
            scan_range(
                st.sapling_activation_height().into()..birthday.height().into(),
                ScanPriority::Ignored,
            ),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), ScanPriority::Ignored).unwrap();
        assert_eq!(actual, expected);

        // Scan the chain-tip range.
        st.scan_cached_blocks(birthday.height() + 12, 112);

        // We haven't yet discovered our note, so balances should still be zero
        assert_eq!(st.get_total_balance(account.id()), Zatoshis::ZERO);

        // Now scan the historic range; this should discover our note, which should now be
        // spendable.
        st.scan_cached_blocks(birthday.height(), 12);
        assert_eq!(
            st.get_total_balance(account.id()),
            Zatoshis::const_from_u64(100000)
        );
        assert_eq!(
            st.get_spendable_balance(account.id(), ConfirmationsPolicy::default()),
            Zatoshis::const_from_u64(100000)
        );

        // Spend the note.
        let to_extsk = OrchardPoolTester::sk(&[0xf5; 32]);
        let to = OrchardPoolTester::sk_default_address(&to_extsk);
        let request = zip321::TransactionRequest::new(vec![zip321::Payment::without_memo(
            to.to_zcash_address(st.network()),
            Zatoshis::const_from_u64(10000),
        )])
        .unwrap();

        let fee_rule = StandardFeeRule::Zip317;

        let change_memo = "Test change memo".parse::<Memo>().unwrap();
        let change_strategy = standard::SingleOutputChangeStrategy::new(
            fee_rule,
            Some(change_memo.into()),
            OrchardPoolTester::SHIELDED_PROTOCOL,
            DustOutputPolicy::default(),
        );
        let input_selector = GreedyInputSelector::new();

        let proposal = st
            .propose_transfer(
                account.id(),
                &input_selector,
                &change_strategy,
                request,
                ConfirmationsPolicy::default(),
            )
            .unwrap();

        let create_proposed_result = st
            .create_proposed_transactions::<Infallible, _, Infallible, _>(
                account.usk(),
                OvkPolicy::Sender,
                &proposal,
            );
        assert_matches!(&create_proposed_result, Ok(txids) if txids.len() == 1);
    }

    /// This test verifies that missing a single block that is required for computing a witness is
    /// sufficient to prevent witness construction.
    #[test]
    #[cfg(feature = "orchard")]
    fn orchard_block_spanning_tip_boundary_incomplete() {
        let mut st = prepare_orchard_block_spanning_test(false);
        let account = st.test_account().cloned().unwrap();
        let birthday = account.birthday();

        // set the chain tip to the final position we expect
        let new_tip = birthday.height() + 122;
        st.wallet_mut().update_chain_tip(new_tip).unwrap();

        // Verify that the suggested scan ranges include the chain-tip pruning window with Anchor
        // priority and the rest of the range from the wallet birthday with ChainTip priority.
        let birthday_height = birthday.height().into();
        let window_start = u32::from(new_tip + 1) - PRUNING_DEPTH;
        let expected = vec![
            scan_range(window_start..(new_tip + 1).into(), ScanPriority::Anchor),
            scan_range(birthday_height..window_start, ScanPriority::ChainTip),
            scan_range(
                st.sapling_activation_height().into()..birthday_height,
                ScanPriority::Ignored,
            ),
        ];

        let actual = suggest_scan_ranges(st.wallet().conn(), ScanPriority::Ignored).unwrap();
        assert_eq!(actual, expected);

        // Scan the chain-tip range, but omitting the spanning block.
        st.scan_cached_blocks(birthday.height() + 13, 112);

        // We haven't yet discovered our note, so balances should still be zero
        assert_eq!(st.get_total_balance(account.id()), Zatoshis::ZERO);

        // Now scan the historic range; this should discover our note but not
        // complete the tree. The note should not be considered spendable.
        st.scan_cached_blocks(birthday.height(), 12);
        assert_eq!(
            st.get_total_balance(account.id()),
            Zatoshis::const_from_u64(100000)
        );
        assert_eq!(
            st.get_spendable_balance(account.id(), ConfirmationsPolicy::default()),
            Zatoshis::ZERO
        );

        // Attempting to spend the note should fail to generate a proposal
        let to_extsk = OrchardPoolTester::sk(&[0xf5; 32]);
        let to = OrchardPoolTester::sk_default_address(&to_extsk);
        let request = zip321::TransactionRequest::new(vec![zip321::Payment::without_memo(
            to.to_zcash_address(st.network()),
            Zatoshis::const_from_u64(10000),
        )])
        .unwrap();

        let fee_rule = StandardFeeRule::Zip317;

        let change_memo = "Test change memo".parse::<Memo>().unwrap();
        let change_strategy = standard::SingleOutputChangeStrategy::new(
            fee_rule,
            Some(change_memo.into()),
            OrchardPoolTester::SHIELDED_PROTOCOL,
            DustOutputPolicy::default(),
        );
        let input_selector = GreedyInputSelector::new();

        let proposal = st.propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request.clone(),
            ConfirmationsPolicy::default(),
        );

        assert_matches!(proposal, Err(_));

        // Scan the missing block
        st.scan_cached_blocks(birthday.height() + 12, 1);

        // Verify that it's now possible to create the proposal
        let proposal = st.propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::default(),
        );

        assert_matches!(proposal, Ok(_));
    }

    /// `put_ironwood_subtree_roots` records Ironwood subtree roots (and their end heights) in the
    /// wallet's Ironwood shard table, exactly as the Sapling and Orchard equivalents do for their
    /// pools. Without it, a wallet restoring from a subtree-root source cannot populate its
    /// Ironwood tree at all.
    #[test]
    #[cfg(feature = "orchard")]
    fn put_ironwood_subtree_roots_records_the_shard_end_height() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let shard_end = st.sapling_activation_height() + 500;
        st.wallet_mut()
            .put_ironwood_subtree_roots(
                0,
                &[CommitmentTreeRoot::from_parts(
                    shard_end,
                    MerkleHashOrchard::empty_leaf(),
                )],
            )
            .unwrap();

        let stored: Option<u32> = st
            .wallet()
            .conn()
            .query_row(
                "SELECT MAX(subtree_end_height) FROM ironwood_tree_shards",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            stored,
            Some(u32::from(shard_end)),
            "put_ironwood_subtree_roots must record the subtree end height in ironwood_tree_shards",
        );
    }

    /// `update_chain_tip` must fold the Ironwood shard tip into the ChainTip-priority scan range,
    /// alongside the Sapling and Orchard shard tips. Post-NU6.3 the Ironwood pool is sparse, so
    /// its last shard can end well below the others; if it is omitted from the minimum, the
    /// ChainTip range starts at the higher Sapling/Orchard tip and the incomplete Ironwood shard
    /// is not scheduled for scanning at ChainTip priority.
    #[test]
    #[cfg(feature = "orchard")]
    fn update_chain_tip_covers_the_ironwood_shard_tip() {
        let (mut st, _, birthday, _sap_active) =
            test_with_nu5_birthday_offset::<OrchardPoolTester>(76, 1000, BlockHash([0; 32]), true);
        let b = birthday.height();

        // Sapling and Orchard complete a shard high above the birthday; the Ironwood shard ends
        // at a lower height (the sparse-pool reality).
        let high = b + 1000;
        let low = b + 400;
        st.put_subtree_roots(
            1,
            &[CommitmentTreeRoot::from_parts(
                high,
                ::sapling::Node::empty_leaf(),
            )],
            1,
            &[CommitmentTreeRoot::from_parts(
                high,
                MerkleHashOrchard::empty_leaf(),
            )],
        )
        .unwrap();
        st.wallet_mut()
            .put_ironwood_subtree_roots(
                1,
                &[CommitmentTreeRoot::from_parts(
                    low,
                    MerkleHashOrchard::empty_leaf(),
                )],
            )
            .unwrap();

        st.wallet_mut().update_chain_tip(high + 20).unwrap();

        // The lowest-starting ChainTip range must reach down to the Ironwood shard tip, not stop
        // at the higher Sapling/Orchard tip.
        let ranges = suggest_scan_ranges(st.wallet().conn(), Ignored).unwrap();
        let chain_tip_start = ranges
            .iter()
            .filter(|r| r.priority() == ChainTip)
            .map(|r| r.block_range().start)
            .min()
            .expect("there must be a ChainTip scan range");
        assert!(
            chain_tip_start <= low,
            "the ChainTip range must cover the Ironwood shard tip {low:?}, but started at \
             {chain_tip_start:?}",
        );
    }

    fn queue_contents(st: &TestState<(), TestDb, LocalNetwork>) -> Vec<(u32, u32, i64)> {
        let mut stmt = st
            .wallet()
            .conn()
            .prepare(
                "SELECT block_range_start, block_range_end, priority FROM scan_queue
                 ORDER BY block_range_start",
            )
            .unwrap();

        stmt.query_map([], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
    }

    /// Asserts that the scan queue's coverage is contiguous. `replace_queue_entries` fills
    /// any gap between adjacent entries with a `Historic` range, so a hole punched in the
    /// queue silently re-queues that region for scanning at the next spanning-tree merge.
    fn assert_queue_contiguous(st: &TestState<(), TestDb, LocalNetwork>) {
        let entries = queue_contents(st);
        for pair in entries.windows(2) {
            assert_eq!(
                pair[0].1, pair[1].0,
                "gap in scan queue between {:?} and {:?}",
                pair[0], pair[1]
            );
        }
    }

    #[test]
    fn prune_scan_queue_below_retains_at_and_above_priority() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let floor = BlockHeight::from_u32(663_150);
        insert_queue_entries(
            st.wallet().conn(),
            [
                scan_range(419_200..450_000, ScanPriority::Ignored), // bookkeeping: kept
                scan_range(450_000..460_000, ScanPriority::FoundNote), // retained priority: kept
                scan_range(460_000..500_000, ScanPriority::Scanned), // ends below height: pruned
                scan_range(500_000..700_000, ScanPriority::Historic), // straddler: split
                scan_range(700_000..710_000, ScanPriority::ChainTip), // above height: untouched
            ]
            .iter(),
        )
        .unwrap();

        let changed = st
            .wallet_mut()
            .prune_scan_queue_below(floor, Some(ScanPriority::OpenAdjacent))
            .unwrap();
        assert_eq!(
            changed, 2,
            "the `Scanned` entry below the floor and the straddling `Historic` entry are altered"
        );

        // The `Scanned` entry and the `Historic` entry's coverage below the floor are demoted
        // rather than deleted, and coalesce: the `FoundNote` witness range still sits below
        // them, so deleting would leave a gap.
        assert_eq!(
            queue_contents(&st),
            vec![
                (419_200, 450_000, priority_code(&ScanPriority::Ignored)),
                (450_000, 460_000, priority_code(&ScanPriority::FoundNote)),
                (460_000, 663_150, priority_code(&ScanPriority::Ignored)),
                (663_150, 700_000, priority_code(&ScanPriority::Historic)),
                (700_000, 710_000, priority_code(&ScanPriority::ChainTip)),
            ]
        );
        assert_queue_contiguous(&st);
    }

    /// The motivating case: after the account that justified the deep `Historic` range is
    /// deleted, pruning to the remaining wallet birthday leaves exactly the state that
    /// account creation would have produced had the deleted account never existed — a
    /// single `Ignored` range below the birthday.
    #[test]
    fn prune_scan_queue_below_coalesces_with_the_ignored_floor() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let floor = BlockHeight::from_u32(663_150);
        insert_queue_entries(
            st.wallet().conn(),
            [
                scan_range(419_200..500_000, ScanPriority::Ignored),
                scan_range(500_000..700_000, ScanPriority::Historic),
            ]
            .iter(),
        )
        .unwrap();

        assert_eq!(
            st.wallet_mut()
                .prune_scan_queue_below(floor, Some(ScanPriority::OpenAdjacent))
                .unwrap(),
            2
        );
        assert_eq!(
            queue_contents(&st),
            vec![
                (419_200, 663_150, priority_code(&ScanPriority::Ignored)),
                (663_150, 700_000, priority_code(&ScanPriority::Historic)),
            ]
        );
        assert_queue_contiguous(&st);
    }

    /// Where nothing below the pruned region is retained, the queue's floor simply rises;
    /// raising the floor cannot open an interior gap, so no `Ignored` filler is recorded.
    #[test]
    fn prune_scan_queue_below_raises_the_floor_when_nothing_is_retained() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let floor = BlockHeight::from_u32(663_150);
        insert_queue_entries(
            st.wallet().conn(),
            [
                scan_range(500_000..600_000, ScanPriority::Historic),
                scan_range(600_000..700_000, ScanPriority::Historic),
            ]
            .iter(),
        )
        .unwrap();

        assert_eq!(
            st.wallet_mut()
                .prune_scan_queue_below(floor, Some(ScanPriority::OpenAdjacent))
                .unwrap(),
            2
        );
        assert_eq!(
            queue_contents(&st),
            vec![(663_150, 700_000, priority_code(&ScanPriority::Historic))]
        );
        assert_queue_contiguous(&st);
    }

    /// `retain_with_priority: None` retains nothing below the height, irrespective of
    /// priority — even a `Verify` entry is pruned, and the bookkeeping entries that would
    /// otherwise anchor the queue's floor go with it.
    #[test]
    fn prune_scan_queue_below_none_retains_nothing() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let floor = BlockHeight::from_u32(663_150);
        insert_queue_entries(
            st.wallet().conn(),
            [
                scan_range(419_200..450_000, ScanPriority::Ignored), // deleted despite bookkeeping
                scan_range(450_000..460_000, ScanPriority::Verify),  // deleted despite priority
                scan_range(460_000..600_000, ScanPriority::Historic), // deleted
                scan_range(600_000..700_000, ScanPriority::FoundNote), // straddler: trimmed
            ]
            .iter(),
        )
        .unwrap();

        assert_eq!(
            st.wallet_mut().prune_scan_queue_below(floor, None).unwrap(),
            4
        );
        assert_eq!(
            queue_contents(&st),
            vec![(663_150, 700_000, priority_code(&ScanPriority::FoundNote))]
        );
        assert_queue_contiguous(&st);
    }

    /// Pruning is a no-op when nothing below the height is prunable, and leaves the queue
    /// untouched rather than rewriting it.
    #[test]
    fn prune_scan_queue_below_is_a_no_op_when_all_entries_are_retained() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let entries = [
            scan_range(419_200..450_000, ScanPriority::Ignored),
            scan_range(450_000..460_000, ScanPriority::FoundNote),
            scan_range(460_000..700_000, ScanPriority::Scanned),
        ];
        insert_queue_entries(st.wallet().conn(), entries.iter()).unwrap();
        let before = queue_contents(&st);

        assert_eq!(
            st.wallet_mut()
                .prune_scan_queue_below(
                    BlockHeight::from_u32(663_150),
                    Some(ScanPriority::OpenAdjacent)
                )
                .unwrap(),
            0
        );
        assert_eq!(queue_contents(&st), before);
    }

    /// A `Scanned` entry below the retained priorities is relabelled as `Ignored` if it ends below
    /// `height`. The queue still ends at the chain tip, even where the entry that holds the chain
    /// tip is itself pruned. Where no priority is retained, the `Scanned` entry is deleted.
    #[test]
    fn prune_scan_queue_below_scanned_entries() {
        let height = 663_150;
        let ends_below_height = vec![
            scan_range(419_200..450_000, ScanPriority::Ignored),
            scan_range(450_000..460_000, ScanPriority::Scanned),
            scan_range(460_000..700_000, ScanPriority::FoundNote),
        ];
        let ends_at_height = vec![
            scan_range(450_000..height, ScanPriority::Scanned),
            scan_range(height..700_000, ScanPriority::Historic),
        ];
        let straddles_height = vec![
            scan_range(450_000..680_000, ScanPriority::Scanned),
            scan_range(680_000..700_000, ScanPriority::Historic),
        ];
        let scanned_chain_tip = vec![
            scan_range(450_000..455_000, ScanPriority::Historic),
            scan_range(455_000..460_000, ScanPriority::Scanned),
        ];
        let historic_chain_tip = vec![
            scan_range(450_000..455_000, ScanPriority::Scanned),
            scan_range(455_000..460_000, ScanPriority::Historic),
        ];
        let pruned = vec![
            scan_range(419_200..460_000, ScanPriority::Ignored),
            scan_range(460_000..700_000, ScanPriority::FoundNote),
        ];
        let ignored_from_scanned_chain_tip =
            vec![scan_range(455_000..460_000, ScanPriority::Ignored)];
        let ignored_to_historic_chain_tip =
            vec![scan_range(450_000..460_000, ScanPriority::Ignored)];

        let only_above_height = vec![scan_range(height..700_000, ScanPriority::FoundNote)];

        // Each case is the initial queue, the lowest retained priority, and the expected queue.
        let cases = [
            (&ends_below_height, Some(OpenAdjacent), &pruned),
            (&ends_below_height, Some(Historic), &pruned),
            (&ends_below_height, Some(Scanned), &ends_below_height),
            (&ends_below_height, Some(Ignored), &ends_below_height),
            (&ends_below_height, None, &only_above_height),
            (&ends_at_height, Some(OpenAdjacent), &ends_at_height),
            (&straddles_height, Some(OpenAdjacent), &straddles_height),
            (
                &scanned_chain_tip,
                Some(OpenAdjacent),
                &ignored_from_scanned_chain_tip,
            ),
            (
                &historic_chain_tip,
                Some(OpenAdjacent),
                &ignored_to_historic_chain_tip,
            ),
        ];

        for (entries, retain, exp_entries) in cases {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .build();
            insert_queue_entries(st.wallet().conn(), entries.iter()).unwrap();
            let exp_chain_tip = entries.last().map(|entry| entry.block_range().end - 1);
            assert_eq!(st.wallet().chain_height().unwrap(), exp_chain_tip);

            st.wallet_mut()
                .prune_scan_queue_below(BlockHeight::from_u32(height), retain)
                .unwrap();

            let exp_contents = exp_entries
                .iter()
                .map(|entry| {
                    let range = entry.block_range();
                    let priority = priority_code(&entry.priority());
                    (u32::from(range.start), u32::from(range.end), priority)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                queue_contents(&st),
                exp_contents,
                "retaining {retain:?} and above in {entries:?}",
            );
            assert_eq!(st.wallet().chain_height().unwrap(), exp_chain_tip);
        }
    }

    /// `block_range_end` is exclusive: an entry ending exactly at `height` covers only
    /// heights strictly below it, so it is deleted whole rather than trimmed to an empty
    /// range (which the schema's `start < end` constraint would reject).
    #[test]
    fn prune_scan_queue_below_treats_end_at_height_as_fully_below() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let floor = BlockHeight::from_u32(663_150);
        insert_queue_entries(
            st.wallet().conn(),
            [scan_range(600_000..663_150, ScanPriority::Historic)].iter(),
        )
        .unwrap();

        assert_eq!(
            st.wallet_mut()
                .prune_scan_queue_below(floor, Some(ScanPriority::OpenAdjacent))
                .unwrap(),
            1
        );
        let remaining: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM scan_queue", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 0);
    }

    /// Blocks at or above the wallet birthday may hold an account's notes, or the note
    /// commitments that their witnesses require. A request to prune above the wallet birthday
    /// therefore fails and leaves the queue unchanged, while a request to prune at the wallet
    /// birthday succeeds.
    #[test]
    fn prune_scan_queue_below_rejects_a_height_above_the_wallet_birthday() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let birthday = st.test_account().unwrap().birthday().height();
        st.wallet_mut()
            .update_chain_tip(birthday + PRUNING_DEPTH)
            .unwrap();
        let queue_before = queue_contents(&st);

        let above_birthday = birthday + 1;
        assert_matches!(
            st.wallet_mut()
                .prune_scan_queue_below(above_birthday, Some(ScanPriority::OpenAdjacent)),
            Err(SqliteClientError::PruneAboveWalletBirthday {
                requested_height,
                wallet_birthday,
            }) if requested_height == above_birthday && wallet_birthday == birthday
        );
        assert_eq!(queue_contents(&st), queue_before);

        assert_matches!(
            st.wallet_mut()
                .prune_scan_queue_below(birthday, Some(ScanPriority::OpenAdjacent)),
            Ok(_)
        );
    }

    /// A note whose containing shard's `subtree_end_height` is known (e.g. populated by
    /// `put_shard_roots`) and lies at or below the pruning floor must not be stabilized while
    /// a non-`Scanned` `scan_queue` range covers any block between the note's own block and the
    /// shard's end: the wallet lacks the commitments in that range, so it cannot build the
    /// note's witness.
    #[test]
    fn gap_in_scanned_coverage_prevents_stabilization() {
        let network = Network::TestNetwork;
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data =
            WalletDb::for_path(data_file.path(), network, test_clock(), test_rng()).unwrap();

        let seed_bytes = vec![0xab; 32];

        // Bring the schema up to the current state so `mark_stabilized_notes` has its
        // target column (`witness_settled_height`) to write into.
        WalletMigrator::new()
            .with_seed(Secret::new(seed_bytes.clone()))
            .ignore_seed_relevance()
            .init_or_migrate(&mut db_data)
            .unwrap();

        // Scenario: the `scan_queue` partition covers `[birthday, chain_tip_exclusive)`
        // with a non-Scanned (here: Historic) gap `[low_end, high_start)` in the middle.
        // The note's block lies below that gap, and shard 0 ends above it. The shard's end
        // lies below the pruning floor, so the only remaining barrier to stabilization is the
        // unscanned range between the note and the shard's end.
        //
        //   birthday          low_end  gap    high_start           shard_end         max_scanned
        //   |--- Scanned --------|---Historic---|--------- Scanned -------|-- Scanned -----|
        //                                                 ^
        //                                   shard 0's extent covers (birthday, shard_end],
        //                                   which straddles the non-Scanned gap.
        // All heights sit above the NU5 testnet activation height (1,842,420), so both the
        // Sapling and Orchard pools are active.
        let base: u32 = 2_000_000;
        let birthday_height: u32 = base + 1;
        let note_block: u32 = base + 100; // mined height of the note's transaction (in shard 0)
        let low_end: u32 = base + 150; // exclusive upper bound of the low Scanned range
        let high_start: u32 = base + 200;
        let shard_end_height: u32 = base + 250;
        let max_scanned: u32 = shard_end_height + PRUNING_DEPTH + 50;
        let chain_tip_exclusive: u32 = max_scanned + 1;
        // `chain_tip_height` reads `MAX(block_range_end) - 1` from `scan_queue`, so the
        // runtime sees `chain_tip = max_scanned` and computes `chain_tip - PRUNING_DEPTH`
        // as the pruning floor.
        let pruning_floor: u32 = max_scanned - PRUNING_DEPTH;
        assert!(
            shard_end_height <= pruning_floor,
            "test invariant: shard end must lie at or below the pruning floor so the \
             only remaining barrier to stabilization is the unscanned-range check",
        );
        assert!(
            low_end < high_start && high_start < shard_end_height,
            "test invariant: non-Scanned gap must lie inside shard 0's extent",
        );

        // Seed a minimal account so `wallet_birthday(conn)` returns `Some(birthday_height)`.
        let usk =
            UnifiedSpendingKey::from_seed(&network, &seed_bytes, zip32::AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let ufvk_str = ufvk.encode(&network).unwrap();
        let uivk_str = ufvk
            .to_unified_incoming_viewing_key()
            .unwrap()
            .encode(&network)
            .unwrap();
        db_data
            .conn
            .execute(
                "INSERT INTO accounts (id, uuid, account_kind,
                 hd_seed_fingerprint, hd_account_index,
                 ufvk, uivk, has_spend_key, birthday_height)
                 VALUES (1, X'0000000000000000000000000000AAAA', 0,
                 X'00000000000000000000000000000000000000000000000000000000000000AB',
                 0, :ufvk, :uivk, 1, :birthday_height)",
                named_params![
                    ":ufvk": ufvk_str,
                    ":uivk": uivk_str,
                    ":birthday_height": birthday_height,
                ],
            )
            .unwrap();

        // `blocks` rows at `note_block` (FK target for the transaction below) and `max_scanned`.
        // `mark_stabilized_notes` derives the pruning floor from `chain_tip_height` (computed
        // from `scan_queue`), so the `max_scanned` row is just for general consistency.
        db_data
            .conn
            .execute(
                "INSERT INTO blocks (
                     height, hash, time, sapling_tree, sapling_commitment_tree_size
                 ) VALUES
                     (:note_block, zeroblob(32), 0, X'', 0),
                     (:max_scanned, zeroblob(32), 0, X'', 0)",
                named_params![":note_block": note_block, ":max_scanned": max_scanned],
            )
            .unwrap();

        // Seed a single transaction mined at `note_block`. `first_time_stabilize` reads
        // `transactions.block` (FK-bound to `blocks`, hence non-NULL only once the wallet has
        // the block) as one term of the settled-height `max`, so the note can only stabilize
        // when its block is recorded — as it is for any note scanned above its own block.
        db_data
            .conn
            .execute(
                "INSERT INTO transactions (id_tx, txid, block, min_observed_height)
                 VALUES (1, X'00', :note_block, 1)",
                named_params![":note_block": note_block],
            )
            .unwrap();

        // `scan_queue` is a partition of `[birthday, chain_tip_exclusive)`:
        //   [birthday, low_end)       priority Scanned
        //   [low_end, high_start)     priority Historic  <-- the non-Scanned gap
        //   [high_start, chain_tip)   priority Scanned
        let scanned = priority_code(&ScanPriority::Scanned);
        let historic = priority_code(&ScanPriority::Historic);
        db_data
            .conn
            .execute(
                "INSERT INTO scan_queue (block_range_start, block_range_end, priority)
                 VALUES
                    (:start1, :end1, :scanned),
                    (:start2, :end2, :historic),
                    (:start3, :end3, :scanned)",
                named_params![
                    ":start1": birthday_height,
                    ":end1": low_end,
                    ":start2": low_end,
                    ":end2": high_start,
                    ":start3": high_start,
                    ":end3": chain_tip_exclusive,
                    ":scanned": scanned,
                    ":historic": historic,
                ],
            )
            .unwrap();

        // Shard 0 with `subtree_end_height = shard_end_height`. Its block extent is
        // `(birthday, shard_end_height]`, which overlaps the non-Scanned gap above the note.
        // Its end lies below the pruning floor, so the only remaining barrier to
        // stabilization is that gap.
        for pool in ["sapling", "orchard"] {
            db_data
                .conn
                .execute(
                    &format!(
                        "INSERT INTO {pool}_tree_shards (shard_index, subtree_end_height)
                         VALUES (0, :end)"
                    ),
                    named_params![":end": shard_end_height],
                )
                .unwrap();
        }

        // One note per pool in shard 0. `commitment_tree_position = 1` places each note
        // inside shard index 0 for both SAPLING_SHARD_HEIGHT and ORCHARD_SHARD_HEIGHT.
        db_data
            .conn
            .execute(
                "INSERT INTO sapling_received_notes (
                     transaction_id, output_index, account_id,
                     diversifier, value, rcm, is_change,
                     commitment_tree_position
                 ) VALUES (1, 0, 1, X'00', 0, X'00', 0, 1)",
                [],
            )
            .unwrap();
        #[cfg(feature = "orchard")]
        db_data
            .conn
            .execute(
                "INSERT INTO orchard_received_notes (
                     transaction_id, action_index, account_id,
                     diversifier, value, rho, rseed, is_change,
                     commitment_tree_position
                 ) VALUES (1, 0, 1, X'00', 0, X'00', X'00', 0, 1)",
                [],
            )
            .unwrap();

        let read_stabilized = |conn: &rusqlite::Connection, table: &str, pk_col: &str| -> i64 {
            conn.query_row(
                &format!(
                    "SELECT witness_settled_height IS NOT NULL FROM {table} WHERE {pk_col} = 0"
                ),
                [],
                |row| row.get(0),
            )
            .unwrap()
        };

        // First call: the non-Scanned gap lies inside shard 0's extent, so the note must
        // NOT stabilize.
        let tx = db_data.conn.transaction().unwrap();
        mark_stabilized_notes(&tx).unwrap();
        tx.commit().unwrap();

        assert_eq!(
            read_stabilized(&db_data.conn, "sapling_received_notes", "output_index"),
            0,
            "sapling note must not be stabilized while a non-Scanned scan_queue \
             range overlaps its containing shard's extent",
        );
        #[cfg(feature = "orchard")]
        assert_eq!(
            read_stabilized(&db_data.conn, "orchard_received_notes", "action_index"),
            0,
            "orchard note must not be stabilized while a non-Scanned scan_queue \
             range overlaps its containing shard's extent",
        );

        // Replace the three ranges with a single contiguous Scanned range
        // `[birthday, chain_tip_exclusive)`. No unscanned range now lies above the note, so
        // the note stabilizes.
        db_data.conn.execute("DELETE FROM scan_queue", []).unwrap();
        db_data
            .conn
            .execute(
                "INSERT INTO scan_queue (block_range_start, block_range_end, priority)
                 VALUES (:start, :end, :priority)",
                named_params![
                    ":start": birthday_height,
                    ":end": chain_tip_exclusive,
                    ":priority": scanned,
                ],
            )
            .unwrap();

        let tx = db_data.conn.transaction().unwrap();
        mark_stabilized_notes(&tx).unwrap();
        tx.commit().unwrap();

        let read_settled_height =
            |conn: &rusqlite::Connection, table: &str, pk_col: &str| -> Option<i64> {
                conn.query_row(
                    &format!("SELECT witness_settled_height FROM {table} WHERE {pk_col} = 0"),
                    [],
                    |row| row.get(0),
                )
                .unwrap()
            };
        assert_eq!(
            read_settled_height(&db_data.conn, "sapling_received_notes", "output_index"),
            Some(i64::from(shard_end_height)),
            "sapling note must stabilize at its completed shard's end height once the gap is \
             filled",
        );
        #[cfg(feature = "orchard")]
        assert_eq!(
            read_settled_height(&db_data.conn, "orchard_received_notes", "action_index"),
            Some(i64::from(shard_end_height)),
            "orchard note must stabilize at its completed shard's end height once the gap is \
             filled",
        );
    }

    /// Returns the scan queue as `(start, end_exclusive, priority)` rows ordered by start.
    pub(crate) fn scan_queue(conn: &rusqlite::Connection) -> Vec<(u32, u32, i64)> {
        let mut stmt = conn
            .prepare(
                "SELECT block_range_start, block_range_end, priority
                 FROM scan_queue ORDER BY block_range_start",
            )
            .unwrap();
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    /// The scan queue covers every height from the wallet birthday to the chain tip. A write
    /// path that learns of a block above the tip through something other than
    /// `update_chain_tip` must extend the queue, so that no height is ever absent from it.
    mod queue_contiguity {
        use rusqlite::Connection;
        use zcash_client_backend::data_api::{
            TransactionStatus, WalletRead, WalletWrite,
            scanning::ScanPriority,
            testing::{
                AddressType,
                pool::{ShieldedPoolTester, dsl::TestDsl},
                sapling::SaplingPoolTester as T,
            },
            wallet::decrypt_and_store_transaction,
        };
        use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};

        use crate::{
            error::SqliteClientError,
            testing::{BlockCache, db::TestDbFactory},
            wallet::scanning::{priority_code, tests::scan_queue},
        };

        #[cfg(feature = "transparent-inputs")]
        use {
            transparent::bundle::{OutPoint, TxOut},
            zcash_client_backend::{data_api::Account, wallet::WalletTransparentOutput},
            zcash_keys::{
                address::TransparentReceiver,
                keys::{UnifiedAddressRequest, transparent::TransparentKeyScope},
            },
            zcash_protocol::zip315::Epoch,
        };

        /// Asserts that the queue covers `[start, end_exclusive)` with no absent height, and
        /// that every entry overlapping `unscanned` has a priority above `Scanned`.
        fn assert_contiguous(
            rows: &[(u32, u32, i64)],
            start: BlockHeight,
            end_exclusive: BlockHeight,
            unscanned: std::ops::Range<u32>,
        ) {
            let start = u32::from(start);
            let end_exclusive = u32::from(end_exclusive);
            let scanned = priority_code(&ScanPriority::Scanned);
            let mut cursor = start;
            for (s, e, p) in rows
                .iter()
                .copied()
                .filter(|(_, e, _)| *e > start)
                .take_while(|(s, _, _)| *s < end_exclusive)
            {
                assert!(
                    s <= cursor,
                    "heights [{cursor}, {s}) are absent from the scan queue: {rows:?}"
                );
                cursor = cursor.max(e);
                if s < unscanned.end && e > unscanned.start {
                    assert!(
                        p > scanned,
                        "unscanned heights [{s}, {e}) carry priority {p}: {rows:?}"
                    );
                }
            }
            assert!(
                cursor >= end_exclusive,
                "the scan queue ends at {cursor}, below {end_exclusive}: {rows:?}"
            );
        }

        /// The wallet state that a write above the chain tip changes: the scan queue, the mined
        /// height of each transaction, and the number of received transparent outputs.
        type TipWriteState = (Vec<(u32, u32, i64)>, Vec<(Vec<u8>, Option<u32>)>, i64);

        fn tip_write_state(conn: &Connection) -> TipWriteState {
            let mut stmt = conn
                .prepare("SELECT txid, mined_height FROM transactions ORDER BY id_tx")
                .unwrap();
            let transactions = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let utxo_count = conn
                .query_row(
                    "SELECT COUNT(*) FROM transparent_received_outputs",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            (scan_queue(conn), transactions, utxo_count)
        }

        #[test]
        fn out_of_order_scan_backfills_the_queue() {
            let mut st =
                TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
                    .build::<T>();
            let (note_block, _, _) =
                st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
            let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));

            const GAP_BLOCKS: u32 = 9;
            for _ in 0..GAP_BLOCKS {
                st.generate_empty_block();
            }
            let (above_gap, _, _) = st.generate_next_block(
                &not_our_key,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10_000),
            );
            st.scan_cached_blocks(above_gap, 1);

            assert_eq!(st.wallet().chain_height().unwrap(), Some(above_gap));
            assert_contiguous(
                &scan_queue(st.wallet().conn()),
                note_block,
                above_gap + 1,
                (u32::from(note_block) + 1)..u32::from(above_gap),
            );
        }

        #[test]
        fn stored_transaction_above_the_tip_extends_the_queue() {
            let mut st =
                TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
                    .build::<T>();
            let (note_block, _, _) =
                st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
            let to = T::sk_default_address(&T::sk(&[0xf5; 32]));
            let txid = st.spend_to(&to, Zatoshis::const_from_u64(10_000));
            let tx = st
                .wallet()
                .get_transaction(txid)
                .unwrap()
                .expect("the created transaction is stored");
            let tip = st.wallet().chain_height().unwrap().unwrap();
            let mined_height = tip + 50;

            let network = *st.network();
            decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, Some(mined_height))
                .unwrap();

            assert_eq!(st.wallet().chain_height().unwrap(), Some(mined_height));
            assert_contiguous(
                &scan_queue(st.wallet().conn()),
                note_block,
                mined_height + 1,
                (u32::from(tip) + 1)..u32::from(mined_height + 1),
            );
        }

        #[test]
        fn mined_status_above_the_tip_extends_the_queue() {
            let mut st =
                TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
                    .build::<T>();
            let (note_block, _, _) =
                st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
            let to = T::sk_default_address(&T::sk(&[0xf5; 32]));
            let txid = st.spend_to(&to, Zatoshis::const_from_u64(10_000));
            let tip = st.wallet().chain_height().unwrap().unwrap();
            let mined_height = tip + 50;

            st.wallet_mut()
                .set_transaction_status(txid, TransactionStatus::Mined(mined_height))
                .unwrap();

            assert_eq!(st.wallet().chain_height().unwrap(), Some(mined_height));
            assert_contiguous(
                &scan_queue(st.wallet().conn()),
                note_block,
                mined_height + 1,
                (u32::from(tip) + 1)..u32::from(mined_height + 1),
            );
        }

        #[cfg(feature = "transparent-inputs")]
        #[test]
        fn received_utxo_above_the_tip_extends_the_queue() {
            let mut st =
                TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
                    .build::<T>();
            let (note_block, _, _) =
                st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
            let account_id = st.get_account().id();
            let taddr = *st
                .wallet()
                .get_last_generated_address_matching(
                    account_id,
                    UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
                )
                .unwrap()
                .unwrap()
                .transparent()
                .and_then(TransparentReceiver::legacy)
                .unwrap();
            let tip = st.wallet().chain_height().unwrap().unwrap();
            let mined_height = tip + 50;

            let utxo = WalletTransparentOutput::from_parts(
                OutPoint::fake(),
                TxOut::new(Zatoshis::const_from_u64(100_000), taddr.script().into()),
                Some(mined_height),
                Some(account_id),
                Some(TransparentKeyScope::EXTERNAL),
                None,
            )
            .unwrap();
            st.wallet_mut()
                .put_received_transparent_utxo(&utxo)
                .unwrap();

            assert_eq!(st.wallet().chain_height().unwrap(), Some(mined_height));
            assert_contiguous(
                &scan_queue(st.wallet().conn()),
                note_block,
                mined_height + 1,
                (u32::from(tip) + 1)..u32::from(mined_height + 1),
            );
        }

        #[test]
        fn stored_transaction_above_the_tip_rolls_back_on_error() {
            let mut st =
                TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
                    .build::<T>();
            st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
            let to = T::sk_default_address(&T::sk(&[0xf5; 32]));
            let txid = st.spend_to(&to, Zatoshis::const_from_u64(10_000));
            let tx = st
                .wallet()
                .get_transaction(txid)
                .unwrap()
                .expect("the created transaction is stored");
            let mined_height = st.wallet().chain_height().unwrap().unwrap() + 50;
            let state_before = tip_write_state(st.wallet().conn());

            let network = *st.network();
            let result: Result<(), SqliteClientError> =
                st.wallet_mut().db_mut().transactionally(|wdb| {
                    decrypt_and_store_transaction(&network, wdb, &tx, Some(mined_height))?;
                    // Fail after the write; everything in this transaction must roll back.
                    Err(SqliteClientError::AccountUnknown)
                });
            assert!(matches!(result, Err(SqliteClientError::AccountUnknown)));

            assert_eq!(tip_write_state(st.wallet().conn()), state_before);
        }

        #[test]
        fn mined_status_above_the_tip_rolls_back_on_error() {
            let mut st =
                TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
                    .build::<T>();
            st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
            let to = T::sk_default_address(&T::sk(&[0xf5; 32]));
            let txid = st.spend_to(&to, Zatoshis::const_from_u64(10_000));
            let mined_height = st.wallet().chain_height().unwrap().unwrap() + 50;
            let state_before = tip_write_state(st.wallet().conn());

            let result: Result<(), SqliteClientError> =
                st.wallet_mut().db_mut().transactionally(|wdb| {
                    wdb.set_transaction_status(txid, TransactionStatus::Mined(mined_height))?;
                    // Fail after the write; everything in this transaction must roll back.
                    Err(SqliteClientError::AccountUnknown)
                });
            assert!(matches!(result, Err(SqliteClientError::AccountUnknown)));

            assert_eq!(tip_write_state(st.wallet().conn()), state_before);
        }

        #[cfg(feature = "transparent-inputs")]
        #[test]
        fn received_utxo_above_the_tip_rolls_back_on_error() {
            let mut st =
                TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
                    .build::<T>();
            st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
            let account_id = st.get_account().id();
            let taddr = *st
                .wallet()
                .get_last_generated_address_matching(
                    account_id,
                    UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
                )
                .unwrap()
                .unwrap()
                .transparent()
                .and_then(TransparentReceiver::legacy)
                .unwrap();
            let mined_height = st.wallet().chain_height().unwrap().unwrap() + 50;
            let utxo = WalletTransparentOutput::from_parts(
                OutPoint::fake(),
                TxOut::new(Zatoshis::const_from_u64(100_000), taddr.script().into()),
                Some(mined_height),
                Some(account_id),
                Some(TransparentKeyScope::EXTERNAL),
                None,
            )
            .unwrap();
            let state_before = tip_write_state(st.wallet().conn());

            let result: Result<(), SqliteClientError> =
                st.wallet_mut().db_mut().transactionally(|wdb| {
                    wdb.put_received_transparent_utxo(&utxo)?;
                    // Fail after the write; everything in this transaction must roll back.
                    Err(SqliteClientError::AccountUnknown)
                });
            assert!(matches!(result, Err(SqliteClientError::AccountUnknown)));

            assert_eq!(tip_write_state(st.wallet().conn()), state_before);
        }
    }

    /// `Checkpoint` retention is used only within `PRUNING_DEPTH` of the chain tip: every scanned
    /// height inside that window is checkpointed in every tree, and no height below it is, so
    /// scanning old history never creates checkpoints that would be pruned at once.
    mod checkpoint_window {
        use rusqlite::Connection;
        use zcash_client_backend::data_api::{
            WalletWrite,
            testing::{
                AddressType,
                pool::{ShieldedPoolTester, dsl::TestDsl},
                sapling::SaplingPoolTester as T,
            },
        };
        use zcash_protocol::value::Zatoshis;

        use crate::{
            PRUNING_DEPTH,
            testing::{BlockCache, db::TestDbFactory},
        };

        fn checkpoint_heights(conn: &Connection, table_prefix: &str) -> Vec<u32> {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT checkpoint_id FROM {table_prefix}_tree_checkpoints ORDER BY checkpoint_id"
                ))
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<Vec<u32>, _>>()
                .unwrap()
        }

        #[test]
        fn checkpoints_exist_only_within_the_pruning_window() {
            let mut st =
                TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
                    .build::<T>();
            let (note_block, _, _) =
                st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
            let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
            let filler = Zatoshis::const_from_u64(1000);

            // Mine blocks above the note, every one carrying a commitment, and record the tip.
            const BLOCKS: u32 = 300;
            for _ in 0..BLOCKS {
                st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler);
            }
            let tip = note_block + BLOCKS;
            st.wallet_mut().update_chain_tip(tip).unwrap();
            // The window is `(window_floor, tip]`.
            let window_floor = tip - PRUNING_DEPTH;

            // Scan the upper half of the window first, then old history in two batches, so the
            // second old batch also starts from a frontier below the window.
            let half = PRUNING_DEPTH / 2;
            st.scan_cached_blocks(tip - half + 1, half as usize);
            const OLD_BLOCKS: u32 = 150;
            assert!(
                note_block + OLD_BLOCKS <= window_floor,
                "test invariant: old history must lie below the window",
            );
            st.scan_cached_blocks(note_block + 1, (OLD_BLOCKS / 2) as usize);
            st.scan_cached_blocks(note_block + 1 + OLD_BLOCKS / 2, (OLD_BLOCKS / 2) as usize);

            let check = |table_prefix: &str| {
                let heights = checkpoint_heights(st.wallet().conn(), table_prefix);
                let below: Vec<u32> = heights
                    .iter()
                    .copied()
                    .filter(|h| *h > u32::from(note_block) && *h <= u32::from(window_floor))
                    .collect();
                assert!(
                    below.is_empty(),
                    "{table_prefix}: checkpoints exist below the pruning window: {below:?}"
                );
                for h in (u32::from(tip) - half + 1)..=u32::from(tip) {
                    assert!(
                        heights.contains(&h),
                        "{table_prefix}: no checkpoint at scanned window height {h}"
                    );
                }
            };
            check("sapling");
            #[cfg(feature = "orchard")]
            check("orchard");
        }
    }

    /// The number of blocks from the birthday of the first account of
    /// [`wallet_with_partially_scanned_account`] to the birthday of the second, and from there to
    /// the chain tip. It exceeds [`PRUNING_DEPTH`], so the chain-tip pruning window lies above
    /// both birthdays.
    const BIRTHDAY_GAP: u32 = 300;

    /// A number of blocks at the start of the first account's history that ends well below the
    /// second account's birthday.
    const PARTIAL_SCAN: u32 = 10;

    /// A batch size that covers every range of a [`wallet_with_partially_scanned_account`] wallet
    /// in one batch.
    const UNLIMITED_BATCH: u32 = 2 * BIRTHDAY_GAP;

    /// Builds a wallet whose first account has a birthday at Sapling activation, adds a view-only
    /// account with a birthday [`BIRTHDAY_GAP`] blocks later, extends the chain by the same number
    /// of blocks, and scans the first `scanned` blocks of the first account's history.
    ///
    /// Returns the state, the first account, and the second account's birthday height.
    fn wallet_with_partially_scanned_account(
        scanned: u32,
    ) -> (
        TestState<BlockCache, TestDb, LocalNetwork>,
        AccountUuid,
        BlockHeight,
    ) {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let first_account = st.test_account().unwrap().account().id();
        let sapling_activation = st.sapling_activation_height();

        for _ in 0..BIRTHDAY_GAP {
            st.generate_empty_block();
        }
        let prior_chain_state = st.latest_cached_block().unwrap().chain_state().clone();
        let birthday = import_view_only_account(&mut st, prior_chain_state);
        for _ in 0..BIRTHDAY_GAP {
            st.generate_empty_block();
        }
        let chain_tip = chain_tip_of(&st);
        st.wallet_mut().update_chain_tip(chain_tip).unwrap();
        st.scan_cached_blocks(sapling_activation, usize::try_from(scanned).unwrap());

        (st, first_account, birthday)
    }

    /// The number of blocks that [`wallet_with_chain_tip_below_second_birthday`] scans before the
    /// reorg. It is less than [`PRUNING_DEPTH`], so the wallet can rewind to any of them.
    const PRE_REORG_CHAIN_LENGTH: u32 = PRUNING_DEPTH / 2;

    /// The number of blocks that a test reorg removes from the end of the scanned chain.
    const REORG_DEPTH: u32 = 5;

    /// Builds a wallet whose first account has a birthday at Sapling activation, scans it to the
    /// chain tip, adds a view-only account whose birthday is the block after that chain tip, and
    /// then removes the last [`REORG_DEPTH`] blocks of the chain.
    ///
    /// Returns the state, the first account, the second account's birthday height, and the height
    /// of the chain tip after the reorg, which is below that birthday.
    fn wallet_with_chain_tip_below_second_birthday() -> (
        TestState<BlockCache, TestDb, LocalNetwork>,
        AccountUuid,
        BlockHeight,
        BlockHeight,
    ) {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let first_account = st.test_account().unwrap().account().id();
        let sapling_activation = st.sapling_activation_height();
        for _ in 0..PRE_REORG_CHAIN_LENGTH {
            st.generate_empty_block();
        }
        let prior_tip = chain_tip_of(&st);
        st.wallet_mut().update_chain_tip(prior_tip).unwrap();
        let scan_limit = usize::try_from(PRE_REORG_CHAIN_LENGTH).unwrap();
        st.scan_cached_blocks(sapling_activation, scan_limit);
        let prior_chain_state = st.latest_cached_block().unwrap().chain_state().clone();
        let birthday = import_view_only_account(&mut st, prior_chain_state);
        let chain_tip = prior_tip - REORG_DEPTH;
        st.truncate_to_height(chain_tip);

        (st, first_account, birthday, chain_tip)
    }

    /// The viewing key of the account that [`import_view_only_account`] adds.
    fn view_only_ufvk(network: &LocalNetwork) -> UnifiedFullViewingKey {
        UnifiedSpendingKey::from_seed(network, &[7; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
    }

    /// Imports a view-only account whose birthday is the block after `prior_chain_state`, and
    /// returns that birthday height.
    fn import_view_only_account(
        st: &mut TestState<BlockCache, TestDb, LocalNetwork>,
        prior_chain_state: ChainState,
    ) -> BlockHeight {
        let birthday = AccountBirthday::from_parts(prior_chain_state, None);
        let ufvk = view_only_ufvk(st.network());
        st.wallet_mut()
            .import_account_ufvk(
                "view-only",
                &ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap();

        birthday.height()
    }

    /// Returns the height of the last block of the test chain.
    fn chain_tip_of(st: &TestState<BlockCache, TestDb, LocalNetwork>) -> BlockHeight {
        st.latest_cached_block().unwrap().height()
    }

    fn fully_scanned(st: &TestState<BlockCache, TestDb, LocalNetwork>) -> Option<BlockHeight> {
        st.wallet()
            .block_fully_scanned()
            .unwrap()
            .map(|meta| meta.block_height())
    }

    /// Scans the ranges that the wallet suggests, at most `batch` blocks at a time, until none
    /// remain. Asserts that the wallet never reports a fully-scanned height below
    /// `birthday - 1`, and that it is then synced to the chain tip.
    fn assert_scans_to_chain_tip(
        st: &mut TestState<BlockCache, TestDb, LocalNetwork>,
        birthday: BlockHeight,
        batch: u32,
    ) {
        while let Some(range) = st.wallet().suggest_scan_ranges().unwrap().first() {
            let start = range.block_range().start;
            let limit = min(batch, range.block_range().end - start);
            st.scan_cached_blocks(start, usize::try_from(limit).unwrap());

            let height = fully_scanned(st);
            assert!(
                height.is_none_or(|h| h >= birthday - 1),
                "fully-scanned height {height:?} is below the wallet birthday {birthday:?}",
            );
        }

        assert_eq!(fully_scanned(st), Some(chain_tip_of(st)));
        let summary = st
            .wallet()
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .unwrap();
        assert!(summary.is_synced());
    }

    /// Deleting the account with the earliest birthday, and then pruning the scan queue as the
    /// documentation of `prune_scan_queue_below` recommends, leaves nothing below the new birthday
    /// to scan. The wallet must still reach the chain tip.
    #[test]
    fn fully_scanned_height_reaches_tip_after_account_deletion_and_pruning() {
        let (mut st, first_account, birthday) = wallet_with_partially_scanned_account(PARTIAL_SCAN);

        st.wallet_mut().delete_account(first_account).unwrap();
        st.wallet_mut()
            .prune_scan_queue_below(birthday, Some(OpenAdjacent))
            .unwrap();
        assert!(
            st.wallet()
                .suggest_scan_ranges()
                .unwrap()
                .iter()
                .all(|r| r.block_range().start >= birthday)
        );

        assert_scans_to_chain_tip(&mut st, birthday, UNLIMITED_BATCH);
    }

    /// Without pruning, the range between the deleted account's scanned blocks and the new
    /// birthday remains queued. While it is scanned in batches, each batch leaves a `Scanned`
    /// range that ends below the birthday.
    #[test]
    fn fully_scanned_height_is_not_below_birthday_while_scanning_deleted_account_history() {
        // Small enough that several batches end below the birthday.
        let batch = BIRTHDAY_GAP / 6;
        let (mut st, first_account, birthday) = wallet_with_partially_scanned_account(PARTIAL_SCAN);

        st.wallet_mut().delete_account(first_account).unwrap();

        assert_scans_to_chain_tip(&mut st, birthday, batch);
    }

    /// Pruning retains witness work below the birthday. Completing that work creates a `Scanned`
    /// range that an `Ignored` range separates from the birthday.
    #[test]
    fn fully_scanned_height_reaches_tip_after_scanning_retained_witness_range() {
        let (mut st, first_account, birthday) = wallet_with_partially_scanned_account(PARTIAL_SCAN);
        let witness_start = st.sapling_activation_height() + BIRTHDAY_GAP / 3;
        let witness_range = witness_start..(witness_start + PARTIAL_SCAN);
        let witness_entry = ScanRange::from_parts(witness_range.clone(), FoundNote);
        {
            let tx = st.wallet_mut().conn_mut().transaction().unwrap();
            replace_queue_entries::<SqliteClientError>(
                &tx,
                &witness_range,
                iter::once(witness_entry.clone()),
                false,
            )
            .unwrap();
            tx.commit().unwrap();
        }

        st.wallet_mut().delete_account(first_account).unwrap();
        st.wallet_mut()
            .prune_scan_queue_below(birthday, Some(OpenAdjacent))
            .unwrap();
        assert!(
            st.wallet()
                .suggest_scan_ranges()
                .unwrap()
                .contains(&witness_entry)
        );

        assert_scans_to_chain_tip(&mut st, birthday, UNLIMITED_BATCH);
    }

    /// A wallet database can already hold a `Scanned` range that an `Ignored` range separates from
    /// the birthday.
    #[test]
    fn fully_scanned_height_reaches_tip_with_existing_scanned_range_below_birthday() {
        let (mut st, first_account, birthday) = wallet_with_partially_scanned_account(PARTIAL_SCAN);
        let sapling_activation = st.sapling_activation_height();
        let scanned_end = sapling_activation + PARTIAL_SCAN;
        let chain_end = chain_tip_of(&st) + 1;
        let entries = [
            ScanRange::from_parts(sapling_activation..scanned_end, Scanned),
            ScanRange::from_parts(scanned_end..birthday, Ignored),
            ScanRange::from_parts(birthday..chain_end, Historic),
        ];

        st.wallet_mut().delete_account(first_account).unwrap();
        let conn = st.wallet().conn();
        conn.execute("DELETE FROM scan_queue", []).unwrap();
        insert_queue_entries(conn, entries.iter()).unwrap();

        assert_scans_to_chain_tip(&mut st, birthday, UNLIMITED_BATCH);
    }

    /// Once every account is deleted, the wallet has no birthday. An account imported later can
    /// have a birthday above the range that the deleted accounts scanned.
    #[test]
    fn fully_scanned_height_is_not_below_birthday_after_replacing_every_account() {
        let (mut st, _, birthday) = wallet_with_partially_scanned_account(PARTIAL_SCAN);

        for account in st.wallet().get_account_ids().unwrap() {
            st.wallet_mut().delete_account(account).unwrap();
        }
        assert_eq!(st.wallet().get_wallet_birthday().unwrap(), None);
        let prior_chain_state = ChainState::empty(birthday - 1, BlockHash([0; 32]));
        import_view_only_account(&mut st, prior_chain_state);
        assert_eq!(st.wallet().get_wallet_birthday().unwrap(), Some(birthday));
        assert_eq!(fully_scanned(&st), None);

        assert_scans_to_chain_tip(&mut st, birthday, UNLIMITED_BATCH);
    }

    /// When a `Scanned` range ends exactly at the birthday, no block between the birthday and
    /// `birthday - 1` is unscanned. That fully-scanned height lets the next `put_blocks` batch
    /// derive its spend-tracking floor.
    #[test]
    fn fully_scanned_height_precedes_birthday_when_scanned_range_ends_at_birthday() {
        let (mut st, first_account, birthday) = wallet_with_partially_scanned_account(BIRTHDAY_GAP);

        st.wallet_mut().delete_account(first_account).unwrap();

        assert_eq!(fully_scanned(&st), Some(birthday - 1));
    }

    /// A reorg can leave the chain tip below the birthday of the only remaining account. The
    /// wallet then has no block to scan, so it is synced, and the fully-scanned height that it
    /// reports is the chain tip.
    #[test]
    fn wallet_is_synced_when_chain_tip_is_below_birthday() {
        let (mut st, first_account, birthday, exp_height) =
            wallet_with_chain_tip_below_second_birthday();

        st.wallet_mut().delete_account(first_account).unwrap();
        let summary = st
            .wallet()
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .unwrap();

        assert_eq!(st.wallet().get_wallet_birthday().unwrap(), Some(birthday));
        assert!(exp_height < birthday - 1);
        assert_eq!(st.wallet().suggest_scan_ranges().unwrap(), vec![]);
        assert_eq!(summary.chain_tip_height(), exp_height);
        assert_eq!(summary.fully_scanned_height(), exp_height);
        assert!(summary.is_synced());
    }

    /// Builds a wallet whose blocks are created by `generate_block`, which receives the offset of
    /// each block from Sapling activation. The wallet has only a view-only account, with a birthday
    /// at offset [`BIRTHDAY_GAP`]. The first [`PARTIAL_SCAN`] blocks were scanned for an earlier
    /// account that was then deleted, and the rest of the [`UNLIMITED_BATCH`] blocks are still to be
    /// scanned.
    fn wallet_with_deleted_account_history(
        mut generate_block: impl FnMut(&mut TestState<BlockCache, TestDb, LocalNetwork>, u32),
    ) -> TestState<BlockCache, TestDb, LocalNetwork> {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let first_account = st.test_account().unwrap().account().id();
        let sapling_activation = st.sapling_activation_height();

        for offset in 0..BIRTHDAY_GAP {
            generate_block(&mut st, offset);
        }
        let prior_chain_state = st.latest_cached_block().unwrap().chain_state().clone();
        import_view_only_account(&mut st, prior_chain_state);
        for offset in BIRTHDAY_GAP..UNLIMITED_BATCH {
            generate_block(&mut st, offset);
        }
        let chain_tip = chain_tip_of(&st);
        st.wallet_mut().update_chain_tip(chain_tip).unwrap();
        let scanned = usize::try_from(PARTIAL_SCAN).unwrap();
        st.scan_cached_blocks(sapling_activation, scanned);
        st.wallet_mut().delete_account(first_account).unwrap();

        st
    }

    /// Scans the blocks at the given offsets from Sapling activation.
    fn scan_offsets(st: &mut TestState<BlockCache, TestDb, LocalNetwork>, offsets: Range<u32>) {
        let start = st.sapling_activation_height() + offsets.start;
        st.scan_cached_blocks(start, offsets.len());
    }

    /// The seed of a key that no account in the wallet holds.
    const OUTSIDER_SEED: [u8; 32] = [9; 32];

    /// An account can hold notes below its recorded birthday, and scanning a deleted account's
    /// history finds them. The spend of such a note must be recognized when the wallet scans it
    /// before the note.
    #[test]
    fn spend_of_note_below_birthday_is_detected_when_scanned_first() {
        /// The offset of the note that is spent. It is above the partially scanned history.
        const SPENT_NOTE: u32 = 2 * PARTIAL_SCAN;
        const KEPT_NOTE: u32 = SPENT_NOTE + 1;
        const SPEND_BELOW_BIRTHDAY: u32 = 4 * PARTIAL_SCAN;
        const SPEND_ABOVE_BIRTHDAY: u32 = BIRTHDAY_GAP + 5 * PARTIAL_SCAN;
        /// An offset between the notes and the spend below the birthday.
        const SPLIT: u32 = 3 * PARTIAL_SCAN;
        const ABOVE_BIRTHDAY_SPLIT: u32 = BIRTHDAY_GAP + PARTIAL_SCAN;

        let spent_value = Zatoshis::const_from_u64(90_000);
        let exp_balance = Zatoshis::const_from_u64(50_000);

        for (spend, scan_order) in [
            // The blocks above the birthday are scanned first, and the spend is then scanned
            // before the note.
            (
                SPEND_BELOW_BIRTHDAY,
                [
                    BIRTHDAY_GAP..UNLIMITED_BATCH,
                    SPLIT..BIRTHDAY_GAP,
                    PARTIAL_SCAN..SPLIT,
                ],
            ),
            // The second batch extends the blocks scanned above the birthday, and its spend lies
            // further below the end of the batch than the blocks whose spends are always tracked.
            (
                SPEND_ABOVE_BIRTHDAY,
                [
                    BIRTHDAY_GAP..ABOVE_BIRTHDAY_SPLIT,
                    ABOVE_BIRTHDAY_SPLIT..UNLIMITED_BATCH,
                    PARTIAL_SCAN..BIRTHDAY_GAP,
                ],
            ),
        ] {
            let outsider =
                SaplingPoolTester::sk_default_address(&SaplingPoolTester::sk(&OUTSIDER_SEED));
            let mut spent_nullifier = None;
            let mut st = wallet_with_deleted_account_history(|st, offset| {
                let ufvk = view_only_ufvk(st.network());
                let fvk = ufvk.sapling().unwrap();
                if offset == SPENT_NOTE {
                    let (_, _, nullifier) =
                        st.generate_next_block(fvk, AddressType::DefaultExternal, spent_value);
                    spent_nullifier = Some(nullifier);
                } else if offset == KEPT_NOTE {
                    st.generate_next_block(fvk, AddressType::DefaultExternal, exp_balance);
                } else if offset == spend {
                    let note = (spent_nullifier.unwrap(), spent_value);
                    st.generate_next_block_spending(fvk, note, outsider.clone(), spent_value);
                } else {
                    st.generate_empty_block();
                }
            });

            for offsets in scan_order {
                scan_offsets(&mut st, offsets);
            }

            let account = st.wallet().get_account_ids().unwrap()[0];
            let summary = st
                .wallet()
                .get_wallet_summary(ConfirmationsPolicy::MIN)
                .unwrap()
                .unwrap();
            let balance = summary.account_balances()[&account].total();
            assert_eq!(balance, exp_balance, "spend at offset {spend}");
        }
    }

    /// While the wallet scans a deleted account's history below the remaining birthday, it keeps
    /// only the spends that it can still need.
    #[test]
    fn tracked_spends_are_pruned_while_scanning_deleted_account_history() {
        /// Longer than the part of a batch whose spends are always tracked.
        const BATCH: u32 = 150;
        /// Each batch leaves the spends of its last 101 blocks, and the next batch retains them.
        /// The first batch also retains those of the [`PARTIAL_SCAN`] blocks.
        const EXP_TRACKED: [u32; 4] = [111, 202, 202, 202];

        let outsider = SaplingPoolTester::sk(&OUTSIDER_SEED);
        let outsider_fvk = SaplingPoolTester::sk_to_fvk(&outsider);
        let outsider_address = SaplingPoolTester::sk_default_address(&outsider);
        let mut st = wallet_with_deleted_account_history(|st, offset| {
            let mut nullifier = [0; 32];
            nullifier[..4].copy_from_slice(&offset.to_le_bytes());
            let note = (Nullifier(nullifier), Zatoshis::const_from_u64(10_000));
            st.generate_next_block_spending(&outsider_fvk, note, outsider_address.clone(), note.1);
        });

        let mut tracked = vec![];
        for start in (PARTIAL_SCAN..UNLIMITED_BATCH).step_by(BATCH.try_into().unwrap()) {
            scan_offsets(&mut st, start..min(start + BATCH, UNLIMITED_BATCH));
            let rows: u32 = st
                .wallet()
                .conn()
                .query_row("SELECT COUNT(*) FROM nullifier_map", [], |row| row.get(0))
                .unwrap();
            tracked.push(rows);
        }

        assert_eq!(tracked, EXP_TRACKED);
    }

    /// Deleting the account with the earliest birthday relabels the `Scanned` range that it leaves
    /// below the new birthday as `Ignored`, and changes no other entry.
    #[test]
    fn delete_account_prunes_scanned_range_below_new_birthday() {
        let (mut st, first_account, birthday) = wallet_with_partially_scanned_account(PARTIAL_SCAN);
        let sapling_activation = st.sapling_activation_height();
        let scanned_end = sapling_activation + PARTIAL_SCAN;
        let scanned_start = u32::from(sapling_activation);
        let scanned_end = u32::from(scanned_end);
        let mut exp_queue = scan_queue(st.wallet().conn());
        assert_eq!(
            exp_queue.first(),
            Some(&(scanned_start, scanned_end, priority_code(&Scanned)))
        );
        exp_queue[0] = (scanned_start, scanned_end, priority_code(&Ignored));

        st.wallet_mut().delete_account(first_account).unwrap();

        assert_eq!(st.wallet().get_wallet_birthday().unwrap(), Some(birthday));
        assert_eq!(scan_queue(st.wallet().conn()), exp_queue);
    }

    /// Deleting an account that does not have the earliest birthday leaves the wallet birthday,
    /// and with it the scan queue, unchanged.
    #[test]
    fn delete_account_keeps_scan_queue_when_wallet_birthday_is_unchanged() {
        let (mut st, first_account, _) = wallet_with_partially_scanned_account(PARTIAL_SCAN);
        let second_account = st
            .wallet()
            .get_account_ids()
            .unwrap()
            .into_iter()
            .find(|account| *account != first_account)
            .unwrap();
        let exp_queue = scan_queue(st.wallet().conn());

        st.wallet_mut().delete_account(second_account).unwrap();

        assert_eq!(scan_queue(st.wallet().conn()), exp_queue);
    }

    /// A reorg can leave the chain tip below the birthday of an account that was created at the
    /// previous chain tip. The `Scanned` range that ends at the chain tip then ends below the
    /// birthday that remains once the older account is deleted, and is the wallet's only record of
    /// the chain tip.
    #[test]
    fn delete_account_keeps_chain_tip_below_new_birthday() {
        let (mut st, first_account, birthday, exp_tip) =
            wallet_with_chain_tip_below_second_birthday();

        st.wallet_mut().delete_account(first_account).unwrap();
        assert_eq!(st.wallet().chain_height().unwrap(), Some(exp_tip));

        st.wallet_mut()
            .prune_scan_queue_below(birthday, Some(OpenAdjacent))
            .unwrap();
        assert_eq!(st.wallet().chain_height().unwrap(), Some(exp_tip));

        // The wallet reaches the new chain tip once the chain grows past the birthday.
        for _ in 0..PRE_REORG_CHAIN_LENGTH {
            st.generate_empty_block();
        }
        let new_tip = chain_tip_of(&st);
        st.wallet_mut().update_chain_tip(new_tip).unwrap();
        assert_scans_to_chain_tip(&mut st, birthday, UNLIMITED_BATCH);
    }

    /// The first block that the wallet scans after an account deletion can reveal a reorg, and the
    /// wallet is then rewound to a block that only the deleted account needed. The scan queue must
    /// still cover that block, or the rewind removes every entry, and with them the chain tip.
    #[test]
    fn rewind_into_deleted_account_history_keeps_chain_tip() {
        let (mut st, first_account, birthday) = wallet_with_partially_scanned_account(PARTIAL_SCAN);
        let scanned_end = st.sapling_activation_height() + PARTIAL_SCAN;
        let exp_tip = scanned_end - REORG_DEPTH;

        st.wallet_mut().delete_account(first_account).unwrap();
        st.truncate_to_height(exp_tip);
        let summary = st
            .wallet()
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap();

        assert_eq!(st.wallet().chain_height().unwrap(), Some(exp_tip));
        assert_eq!(summary.map(|s| s.chain_tip_height()), Some(exp_tip));

        // The wallet reaches the new chain tip once the chain grows past the birthday.
        for _ in 0..UNLIMITED_BATCH {
            st.generate_empty_block();
        }
        let new_tip = chain_tip_of(&st);
        assert!(new_tip > birthday);
        st.wallet_mut().update_chain_tip(new_tip).unwrap();
        assert_scans_to_chain_tip(&mut st, birthday, UNLIMITED_BATCH);
    }

    /// `delete_account` removes the account and rewrites the scan queue. An error returned later
    /// in the same transaction must leave neither change in place.
    #[test]
    fn delete_account_rolls_back_on_error() {
        let (mut st, first_account, _) = wallet_with_partially_scanned_account(PARTIAL_SCAN);
        let exp_accounts = st.wallet().get_account_ids().unwrap();
        let exp_queue = scan_queue(st.wallet().conn());

        let result: Result<(), SqliteClientError> =
            st.wallet_mut().db_mut().transactionally(|wdb| {
                wdb.delete_account(first_account)?;
                // Fail after the account and queue writes; all of them must roll back.
                Err(SqliteClientError::ChainHeightUnknown)
            });
        assert_matches!(result, Err(SqliteClientError::ChainHeightUnknown));
        assert_eq!(st.wallet().get_account_ids().unwrap(), exp_accounts);
        assert_eq!(scan_queue(st.wallet().conn()), exp_queue);

        // The same deletion, committed, changes both.
        st.wallet_mut().delete_account(first_account).unwrap();
        assert_ne!(st.wallet().get_account_ids().unwrap(), exp_accounts);
        assert_ne!(scan_queue(st.wallet().conn()), exp_queue);
    }

    /// `prune_scan_queue_below` deletes queue entries and then inserts their replacements. An
    /// error returned later in the same transaction must leave the original queue in place.
    #[test]
    fn prune_scan_queue_below_rolls_back_on_error() {
        let (mut st, first_account, birthday) = wallet_with_partially_scanned_account(PARTIAL_SCAN);
        st.wallet_mut().delete_account(first_account).unwrap();
        let exp_queue = scan_queue(st.wallet().conn());

        let result: Result<(), SqliteClientError> =
            st.wallet_mut().db_mut().transactionally(|wdb| {
                wdb.prune_scan_queue_below(birthday, Some(OpenAdjacent))?;
                // Fail after the queue rewrite; all of it must roll back.
                Err(SqliteClientError::ChainHeightUnknown)
            });
        assert_matches!(result, Err(SqliteClientError::ChainHeightUnknown));
        assert_eq!(scan_queue(st.wallet().conn()), exp_queue);

        // The same operation, committed, does rewrite the queue.
        st.wallet_mut()
            .prune_scan_queue_below(birthday, Some(OpenAdjacent))
            .unwrap();
        assert_ne!(scan_queue(st.wallet().conn()), exp_queue);
    }
}
