//! Storage of the post-quantum P2SH receivers of an account in the external key scope, the
//! request for the receivers that the wallet lacks, and the issuance of stored receivers.
//!
//! The stored key indices of an account form a prefix `[0, N)` of the [ZIP 333] index space:
//! [`store_receivers`] admits a receiver only at a key index that is already stored or at `N`.
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use std::{collections::BTreeSet, num::NonZeroU32, ops::RangeInclusive};

use rusqlite::{OptionalExtension, named_params};
use transparent::bundle::pq::{
    Scheme,
    bonsai::{KeyMode, PublicKey},
};
use zcash_address::unified::PqP2shReceiver;
use zcash_client_backend::{
    data_api::{
        Account as _, OutputStatusFilter, TransactionDataRequest, TransactionStatusFilter,
        TransactionsInvolvingAddress,
    },
    wallet::{Exposure, GapMetadata, TransparentAddressMetadata},
};
use zcash_keys::{
    address::{TransparentReceiver, UnifiedAddress},
    keys::{
        AddressGenerationError, UnifiedIncomingViewingKey,
        transparent::{
            gap_limits::GapLimits,
            pq::{PqKeyIndex, PqKeyOrigin, pq_receiver},
            window::Window,
        },
    },
};
use zcash_protocol::consensus::{self, BlockHeight, NetworkType, NetworkUpgrade};
use zip32::DiversifierIndex;

use super::{decode_key_index, settled_at_or_below, used_key_indices};
use crate::{
    AccountRef, AccountUuid,
    error::SqliteClientError,
    wallet::{
        Account, KeyScope, chain_tip_height,
        encoding::{ReceiverFlags, decode_epoch_seconds, encode_diversifier_index_be},
    },
};

/// Returns the number of key indices, counted from 0, at which the account stores a
/// post-quantum P2SH receiver.
///
/// Preconditions: None.
///
/// Inputs: `account_id`: the account.
///
/// Outputs: `N`, where the stored key indices of the account are `[0, N)`. Returns
/// [`SqliteClientError::CorruptedData`] if the stored key indices do not form such a prefix, and
/// [`SqliteClientError::DbError`] if the query fails.
///
/// Side effects: None.
pub(crate) fn provisioned_len(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
) -> Result<u32, SqliteClientError> {
    let (count, max_index): (i64, Option<i64>) = conn.query_row(
        "SELECT COUNT(*), MAX(pq_key_index) FROM addresses
         WHERE account_id = :account_id AND key_scope = :key_scope",
        named_params![
            ":account_id": account_id.0,
            ":key_scope": KeyScope::PqExternal.encode(),
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    // The `UNIQUE (account_id, key_scope, diversifier_index_be)` constraint makes the stored key
    // indices distinct, so they form the prefix `[0, count)` exactly when the greatest of them
    // is `count - 1`.
    let is_prefix = match max_index {
        None => count == 0,
        Some(max_index) => max_index.checked_add(1) == Some(count),
    };
    if !is_prefix {
        return Err(SqliteClientError::CorruptedData(format!(
            "The {count} post-quantum P2SH receivers of an account do not occupy the key indices \
             from 0"
        )));
    }
    u32::try_from(count).map_err(|_| {
        SqliteClientError::CorruptedData(format!("Post-quantum P2SH receiver count {count}"))
    })
}

/// Returns the [ZIP 333] watch window of the external post-quantum key scope of an account:
/// [`Window::compute`] applied to the set of key indices in that scope whose receivers have
/// received an output in a mined transaction.
///
/// Preconditions: None.
///
/// Inputs: `account_id`, `size`: the account and the window size.
///
/// Outputs: the window, or `None` if the index space is exhausted. Returns the errors of
/// [`used_key_indices`].
///
/// Side effects: None.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
pub(crate) fn watch_window(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
    size: NonZeroU32,
) -> Result<Option<Window<PqKeyIndex>>, SqliteClientError> {
    let used = used_key_indices(conn, account_id, KeyScope::PqExternal, None)?;
    Ok(Window::compute(&used, size))
}

/// Returns the key indices whose post-quantum P2SH receivers the account lacks, up to the last
/// index of its watch window.
///
/// Preconditions: None.
///
/// Inputs: `account_id`, `size`: the account and the size of its watch window in the external
/// post-quantum key scope.
///
/// Outputs: `Some(N..=last)`, where `[0, N)` are the stored key indices of the account and
/// `last` is the last index of its [`watch_window`], if `N <= last`; `None` otherwise. Returns
/// the errors of [`provisioned_len`] and [`watch_window`].
///
/// Side effects: None.
pub(crate) fn receiver_request(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
    size: NonZeroU32,
) -> Result<Option<RangeInclusive<PqKeyIndex>>, SqliteClientError> {
    let Some(window) = watch_window(conn, account_id, size)? else {
        return Ok(None);
    };
    let first_missing = PqKeyIndex::from_u32(provisioned_len(conn, account_id)?);
    Ok(first_missing
        .filter(|first_missing| *first_missing <= window.last())
        .map(|first_missing| first_missing..=window.last()))
}

/// Returns the last key index whose stored post-quantum P2SH receiver the wallet watches for an
/// account.
///
/// Preconditions: None.
///
/// Inputs:
/// - `incoming_only`: whether the account has only an incoming viewing key.
/// - `window`: the [`watch_window`] of the account.
///
/// Outputs: [`PqKeyIndex::MAX`] for an account with only an incoming viewing key, which watches
/// every receiver that the wallet stores for it. For any other account, the last index of
/// `window`, or [`PqKeyIndex::MAX`] if the index space is exhausted, so that the account still
/// watches every stored receiver.
///
/// Side effects: None.
fn last_watched_index(incoming_only: bool, window: Option<&Window<PqKeyIndex>>) -> PqKeyIndex {
    match window {
        Some(window) if !incoming_only => window.last(),
        _ => PqKeyIndex::MAX,
    }
}

/// Returns the exposure of the post-quantum P2SH receiver at a key index of an account.
///
/// Preconditions: None.
///
/// Inputs:
/// - `window`: the [`watch_window`] of the account.
/// - `index`: the key index of the receiver.
/// - `exposed_at`: the height at which the wallet exposed the receiver, if it did.
/// - `gap_limit`: the size of `window`.
///
/// Outputs: [`Exposure::Unknown`] if `exposed_at` is `None`. Otherwise
/// [`Exposure::Exposed`] at `exposed_at`, with the position of `index` relative to `window`.
///
/// Side effects: None.
fn receiver_exposure(
    window: Option<&Window<PqKeyIndex>>,
    index: PqKeyIndex,
    exposed_at: Option<u32>,
    gap_limit: NonZeroU32,
) -> Exposure {
    match exposed_at {
        None => Exposure::Unknown,
        Some(height) => {
            let gap_metadata = match window {
                Some(window) if index > window.last() => GapMetadata::BeyondGap {
                    gap_limit: gap_limit.get(),
                },
                Some(window) if index >= window.start() => GapMetadata::InGap {
                    gap_position: index.to_u32() - window.start().to_u32(),
                    gap_limit: gap_limit.get(),
                },
                _ => GapMetadata::GapRecoverable {
                    gap_limit: gap_limit.get(),
                },
            };
            Exposure::Exposed {
                at_height: BlockHeight::from(height),
                gap_metadata,
            }
        }
    }
}

/// Returns the post-quantum P2SH receivers that the wallet watches for an account, with their
/// metadata.
///
/// The wallet watches every stored receiver of an account with only an incoming viewing key,
/// and every stored receiver up to the last index of the [`watch_window`] of any other account.
/// The wallet watches the receiver at key index 0 of every account that stores one.
/// [`history_requests`] requests the transaction history of these receivers.
///
/// Preconditions: None.
///
/// Inputs:
/// - `account_id`: the account.
/// - `window_size`: the size of the watch window of the account.
///
/// Outputs: each watched receiver, in key index order, with the metadata that [`address_metadata`]
/// returns for it. Returns an error in these cases:
/// - [`SqliteClientError::AccountUnknown`], if the wallet holds no account `account_id`.
/// - [`SqliteClientError::CorruptedData`], if a row holds an invalid key index or receiver.
/// - The errors of [`watch_window`], and [`SqliteClientError::DbError`] if a query fails.
///
/// Side effects: None.
pub(crate) fn watched_receivers(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
    window_size: NonZeroU32,
) -> Result<Vec<(PqP2shReceiver, TransparentAddressMetadata)>, SqliteClientError> {
    let incoming_only: bool = conn
        .query_row(
            "SELECT ufvk IS NULL FROM accounts WHERE id = :account_id",
            named_params![":account_id": account_id.0],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(SqliteClientError::AccountUnknown)?;
    let window = watch_window(conn, account_id, window_size)?;
    let last = last_watched_index(incoming_only, window.as_ref());

    let mut stmt = conn.prepare_cached(
        "SELECT cached_pq_p2sh_receiver, pq_key_index, exposed_at_height,
                transparent_receiver_next_check_time
         FROM addresses
         WHERE account_id = :account_id
         AND key_scope = :key_scope
         AND pq_key_index <= :last
         ORDER BY pq_key_index",
    )?;
    let mut rows = stmt.query(named_params![
        ":account_id": account_id.0,
        ":key_scope": KeyScope::PqExternal.encode(),
        ":last": last.to_u32(),
    ])?;
    let mut receivers = vec![];
    while let Some(row) = rows.next()? {
        let receiver = decode_receiver(&row.get::<_, Vec<u8>>(0)?)?;
        let index = decode_key_index::<PqKeyIndex>(row.get(1)?)?;
        let exposure = receiver_exposure(window.as_ref(), index, row.get(2)?, window_size);
        let next_check = row
            .get::<_, Option<i64>>(3)?
            .map(decode_epoch_seconds)
            .transpose()?;
        receivers.push((
            receiver,
            TransparentAddressMetadata::pq_p2sh(index, exposure, next_check),
        ));
    }
    Ok(receivers)
}

/// The first block height of a receiver's unchecked history, in the `addresses` row `a` of the
/// receiver joined to its row `account` in `accounts`, with the NU8 activation height bound to
/// `:nu8_activation`.
///
/// No PQ coin exists below the NU8 activation height, so a receiver's history starts at the
/// later of its account birthday and that height, and continues from the end of the contiguous
/// range already checked.
macro_rules! pq_history_start {
    () => {
        "MAX(account.birthday_height, :nu8_activation, \
         COALESCE(a.pq_history_end, account.birthday_height))"
    };
}

/// Returns the height at which NU8 activates on the network of `params`, below which no block
/// holds a PQ coin, or `None` if NU8 does not activate on that network.
fn nu8_activation<P: consensus::Parameters>(params: &P) -> Option<BlockHeight> {
    params.activation_height(NetworkUpgrade::Nu8)
}

/// Requests the unchecked history of every watched PQ receiver.
///
/// Full viewing accounts watch the provisioned indices up to the end of the ZIP 333 watch
/// window, including earlier indices. Incoming viewing accounts watch their stored list.
/// [`watched_receivers`] returns the watched receivers of one account.
///
/// Preconditions: None.
///
/// Inputs:
/// - `params`: the network parameters.
/// - `chain_tip`: the height of the chain tip.
/// - `window_size`: the size of the watch window in the external post-quantum key scope.
///
/// Outputs: one [`TransactionDataRequest::TransactionsInvolvingAddress`] request for the mined
/// history of each watched receiver whose history is unchecked at some height up to
/// `chain_tip`. A request covers the range from the first unchecked height to `chain_tip`,
/// inclusive. The first unchecked height is the latest of the account birthday height, the
/// NU8 activation height, and the end of the contiguous range already checked. If NU8 does not
/// activate on the network, no PQ coin exists, and the result is empty. Returns
/// [`SqliteClientError::DbError`] if a query fails, and [`SqliteClientError::CorruptedData`]
/// if a stored receiver or check time does not decode.
///
/// Side effects: None.
pub(crate) fn history_requests<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    chain_tip: BlockHeight,
    window_size: NonZeroU32,
) -> Result<Vec<TransactionDataRequest>, SqliteClientError> {
    let Some(nu8_activation) = nu8_activation(params) else {
        return Ok(vec![]);
    };
    let mut accounts = conn.prepare_cached(
        "SELECT DISTINCT accounts.id, accounts.ufvk IS NULL
         FROM accounts
         JOIN addresses ON addresses.account_id = accounts.id
         WHERE addresses.key_scope = :key_scope",
    )?;
    let mut receivers = conn.prepare_cached(concat!(
        "SELECT a.cached_pq_p2sh_receiver, a.transparent_receiver_next_check_time, ",
        pq_history_start!(),
        " AS start
         FROM addresses a
         JOIN accounts account ON account.id = a.account_id
         WHERE a.account_id = :account_id
         AND a.key_scope = :key_scope
         AND a.pq_key_index <= :last
         AND start <= :chain_tip
         ORDER BY a.pq_key_index",
    ))?;
    let key_scope = KeyScope::PqExternal.encode();
    let mut rows = accounts.query(named_params![":key_scope": key_scope])?;
    let mut requests = vec![];
    while let Some(row) = rows.next()? {
        let account_id = AccountRef(row.get(0)?);
        let incoming_only: bool = row.get(1)?;
        let last = last_watched_index(
            incoming_only,
            watch_window(conn, account_id, window_size)?.as_ref(),
        );
        let mut rows = receivers.query(named_params![
            ":account_id": account_id.0,
            ":key_scope": key_scope,
            ":last": last.to_u32(),
            ":chain_tip": u32::from(chain_tip),
            ":nu8_activation": u32::from(nu8_activation),
        ])?;
        while let Some(row) = rows.next()? {
            let receiver = decode_receiver(&row.get::<_, Vec<u8>>(0)?)?;
            let request_at = row
                .get::<_, Option<i64>>(1)?
                .map(decode_epoch_seconds)
                .transpose()?;
            let start = BlockHeight::from(row.get::<_, u32>(2)?);
            requests.push(TransactionDataRequest::transactions_involving_address(
                TransparentReceiver::from(receiver),
                start,
                Some(chain_tip + 1),
                request_at,
                TransactionStatusFilter::Mined,
                OutputStatusFilter::All,
            ));
        }
    }
    Ok(requests)
}

/// Records completion of a contiguous part of a receiver's full mined history.
///
/// Preconditions: None.
///
/// Inputs:
/// - `params`: the network parameters.
/// - `receiver`: the receiver whose history `request` asked for.
/// - `request`: the request that the caller answered.
/// - `checked_at`: the last height of the answered range.
///
/// Outputs: `Ok(())`, or one of these errors:
/// - [`SqliteClientError::PqHistoryFilterMismatch`], if `request` is not for mined
///   transactions and all outputs.
/// - [`SqliteClientError::ChainHeightUnknown`], if the wallet knows no chain tip.
/// - [`SqliteClientError::DbError`], if a statement fails.
///
/// Side effects: if `request` starts at or before the first unchecked height of `receiver`,
/// as [`history_requests`] computes it, and the answered range ends after that height, records
/// the history of `receiver` as checked up to the lower of `checked_at` and the chain tip.
/// Otherwise records nothing. If NU8 does not activate on the network, records nothing.
pub(crate) fn complete_history_request<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    receiver: PqP2shReceiver,
    request: TransactionsInvolvingAddress,
    checked_at: BlockHeight,
) -> Result<(), SqliteClientError> {
    if request.tx_status_filter() != &TransactionStatusFilter::Mined
        || request.output_status_filter() != &OutputStatusFilter::All
    {
        return Err(SqliteClientError::PqHistoryFilterMismatch);
    }
    let Some(nu8_activation) = nu8_activation(params) else {
        return Ok(());
    };
    let chain_tip = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    let end = checked_at.min(chain_tip) + 1;
    let receiver_bytes = receiver.to_bytes();
    // A response may extend the contiguous range or repeat a range already completed. A
    // response starting after the first unchecked block cannot advance progress, even if it
    // found a coin. The account birthday may have moved since the request was issued.
    conn.execute(
        concat!(
            "UPDATE addresses AS a SET pq_history_end = :end
             FROM accounts account
             WHERE account.id = a.account_id
             AND a.cached_pq_p2sh_receiver = :receiver
             AND :start <= ",
            pq_history_start!(),
            " AND :end > ",
            pq_history_start!(),
        ),
        named_params![
            ":receiver": &receiver_bytes[..],
            ":start": u32::from(request.block_range_start()),
            ":end": u32::from(end),
            ":nu8_activation": u32::from(nu8_activation),
        ],
    )?;
    Ok(())
}

/// Stores post-quantum P2SH receivers of an account at consecutive key indices.
///
/// Preconditions: each receiver relates to its key index as
/// [`WalletWrite::store_pq_p2sh_receivers`] requires.
///
/// Inputs:
/// - `conn`: the transaction that holds every write, so that a caller can make this operation
///   atomic with others.
/// - `account_id`: the account.
/// - `start`: the key index of the first receiver in `receivers`.
/// - `receivers`: the receivers at consecutive key indices from `start`.
///
/// Outputs: `Ok(())`, or one of these errors:
/// - [`SqliteClientError::PqReceiverGap`], if `start` lies after the first key index of the
///   account without a stored receiver.
/// - [`SqliteClientError::PqReceiverMismatch`], if a receiver differs from the one stored at its
///   key index.
/// - [`SqliteClientError::PqReceiverConflict`], if a receiver is already stored at another key
///   index or for another account, including a receiver that `receivers` holds twice.
/// - [`SqliteClientError::AddressGeneration`] with
///   [`AddressGenerationError::DiversifierSpaceExhausted`], if the key indices of `receivers` run
///   past [`PqKeyIndex::MAX`].
/// - The errors of [`provisioned_len`], and [`SqliteClientError::DbError`] if a statement fails.
///
/// Side effects: inserts an unexposed row in [`KeyScope::PqExternal`] for each receiver at a
/// key index without a stored receiver. After an error, some rows may remain in `conn`; the
/// caller must roll the transaction back.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
///
/// [`WalletWrite::store_pq_p2sh_receivers`]: zcash_client_backend::data_api::WalletWrite::store_pq_p2sh_receivers
pub(crate) fn store_receivers<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_id: AccountRef,
    start: PqKeyIndex,
    receivers: &[PqP2shReceiver],
) -> Result<(), SqliteClientError> {
    let provisioned_end = provisioned_len(conn, account_id)?;
    if start.to_u32() > provisioned_end {
        return Err(SqliteClientError::PqReceiverGap {
            // `provisioned_end < start`, so `provisioned_end` is a key index.
            provisioned_end: PqKeyIndex::from_u32(provisioned_end).ok_or_else(|| {
                SqliteClientError::CorruptedData(format!(
                    "Post-quantum P2SH receiver count {provisioned_end}"
                ))
            })?,
            start,
        });
    }

    let mut stmt_stored = conn.prepare_cached(
        "SELECT cached_pq_p2sh_receiver FROM addresses
         WHERE account_id = :account_id AND key_scope = :key_scope AND pq_key_index = :key_index",
    )?;
    let mut stmt_conflict =
        conn.prepare_cached("SELECT 1 FROM addresses WHERE cached_pq_p2sh_receiver = :receiver")?;
    let mut stmt_insert = conn.prepare_cached(
        "INSERT INTO addresses (
            account_id, key_scope, diversifier_index_be, address, receiver_flags,
            pq_key_index, cached_pq_p2sh_receiver
         ) VALUES (
            :account_id, :key_scope, :diversifier_index_be, :address, :receiver_flags,
            :key_index, :receiver
         )",
    )?;

    for (offset, receiver) in receivers.iter().enumerate() {
        let key_index = u32::try_from(offset)
            .ok()
            .and_then(|offset| start.to_u32().checked_add(offset))
            .and_then(PqKeyIndex::from_u32)
            .ok_or(SqliteClientError::AddressGeneration(
                AddressGenerationError::DiversifierSpaceExhausted,
            ))?;
        let receiver_bytes = receiver.to_bytes();

        let stored: Option<Vec<u8>> = stmt_stored
            .query_row(
                named_params![
                    ":account_id": account_id.0,
                    ":key_scope": KeyScope::PqExternal.encode(),
                    ":key_index": key_index.to_u32(),
                ],
                |row| row.get(0),
            )
            .optional()?;
        match stored {
            Some(stored) if stored == receiver_bytes => continue,
            Some(_) => return Err(SqliteClientError::PqReceiverMismatch(key_index)),
            None => {}
        }

        let conflict = stmt_conflict
            .query_row(named_params![":receiver": &receiver_bytes[..]], |_| Ok(()))
            .optional()?;
        if conflict.is_some() {
            return Err(SqliteClientError::PqReceiverConflict(key_index));
        }

        let address = UnifiedAddress::from_pq_p2sh_receiver(
            #[cfg(feature = "orchard")]
            None,
            *receiver,
            None,
            None,
        );
        stmt_insert.execute(named_params![
            ":account_id": account_id.0,
            ":key_scope": KeyScope::PqExternal.encode(),
            ":diversifier_index_be": encode_diversifier_index_be(DiversifierIndex::from(key_index.to_u32())),
            ":address": address.encode(params),
            ":receiver_flags": ReceiverFlags::from(&address).bits(),
            ":key_index": key_index.to_u32(),
            ":receiver": &receiver_bytes[..],
        ])?;
    }
    Ok(())
}

/// Returns the account that stores `receiver` at key index 0, if any.
pub(crate) fn account_for_first_receiver(
    conn: &rusqlite::Connection,
    receiver: &PqP2shReceiver,
) -> Result<Option<AccountRef>, SqliteClientError> {
    let receiver_bytes = receiver.to_bytes();
    let account_id = conn
        .query_row(
            "SELECT account_id FROM addresses
             WHERE key_scope = :key_scope
             AND pq_key_index = :key_index
             AND cached_pq_p2sh_receiver = :receiver",
            named_params![
                ":key_scope": KeyScope::PqExternal.encode(),
                ":key_index": PqKeyIndex::ZERO.to_u32(),
                ":receiver": &receiver_bytes[..],
            ],
            |row| row.get(0).map(AccountRef),
        )
        .optional()?;
    Ok(account_id)
}

pub(crate) fn receiver_for_index(
    conn: &rusqlite::Connection,
    account: AccountUuid,
    index: PqKeyIndex,
) -> Result<Option<PqP2shReceiver>, SqliteClientError> {
    let encoded: Option<Vec<u8>> = conn
        .query_row(
            "SELECT addresses.cached_pq_p2sh_receiver FROM addresses
             JOIN accounts ON accounts.id = addresses.account_id
             WHERE accounts.uuid = :account
             AND addresses.key_scope = :key_scope
             AND addresses.pq_key_index = :index",
            named_params![
                ":account": account.0,
                ":key_scope": KeyScope::PqExternal.encode(),
                ":index": index.to_u32(),
            ],
            |row| row.get(0),
        )
        .optional()?;
    encoded.as_deref().map(decode_receiver).transpose()
}

pub(crate) fn address_metadata(
    conn: &rusqlite::Connection,
    account: AccountUuid,
    receiver: &PqP2shReceiver,
    gap_limit: NonZeroU32,
) -> Result<Option<TransparentAddressMetadata>, SqliteClientError> {
    let receiver = receiver.to_bytes();
    let row = conn
        .query_row(
            "SELECT addresses.account_id, pq_key_index, exposed_at_height,
                    transparent_receiver_next_check_time
             FROM addresses JOIN accounts ON accounts.id = addresses.account_id
             WHERE accounts.uuid = :account AND cached_pq_p2sh_receiver = :receiver",
            named_params![":account": account.0, ":receiver": receiver.as_slice()],
            |row| {
                let account = row.get(0).map(AccountRef)?;
                let index = row.get::<_, i64>(1)?;
                let exposure = row.get::<_, Option<u32>>(2)?;
                let next_check = row.get::<_, Option<i64>>(3)?;
                Ok((account, index, exposure, next_check))
            },
        )
        .optional()?;
    let Some((account, index, exposed_at, next_check)) = row else {
        return Ok(None);
    };
    let index = decode_key_index::<PqKeyIndex>(index)?;
    let exposure = match exposed_at {
        None => Exposure::Unknown,
        Some(_) => receiver_exposure(
            watch_window(conn, account, gap_limit)?.as_ref(),
            index,
            exposed_at,
            gap_limit,
        ),
    };
    let next_check = next_check.map(decode_epoch_seconds).transpose()?;
    Ok(Some(TransparentAddressMetadata::pq_p2sh(
        index, exposure, next_check,
    )))
}

pub(crate) fn register_spending_key(
    conn: &rusqlite::Transaction<'_>,
    account: AccountRef,
    index: PqKeyIndex,
    public_key: PublicKey,
    mode: KeyMode,
) -> Result<(), SqliteClientError> {
    let receiver = pq_receiver(&public_key).to_bytes();
    let mode_conflicts: bool = conn.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM addresses
             WHERE account_id = :account AND pq_key_mode <> :mode
         )",
        named_params![":account": account.0, ":mode": mode.to_byte()],
        |row| row.get(0),
    )?;
    if mode_conflicts {
        return Err(SqliteClientError::PqSpendingKeyModeMismatch(index));
    }

    let updated = conn.execute(
        "UPDATE addresses SET pq_public_key = :key, pq_key_mode = :mode
         WHERE account_id = :account AND pq_key_index = :index
         AND cached_pq_p2sh_receiver = :receiver
         AND (pq_public_key IS NULL OR pq_public_key = :key)",
        named_params![
            ":account": account.0,
            ":index": index.to_u32(),
            ":receiver": receiver.as_slice(),
            ":key": public_key.as_bytes().as_slice(),
            ":mode": mode.to_byte(),
        ],
    )?;
    if updated == 0 {
        return Err(SqliteClientError::PqSpendingKeyMismatch(index));
    }
    Ok(())
}

/// Answers the post-quantum receiver request of each account that `seed` derives: registers the
/// missing public keys of the account's stored receivers, and derives, stores and registers the
/// receivers that [`receiver_request`] names for the account.
///
/// - Preconditions: the wallet database is fully migrated.
/// - Inputs: `conn` holds the write. `params` names the network. `gap_limits` gives the size of
///   the ZIP 333 window ([`GapLimits::pq_external`]). `seed` is the wallet seed.
/// - Outputs: `Ok(())`, or the errors of [`provision_requested_receivers`]. A seed that is not
///   a ZIP 32 seed derives no account, and changes nothing.
/// - Side effects: those of [`provision_requested_receivers`], for each account whose
///   `hd_seed_fingerprint` is the fingerprint of `seed` and that is not a zcashd legacy account.
///   After an error, some rows may remain in `conn`; the caller must roll the transaction back.
#[cfg(feature = "pq-transparent")]
pub(crate) fn provision_requested_receivers_for_seed<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    seed: &secrecy::SecretVec<u8>,
) -> Result<(), SqliteClientError> {
    use secrecy::ExposeSecret;
    use zcash_keys::keys::transparent::pq::SeedPqSigner;

    let Ok(signer) = SeedPqSigner::new(secrecy::SecretVec::new(seed.expose_secret().clone()))
    else {
        return Ok(());
    };

    // A zcashd legacy account has a `zcashd_legacy_address_index` other than -1. Several such
    // accounts can share one ZIP 32 account index, and so one ZIP 333 key.
    let mut stmt_accounts = conn.prepare(
        "SELECT id, hd_account_index FROM accounts
         WHERE hd_seed_fingerprint = :fingerprint
         AND hd_account_index IS NOT NULL
         AND zcashd_legacy_address_index = -1",
    )?;
    let accounts = stmt_accounts
        .query_map(
            named_params![":fingerprint": signer.seed_fingerprint().to_bytes()],
            |row| Ok((AccountRef(row.get(0)?), row.get::<_, u32>(1)?)),
        )?
        .collect::<Result<Vec<_>, _>>()?;

    for (account_id, account_index) in accounts {
        let account_index = zip32::AccountId::try_from(account_index).map_err(|_| {
            SqliteClientError::CorruptedData(format!(
                "Invalid ZIP 32 account index {account_index}"
            ))
        })?;
        provision_requested_receivers(
            conn,
            params,
            gap_limits,
            account_id,
            account_index,
            &signer,
        )?;
    }
    Ok(())
}

/// Registers the public keys of an account's stored post-quantum receivers that lack one, and
/// derives, stores and registers the receivers that [`receiver_request`] names for the account.
///
/// - Preconditions: `signer` holds the seed that derives `account_id` at the ZIP 32 account
///   index `account_index`.
/// - Inputs: `conn` holds the write. `params` names the network. `gap_limits` gives the size of
///   the ZIP 333 window ([`GapLimits::pq_external`]). `account_id` and `account_index` name the
///   account. `signer` derives the keys.
/// - Outputs: `Ok(())`, or the errors of [`account_key_mode`], [`watch_window`],
///   [`register_stored_receiver_keys`], [`receiver_request`], [`derive_public_key`],
///   [`store_receivers`] and [`register_spending_key`].
/// - Side effects: all in the key mode of [`account_key_mode`]. First, the side effects of
///   [`register_stored_receiver_keys`] for the key indices up to the last index that the account
///   watches ([`last_watched_index`] of its [`watch_window`]). Then,
///   if the account has a receiver request, stores the receiver of each requested key index
///   with [`store_receivers`], and registers its public key with [`register_spending_key`].
///   After an error, some rows may remain in `conn`; the caller must roll the transaction back.
#[cfg(feature = "pq-transparent")]
pub(crate) fn provision_requested_receivers<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account_id: AccountRef,
    account_index: zip32::AccountId,
    signer: &zcash_keys::keys::transparent::pq::SeedPqSigner,
) -> Result<(), SqliteClientError> {
    let mode = account_key_mode(conn, account_id)?;
    let derive = |index| derive_public_key(params, account_index, signer, mode, index);

    // An account provisioned from the seed has a full viewing key, so it is not incoming-only.
    let last_watched = last_watched_index(
        false,
        watch_window(conn, account_id, gap_limits.pq_external())?.as_ref(),
    );
    register_stored_receiver_keys(conn, account_id, last_watched, mode, derive)?;

    let Some(request) = receiver_request(conn, account_id, gap_limits.pq_external())? else {
        return Ok(());
    };
    let keys = (request.start().to_u32()..=request.end().to_u32())
        .map(|index| {
            let index = PqKeyIndex::from_u32(index).ok_or_else(|| {
                SqliteClientError::CorruptedData(format!("Invalid post-quantum key index {index}"))
            })?;
            Ok((index, derive(index)?))
        })
        .collect::<Result<Vec<_>, SqliteClientError>>()?;

    let receivers = keys
        .iter()
        .map(|(_, public_key)| pq_receiver(public_key))
        .collect::<Vec<_>>();
    store_receivers(conn, params, account_id, *request.start(), &receivers)?;
    for (index, public_key) in keys {
        register_spending_key(conn, account_id, index, public_key, mode)?;
    }
    Ok(())
}

/// Returns the key mode in which the wallet registers new post-quantum keys of an account.
///
/// - Preconditions: None.
/// - Inputs: `account_id` names the account.
/// - Outputs: the key mode that a post-quantum row of the account records, or the default
///   mode if no row records one. Returns [`SqliteClientError::CorruptedData`] if the recorded
///   mode is invalid, and [`SqliteClientError::DbError`] if the query fails.
/// - Side effects: None.
#[cfg(feature = "pq-transparent")]
fn account_key_mode(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
) -> Result<KeyMode, SqliteClientError> {
    conn.query_row(
        "SELECT pq_key_mode FROM addresses
         WHERE account_id = :account_id AND pq_key_mode IS NOT NULL
         LIMIT 1",
        named_params![":account_id": account_id.0],
        |row| row.get::<_, u8>(0),
    )
    .optional()?
    .map(|byte| {
        KeyMode::from_byte(byte).ok_or_else(|| {
            SqliteClientError::CorruptedData(format!("Invalid post-quantum key mode {byte}"))
        })
    })
    .transpose()
    .map(Option::unwrap_or_default)
}

/// Derives the public key of an account's external post-quantum receiver at a key index.
///
/// - Preconditions: None.
/// - Inputs: `params` names the network. `account_index` is the ZIP 32 account index of the
///   account. `signer` holds the seed. `mode` is the key mode. `index` is the key index.
/// - Outputs: the public key at [`PqKeyOrigin::zip333`]`(network, account_index, External,
///   index, Scheme::BONSAI, mode)`, or [`SqliteClientError::KeyDerivationError`] if `signer`
///   cannot derive it.
/// - Side effects: None.
#[cfg(feature = "pq-transparent")]
fn derive_public_key<P: consensus::Parameters>(
    params: &P,
    account_index: zip32::AccountId,
    signer: &zcash_keys::keys::transparent::pq::SeedPqSigner,
    mode: KeyMode,
    index: PqKeyIndex,
) -> Result<PublicKey, SqliteClientError> {
    let origin = PqKeyOrigin::zip333(
        params.network_type(),
        account_index,
        zip32::Scope::External,
        index,
        Scheme::BONSAI,
        mode,
    );
    signer
        .public_key(&origin)
        .map_err(|_| SqliteClientError::KeyDerivationError(account_index))
}

/// Returns the key index and the receiver of each stored external post-quantum receiver of an
/// account that has no registered public key, up to a key index.
///
/// - Preconditions: None.
/// - Inputs: `account_id` names the account. `last` is the greatest key index to return.
/// - Outputs: the receivers in key index order. Returns [`SqliteClientError::CorruptedData`] if
///   a stored key index or receiver is invalid, and [`SqliteClientError::DbError`] if the query
///   fails.
/// - Side effects: None.
#[cfg(feature = "pq-transparent")]
fn unregistered_receivers(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
    last: PqKeyIndex,
) -> Result<Vec<(PqKeyIndex, PqP2shReceiver)>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT pq_key_index, cached_pq_p2sh_receiver FROM addresses
         WHERE account_id = :account_id AND key_scope = :key_scope
         AND pq_key_index <= :last AND pq_public_key IS NULL
         ORDER BY pq_key_index",
    )?;
    let rows = stmt
        .query_map(
            named_params![
                ":account_id": account_id.0,
                ":key_scope": KeyScope::PqExternal.encode(),
                ":last": last.to_u32(),
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(index, receiver)| {
            Ok((
                decode_key_index::<PqKeyIndex>(index)?,
                decode_receiver(&receiver)?,
            ))
        })
        .collect()
}

/// Registers the public key of each stored external post-quantum receiver of an account that
/// has none, where `derive` yields that receiver's key.
///
/// - Preconditions: None.
/// - Inputs: `account_id` names the account. `last` is the greatest key index to visit.
///   `mode` is the key mode to register. `derive` returns the public key at a key index.
/// - Outputs: `Ok(())`, or the errors of [`unregistered_receivers`], of `derive` and of
///   [`register_spending_key`].
/// - Side effects: for each receiver of [`unregistered_receivers`], registers the public key
///   that `derive` returns with [`register_spending_key`] if that key derives the receiver.
///   Otherwise, leaves the receiver without a key and logs a warning. After an error, some
///   keys may remain registered in `conn`; the caller must roll the transaction back.
#[cfg(feature = "pq-transparent")]
fn register_stored_receiver_keys(
    conn: &rusqlite::Transaction,
    account_id: AccountRef,
    last: PqKeyIndex,
    mode: KeyMode,
    derive: impl Fn(PqKeyIndex) -> Result<PublicKey, SqliteClientError>,
) -> Result<(), SqliteClientError> {
    for (index, receiver) in unregistered_receivers(conn, account_id, last)? {
        let public_key = derive(index)?;
        if pq_receiver(&public_key) == receiver {
            register_spending_key(conn, account_id, index, public_key, mode)?;
        } else {
            tracing::warn!(
                "The seed derives a different post-quantum receiver at key index {} of account \
                 {:?} than the stored one; the stored receiver stays without a key.",
                index.to_u32(),
                account_id,
            );
        }
    }
    Ok(())
}

/// Returns the public key and the [ZIP 333] key origin of each post-quantum spending key
/// registered for an account, ordered by key index.
///
/// Preconditions: None.
///
/// Inputs:
/// - `conn`: the database connection.
/// - `network`: the network of the wallet.
/// - `account`: the account.
///
/// Outputs: one entry for each external receiver of the account with a registered public key.
/// Each entry holds the public key and the origin [`PqKeyOrigin::zip333`]`(network,
/// zip32_account, External, index, Scheme::BONSAI, mode)`. In that origin:
/// - `zip32_account` is the ZIP 32 account index of the account;
/// - `index` is the key index of the receiver;
/// - `mode` is the key mode registered with the public key.
///
/// The errors are:
/// - [`SqliteClientError::AccountUnknown`] if the wallet has no such account;
/// - [`SqliteClientError::UnknownZip32Derivation`] if the wallet stores no ZIP 32 account
///   index for the account;
/// - [`SqliteClientError::CorruptedData`] if a stored account index, key index, public key or
///   key mode is invalid;
/// - [`SqliteClientError::DbError`] if the query fails.
///
/// Side effects: None.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
pub(crate) fn spending_key_origins(
    conn: &rusqlite::Connection,
    network: NetworkType,
    account: AccountUuid,
) -> Result<Vec<(PublicKey, PqKeyOrigin)>, SqliteClientError> {
    // The left join yields a row for an account without registered keys, so the query
    // distinguishes an unknown account from an account without registered keys.
    let mut stmt = conn.prepare_cached(
        "SELECT accounts.hd_account_index, addresses.pq_key_index,
                addresses.pq_public_key, addresses.pq_key_mode
         FROM accounts
         LEFT JOIN addresses
             ON addresses.account_id = accounts.id
             AND addresses.key_scope = :key_scope
             AND addresses.pq_public_key IS NOT NULL
         WHERE accounts.uuid = :account
         ORDER BY addresses.pq_key_index",
    )?;
    let rows = stmt
        .query_map(
            named_params![
                ":key_scope": KeyScope::PqExternal.encode(),
                ":account": account.0,
            ],
            |row| {
                let account_index = row.get::<_, Option<u32>>(0)?;
                let key_index = row.get::<_, Option<i64>>(1)?;
                let public_key = row.get::<_, Option<Vec<u8>>>(2)?;
                let mode = row.get::<_, Option<u8>>(3)?;
                Ok((account_index, key_index, public_key, mode))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;

    let (account_index, _, _, _) = rows.first().ok_or(SqliteClientError::AccountUnknown)?;
    let zip32_account = account_index
        .ok_or(SqliteClientError::UnknownZip32Derivation)
        .and_then(|index| {
            zip32::AccountId::try_from(index).map_err(|_| {
                SqliteClientError::CorruptedData("ZIP-32 account ID is out of range.".to_string())
            })
        })?;

    rows.into_iter()
        .filter_map(|(_, key_index, public_key, mode)| {
            key_index.map(|key_index| (key_index, public_key, mode))
        })
        .map(|(key_index, public_key, mode)| {
            let invalid = || {
                SqliteClientError::CorruptedData(format!(
                    "Invalid registered post-quantum spending key at key index {key_index}"
                ))
            };
            let index = decode_key_index::<PqKeyIndex>(key_index)?;
            let public_key = public_key
                .and_then(|bytes| PublicKey::from_bytes(&bytes).ok())
                .ok_or_else(invalid)?;
            let mode = mode.and_then(KeyMode::from_byte).ok_or_else(invalid)?;
            let origin = PqKeyOrigin::zip333(
                network,
                zip32_account,
                zip32::Scope::External,
                index,
                Scheme::BONSAI,
                mode,
            );
            Ok((public_key, origin))
        })
        .collect()
}

/// Answers the post-quantum receiver request of a new account from the seed that derives it.
///
/// - Preconditions: `seed` derives the account `account_id` at the ZIP 32 account index
///   `account_index`.
/// - Inputs: `conn` holds the write. `params` names the network. `gap_limits` gives the size of
///   the ZIP 333 window ([`GapLimits::pq_external`]). `account_id` and `account_index` name the
///   account, and `seed` is the seed that derives it.
/// - Outputs: `Ok(())`, [`SqliteClientError::BadAccountData`] if the length of `seed` is not
///   between 32 and 252 bytes, or the errors of [`provision_requested_receivers`].
/// - Side effects: those of [`provision_requested_receivers`]. Under the initial restrictions of
///   ZIP 333 (a window of size 1), it stores the receiver at key index 0 and registers its
///   public key in the regular key mode. After an error, some rows may remain in `conn`; the
///   caller must roll the transaction back.
#[cfg(feature = "pq-transparent")]
pub(crate) fn provision_new_account<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account_id: AccountRef,
    seed: &secrecy::SecretVec<u8>,
    account_index: zip32::AccountId,
) -> Result<(), SqliteClientError> {
    use secrecy::ExposeSecret;
    use zcash_keys::keys::transparent::pq::SeedPqSigner;

    let signer =
        SeedPqSigner::new(secrecy::SecretVec::new(seed.expose_secret().clone())).map_err(|_| {
            SqliteClientError::BadAccountData(
                "Seed must be between 32 and 252 bytes in length.".to_owned(),
            )
        })?;
    provision_requested_receivers(conn, params, gap_limits, account_id, account_index, &signer)
}

/// Returns the wallet account that stores `receiver`, if any.
pub(crate) fn account_for_receiver(
    conn: &rusqlite::Connection,
    receiver: &PqP2shReceiver,
) -> Result<Option<AccountUuid>, SqliteClientError> {
    let receiver_bytes = receiver.to_bytes();
    Ok(conn
        .prepare_cached(
            "SELECT accounts.uuid FROM addresses
             JOIN accounts ON accounts.id = addresses.account_id
             WHERE addresses.cached_pq_p2sh_receiver = :receiver",
        )?
        .query_row(named_params![":receiver": &receiver_bytes[..]], |row| {
            row.get(0).map(AccountUuid)
        })
        .optional()?)
}

/// Stores the post-quantum P2SH receivers that an account's UIVK carries, from key index 0.
///
/// Preconditions: `uivk` is the UIVK of the account.
///
/// Inputs: `conn`, `account_id`, `uivk`: the transaction, the account and its UIVK.
///
/// Outputs: `Ok(())` if the UIVK carries no list, or the result of [`store_receivers`] for the
/// receivers of its list from [`PqKeyIndex::ZERO`]. A list that extends the stored receivers
/// adds the further receivers; a list that disagrees with a stored receiver fails with
/// [`SqliteClientError::PqReceiverMismatch`].
///
/// Side effects: those of [`store_receivers`].
pub(crate) fn store_uivk_receivers<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_id: AccountRef,
    uivk: &UnifiedIncomingViewingKey,
) -> Result<(), SqliteClientError> {
    match uivk.pq_p2sh() {
        Some(list) => {
            let receivers = list.receivers().collect::<Vec<_>>();
            store_receivers(conn, params, account_id, PqKeyIndex::ZERO, &receivers)
        }
        None => Ok(()),
    }
}

/// Issues the first unissued post-quantum P2SH address in the [ZIP 333] issue window of an
/// account, and records it as issued at the chain tip before returning it.
///
/// The issue window is [`Window::compute`] applied to the key indices of the account in
/// [`KeyScope::PqExternal`] whose receivers have received a settled payment, that is, a payment
/// with [`SETTLEMENT_DEPTH`] confirmations at the chain tip. Its size is
/// [`GapLimits::pq_external`].
///
/// Preconditions: None.
///
/// Inputs:
/// - `conn`: the transaction that holds the write, so that a caller can make this operation
///   atomic with others.
/// - `params`: the network parameters used to encode the address.
/// - `gap_limits`: the gap limits of the wallet.
/// - `account`: the account.
///
/// Outputs: the post-quantum-only Unified Address that the wallet stores for the issued key
/// index, and that key index. A receiver that matches the UIVK's list at its key index
/// inherits the key's expiry bounds. Returns an error in these cases:
/// - [`SqliteClientError::ChainHeightUnknown`], if the wallet knows no chain tip.
/// - [`SqliteClientError::PqReceiversNotProvisioned`], if each stored receiver in the window is
///   issued or has received an output, and the window holds key indices
///   without a stored receiver; the error holds those key indices.
/// - [`SqliteClientError::PqWindowFull`], if each key index of the window has a stored receiver
///   that is issued or has received an output; the error holds the key indices of the window.
/// - [`SqliteClientError::AddressGeneration`] with
///   [`AddressGenerationError::DiversifierSpaceExhausted`], if the index space is exhausted.
/// - [`SqliteClientError::CorruptedData`], if the selected row has an invalid key index or receiver.
/// - The errors of [`used_key_indices`] and [`provisioned_len`], and
///   [`SqliteClientError::DbError`] if a statement fails.
///
/// Side effects: stores the issued address encoding and sets its exposure height to the chain
/// tip in the same update. The function writes nothing when it returns an error.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
/// [`SETTLEMENT_DEPTH`]: zcash_keys::keys::transparent::window::SETTLEMENT_DEPTH
pub(crate) fn issue_address<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account: &Account,
) -> Result<(UnifiedAddress, PqKeyIndex), SqliteClientError> {
    let account_id = account.internal_id();
    let chain_tip = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    let window = issue_window(conn, gap_limits, account_id, chain_tip)?;

    let mut stmt_candidate = conn.prepare_cached(
        "SELECT a.id, a.pq_key_index, a.cached_pq_p2sh_receiver
         FROM addresses a
         WHERE a.account_id = :account_id
         AND a.key_scope = :key_scope
         AND a.pq_key_index BETWEEN :first AND :last
         AND a.exposed_at_height IS NULL
         AND NOT EXISTS (
             SELECT 1 FROM addresses ext
             WHERE ext.account_id = a.account_id
             AND ext.key_scope = :external_key_scope
             AND ext.diversifier_index_be = a.diversifier_index_be
             AND ext.exposed_at_height IS NOT NULL
             AND (ext.receiver_flags & :pq_p2sh_flag) != 0
         )
         -- Unmined received outputs also make a receiver issued.
         AND NOT EXISTS (SELECT 1 FROM transparent_received_outputs rn WHERE rn.address_id = a.id)
         AND NOT EXISTS (SELECT 1 FROM sapling_received_notes rn WHERE rn.address_id = a.id)
         AND NOT EXISTS (SELECT 1 FROM orchard_received_notes rn WHERE rn.address_id = a.id)
         AND NOT EXISTS (SELECT 1 FROM ironwood_received_notes rn WHERE rn.address_id = a.id)
         ORDER BY a.pq_key_index
         LIMIT 1",
    )?;
    let candidate: Option<(i64, i64, Vec<u8>)> = stmt_candidate
        .query_row(
            named_params![
                ":account_id": account_id.0,
                ":key_scope": KeyScope::PqExternal.encode(),
                ":external_key_scope": KeyScope::EXTERNAL.encode(),
                ":pq_p2sh_flag": ReceiverFlags::PQ_P2SH.bits(),
                ":first": window.start().to_u32(),
                ":last": window.last().to_u32(),
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    let Some((row_id, key_index, receiver_bytes)) = candidate else {
        let (_, missing) = window.split_at_provisioned(provisioned_len(conn, account_id)?);
        return Err(match missing {
            Some(indices) => SqliteClientError::PqReceiversNotProvisioned(indices),
            None => SqliteClientError::PqWindowFull(window.indices()),
        });
    };
    let key_index = decode_key_index::<PqKeyIndex>(key_index)?;
    let receiver = decode_receiver(&receiver_bytes)?;
    let ua = pq_only_address(account, key_index, receiver);

    conn.execute(
        "UPDATE addresses SET address = :address, exposed_at_height = :height WHERE id = :id",
        named_params![
            ":address": ua.encode(params),
            ":height": u32::from(chain_tip),
            ":id": row_id,
        ],
    )?;
    Ok((ua, key_index))
}

/// Returns the [ZIP 333] issue window of the external post-quantum key scope of an account.
///
/// Preconditions: None.
///
/// Inputs: `gap_limits`: the gap limits of the wallet. `account_id`: the account.
/// `chain_tip`: the chain tip of the wallet.
///
/// Outputs: [`Window::compute`] applied to the key indices of the account in
/// [`KeyScope::PqExternal`] whose receivers have received a payment with [`SETTLEMENT_DEPTH`]
/// confirmations at `chain_tip`, with the size [`GapLimits::pq_external`]. Returns an
/// [`AddressGenerationError::DiversifierSpaceExhausted`] error if the index space is exhausted,
/// and the errors of [`used_key_indices`].
///
/// Side effects: None.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
/// [`SETTLEMENT_DEPTH`]: zcash_keys::keys::transparent::window::SETTLEMENT_DEPTH
fn issue_window(
    conn: &rusqlite::Connection,
    gap_limits: &GapLimits,
    account_id: AccountRef,
    chain_tip: BlockHeight,
) -> Result<Window<PqKeyIndex>, SqliteClientError> {
    let settled: BTreeSet<PqKeyIndex> = match settled_at_or_below(chain_tip) {
        Some(height) => used_key_indices(conn, account_id, KeyScope::PqExternal, Some(height))?,
        None => BTreeSet::new(),
    };
    Window::compute(&settled, gap_limits.pq_external()).ok_or(SqliteClientError::AddressGeneration(
        AddressGenerationError::DiversifierSpaceExhausted,
    ))
}

/// Returns the post-quantum-only Unified Address of `receiver` at `key_index` of `account`.
///
/// The address inherits the expiry bounds of the account's UIVK if `receiver` is the entry of
/// the UIVK's post-quantum P2SH list at `key_index`, and has no expiry bounds otherwise.
fn pq_only_address(
    account: &Account,
    key_index: PqKeyIndex,
    receiver: PqP2shReceiver,
) -> UnifiedAddress {
    let uivk = account.uivk();
    let listed_receiver = uivk.pq_p2sh().and_then(|list| {
        let index = usize::try_from(key_index.to_u32()).ok()?;
        list.get(index)
    });
    let (expiry_height, expiry_time) = if listed_receiver == Some(receiver) {
        (uivk.expiry_height(), uivk.expiry_time())
    } else {
        (None, None)
    };
    UnifiedAddress::from_pq_p2sh_receiver(
        #[cfg(feature = "orchard")]
        None,
        receiver,
        expiry_height,
        expiry_time,
    )
}

/// Gives out the post-quantum-only Unified Address of the receiver that the wallet stores for
/// an account at a key index, and records the receiver as issued.
///
/// The wallet gives out the stored receiver of any key index, also after it has issued that
/// receiver or after a payment to it has moved the issue window. The issue window bounds only
/// [`issue_address`]. A wallet application can therefore keep an account on key index 0, as
/// the initial restrictions of [ZIP 333] require, and is responsible for the key indices that
/// it asks for.
///
/// Preconditions: None.
///
/// Inputs:
/// - `conn`: the transaction that holds the write, so that a caller can make this operation
///   atomic with others.
/// - `params`: the network parameters used to encode the address.
/// - `account`, `key_index`: the account and the key index.
///
/// Outputs: the address, as [`issue_address`] builds it, or one of these errors:
/// - [`SqliteClientError::PqReceiversNotProvisioned`], if the wallet stores no receiver at
///   `key_index`; the error holds the key indices from the first one without a stored receiver
///   through `key_index`.
/// - The errors of [`provisioned_len`] and [`decode_receiver`], and
///   [`SqliteClientError::DbError`] if a statement fails.
///
/// Side effects: stores the address encoding in the receiver's row, and sets its exposure
/// height to the chain tip, or to the account's birthday height if the wallet knows no chain
/// tip, unless the row is already exposed. The function writes nothing when it returns an
/// error.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
pub(crate) fn expose_stored_address<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account: &Account,
    key_index: PqKeyIndex,
) -> Result<UnifiedAddress, SqliteClientError> {
    let account_id = account.internal_id();
    let chain_tip = chain_tip_height(conn)?;
    let stored: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT id, cached_pq_p2sh_receiver FROM addresses
             WHERE account_id = :account_id
             AND key_scope = :key_scope
             AND pq_key_index = :key_index",
            named_params![
                ":account_id": account_id.0,
                ":key_scope": KeyScope::PqExternal.encode(),
                ":key_index": key_index.to_u32(),
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((row_id, receiver_bytes)) = stored else {
        // The stored key indices form a prefix `[0, N)` and `key_index` lies outside it, so
        // `N <= key_index`, and `N` is a key index.
        let first_missing =
            PqKeyIndex::from_u32(provisioned_len(conn, account_id)?).unwrap_or(key_index);
        return Err(SqliteClientError::PqReceiversNotProvisioned(
            first_missing..=key_index,
        ));
    };
    let ua = pq_only_address(account, key_index, decode_receiver(&receiver_bytes)?);
    let exposed_at = chain_tip.unwrap_or(account.birthday());
    conn.execute(
        "UPDATE addresses
         SET address = :address,
             exposed_at_height = COALESCE(exposed_at_height, :height)
         WHERE id = :id",
        named_params![
            ":address": ua.encode(params),
            ":height": u32::from(exposed_at),
            ":id": row_id,
        ],
    )?;
    Ok(ua)
}

/// Decodes a stored post-quantum P2SH receiver, or returns [`SqliteClientError::CorruptedData`]
/// if `bytes` does not have the length of one.
pub(super) fn decode_receiver(bytes: &[u8]) -> Result<PqP2shReceiver, SqliteClientError> {
    let len = bytes.len();
    let bytes = bytes.try_into().map_err(|_| {
        SqliteClientError::CorruptedData(format!(
            "Invalid post-quantum P2SH receiver length: {len}"
        ))
    })?;
    Ok(PqP2shReceiver::from_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use assert_matches::assert_matches;
    use proptest::{collection, prelude::*};
    use rusqlite::{OptionalExtension as _, named_params};
    use transparent::{
        address::{Script, TransparentAddress},
        bundle::{
            Authorized as TransparentAuthorized, Bundle as TransparentBundle, OutPoint, TxIn,
            TxOut,
            pq::{self, bonsai::PublicKey},
            testing::arb_outpoint,
        },
    };
    use zcash_address::unified::{
        Address as AddressContainer, Container as _, Encoding as _, Ivk, MetadataItem,
        PqP2shReceiver, PqP2shReceivers, PqScheme, Receiver, Revision, Typecode, Uitem, Uivk,
        testing::{arb_pq_p2sh_receiver, arb_pq_p2sh_receivers},
    };
    use zcash_client_backend::{
        data_api::{
            Account as _, AccountBirthday, AccountPurpose, AccountSource, Balance, CoinbaseFilter,
            InputSource, OutputStatusFilter, SentTransaction, SentTransactionOutput, TargetValue,
            TransactionDataRequest, TransactionStatusFilter, TransactionsInvolvingAddress,
            TransparentKeyOrigin, WalletRead, WalletTest as _, WalletWrite,
            testing::{TestBuilder, TestState},
            wallet::{
                ConfirmationsPolicy, TargetHeight, decrypt_and_store_transaction,
                input_selection::LockFilter,
            },
        },
        fees::StandardFeeRule,
        wallet::{
            Exposure, Recipient, TransparentAddressMetadata, WalletTransparentCoin,
            WalletTransparentOutput, testing::arb_pq_wallet_output,
        },
    };
    use zcash_keys::{
        address::{Address, TransparentReceiver, UnifiedAddress},
        keys::{
            AddressGenerationError, ReceiverRequirement, ReceiverRequirements,
            UnifiedAddressRequest, UnifiedIncomingViewingKey, UnifiedSpendingKey,
            transparent::{
                pq::{PqKeyIndex, receiver_output},
                window::SETTLEMENT_DEPTH,
            },
        },
    };
    use zcash_primitives::{
        block::BlockHash,
        transaction::{Transaction, TransactionData, TxVersion, fees::zip317},
    };
    use zcash_protocol::{
        PoolType, TxId,
        consensus::{BlockHeight, BranchId, Network, NetworkUpgrade, Parameters as _},
        local_consensus::LocalNetwork,
        value::{MAX_MONEY, ZatBalance, Zatoshis, testing::arb_zatoshis},
        zip315::default_tx_expiry_delta,
    };
    use zip32::DiversifierIndex;

    use crate::{
        AccountUuid, GapLimits,
        error::SqliteClientError,
        testing::{
            BlockCache,
            db::{TestDb, TestDbFactory},
        },
        wallet::{
            KeyScope, ViewingKey, add_account,
            encoding::{TransparentCoinKind, encode_diversifier_index_be},
            transparent::get_wallet_transparent_output,
        },
    };

    #[cfg(feature = "pq-transparent")]
    use {
        secrecy::{ExposeSecret, SecretVec},
        transparent::bundle::pq::{Scheme, bonsai::KeyMode},
        zcash_keys::keys::transparent::pq::{PqKeyOrigin, SeedPqSigner, pq_receiver},
        zip32::Scope,
    };

    #[cfg(feature = "pq-transparent-tests")]
    use {
        crate::testing::db::{test_clock, test_rng},
        core::convert::Infallible,
        sapling::prover::mock::{MockOutputProver, MockSpendProver},
        std::num::NonZeroU32,
        zcash_client_backend::{
            data_api::{
                MaxSpendMode, OutputLockStore, TransactionExpiry,
                error::Error,
                testing::{AddressType, pool::ShieldedPoolTester, sapling::SaplingPoolTester},
                wallet::{
                    LockRequest, ProposeSendMaxErrT, SpendingKeys, create_proposed_transactions,
                    input_selection::{
                        CoinbasePolicy, GreedyInputSelector, LockedInputPolicy, PaymentReceiver,
                        SpendPolicy, TransparentSpendPolicy,
                    },
                    propose_send_max_transfer_with_transparent,
                },
            },
            fees::{
                DustOutputPolicy, TransparentChangePolicy,
                zip317::{SingleOutputChangeStrategy, Zip317FeeRule},
            },
            proposal::{MaxTransactionSize, Proposal, ProposalError},
            proto::proposal,
            wallet::{LockOwner, OutputRef, OvkPolicy},
        },
        zcash_keys::keys::transparent::pq::PqSignError,
        zcash_primitives::transaction::fees::{
            transparent::{
                InputSize, InputView,
                testing::{NU8_SINGLE_KEY_INPUT_ACTIONS, SINGLE_KEY_INPUT_BYTES},
            },
            zip317::{
                marginal_fee,
                testing::{
                    UNECONOMIC_PQ_VALUE, VERSION_SENSITIVE_VALUE, version_sensitive_fee_rule,
                },
            },
        },
        zcash_protocol::{ShieldedPool, consensus::COINBASE_MATURITY_BLOCKS, value::BalanceError},
        zip321::{Payment, TransactionRequest},
    };

    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    use {
        zcash_client_backend::{data_api::wallet::ProposeShieldingErrT, fees::ChangeError},
        zcash_keys::keys::transparent::TransparentKeyScope,
        zcash_protocol::constants::MAX_BLOCK_BYTES,
    };

    #[cfg(all(feature = "pq-transparent-tests", feature = "pczt-tests"))]
    use {
        pczt::roles::{signer::Signer, updater::Updater},
        zcash_client_backend::data_api::wallet::extract_and_store_transaction_from_pczt,
        zcash_protocol::constants::V7_TX_VERSION,
    };

    type TestStateT = TestState<BlockCache, TestDb, LocalNetwork>;

    /// The sequence number of an input that does not use a relative lock time.
    const FINAL_SEQUENCE: u32 = u32::MAX;

    fn receiver(byte: u8) -> PqP2shReceiver {
        PqP2shReceiver::from_parts(PqScheme::BONSAI, [byte; 32])
    }

    fn index(i: u32) -> PqKeyIndex {
        PqKeyIndex::from_u32(i).unwrap()
    }

    /// The Sapling activation height of [`TestBuilder::DEFAULT_NETWORK`], and the NU8 activation
    /// height of [`NU8_NETWORK`].
    const SAPLING_ACTIVATION: BlockHeight = BlockHeight::from_u32(100_000);

    /// A network on which every network upgrade through NU8 activates at [`SAPLING_ACTIVATION`].
    const NU8_NETWORK: LocalNetwork =
        match LocalNetwork::new(&[(NetworkUpgrade::Nu8, SAPLING_ACTIVATION)]) {
            Ok(network) => network,
            Err(_) => panic!("the network's upgrades activate in order"),
        };

    /// The NU8 activation height of [`LATE_NU8_NETWORK`].
    const LATE_NU8_ACTIVATION: BlockHeight = BlockHeight::from_u32(101_000);

    /// A network on which every network upgrade through NU5 activates at [`SAPLING_ACTIVATION`],
    /// and every later network upgrade through NU8 at [`LATE_NU8_ACTIVATION`].
    const LATE_NU8_NETWORK: LocalNetwork = match LocalNetwork::new(&[
        (NetworkUpgrade::Overwinter, BlockHeight::from_u32(1)),
        (NetworkUpgrade::Nu5, SAPLING_ACTIVATION),
        (NetworkUpgrade::Nu8, LATE_NU8_ACTIVATION),
    ]) {
        Ok(network) => network,
        Err(_) => panic!("the network's upgrades activate in order"),
    };

    /// A wallet on [`TestBuilder::DEFAULT_NETWORK`], on which NU8 does not activate, with one
    /// account derived from a seed, whose UIVK has no post-quantum list, and with one scanned
    /// block.
    fn setup() -> TestStateT {
        setup_on(TestBuilder::DEFAULT_NETWORK)
    }

    /// A wallet on `network` with one account derived from a seed and born at the Sapling
    /// activation height, whose UIVK has no post-quantum list, and with one scanned block.
    fn setup_on(network: LocalNetwork) -> TestStateT {
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let (h0, _) = st.generate_empty_block();
        st.scan_cached_blocks(h0, 1);
        st
    }

    /// Counts the post-quantum rows of an account.
    ///
    /// - Preconditions: none.
    /// - Inputs: `st` holds the wallet, and `account_id` names the account.
    /// - Outputs: the number of rows of the account in the external post-quantum key scope.
    /// - Side effects: none.
    fn pq_row_count(st: &TestStateT, account_id: AccountUuid) -> i64 {
        st.wallet()
            .db()
            .conn
            .query_row(
                "SELECT COUNT(*)
                 FROM addresses a
                 JOIN accounts ON accounts.id = a.account_id
                 WHERE accounts.uuid = :account_uuid AND a.key_scope = :key_scope",
                named_params![
                    ":account_uuid": account_id.expose_uuid(),
                    ":key_scope": KeyScope::PqExternal.encode(),
                ],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn stored_receivers(st: &TestStateT, account_id: AccountUuid) -> Vec<PqP2shReceiver> {
        let conn = &st.wallet().db().conn;
        let mut stmt = conn
            .prepare(
                "SELECT a.cached_pq_p2sh_receiver
                 FROM addresses a
                 JOIN accounts ON accounts.id = a.account_id
                 WHERE accounts.uuid = :account_uuid AND a.key_scope = :key_scope
                 ORDER BY a.pq_key_index",
            )
            .unwrap();
        stmt.query_map(
            named_params![
                ":account_uuid": account_id.expose_uuid(),
                ":key_scope": KeyScope::PqExternal.encode(),
            ],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .unwrap()
        .map(|bytes| PqP2shReceiver::from_bytes(bytes.unwrap().try_into().unwrap()))
        .collect()
    }

    /// Imports a view-only account with the given UIVK, or upgrades the account whose UIVK it
    /// subsumes, in one transaction.
    fn try_import_uivk_account(
        st: &mut TestStateT,
        uivk: UnifiedIncomingViewingKey,
    ) -> Result<AccountUuid, SqliteClientError> {
        let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
        st.wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "imported",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    ViewingKey::Incoming(Box::new(uivk)),
                    &birthday,
                    &GapLimits::default(),
                )
            })
            .map(|account| account.id())
    }

    /// Imports a view-only account with the given UIVK.
    fn import_uivk_account(st: &mut TestStateT, uivk: UnifiedIncomingViewingKey) -> AccountUuid {
        try_import_uivk_account(st, uivk).unwrap()
    }

    /// The UIVK of the account derived from the seed `[seed_byte; 32]`, without a post-quantum
    /// list.
    fn seed_uivk(st: &TestStateT, seed_byte: u8) -> UnifiedIncomingViewingKey {
        UnifiedSpendingKey::from_seed(st.network(), &[seed_byte; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
            .to_unified_incoming_viewing_key()
    }

    /// A UIVK whose only item is the post-quantum list `receivers`. Under ZIP 273, a key that
    /// carries the list holds no Sapling or transparent item.
    fn pq_only_uivk(st: &TestStateT, receivers: &[PqP2shReceiver]) -> UnifiedIncomingViewingKey {
        let list = PqP2shReceivers::from_receivers(receivers).unwrap();
        let container =
            Uivk::try_from_items(Revision::R2, vec![Uitem::Data(Ivk::PqP2sh(list))]).unwrap();
        UnifiedIncomingViewingKey::decode(
            st.network(),
            &container.encode(&st.network().network_type()),
        )
        .unwrap()
    }

    /// Imports a view-only account that stores no post-quantum receiver.
    ///
    /// With the `pq-transparent` feature, the wallet stores a receiver at key index 0 of the
    /// test account when the wallet creates the test account. A test of an account without
    /// receivers uses the imported account instead.
    ///
    /// - Preconditions: the wallet holds no account with the UIVK of the seed `[7; 32]`.
    /// - Inputs: `st` holds the wallet.
    /// - Outputs: the ID of the new account, whose UIVK has no post-quantum list.
    /// - Side effects: adds the account to the wallet.
    fn account_without_pq_receivers(st: &mut TestStateT) -> AccountUuid {
        let uivk = seed_uivk(st, 7);
        import_uivk_account(st, uivk)
    }

    /// Returns the receiver that an account stores at key index 0, or `receiver` if the account
    /// stores none there.
    ///
    /// With the `pq-transparent` feature, the wallet stores a receiver at key index 0 of the
    /// test account when the wallet creates the test account. Tests store receivers from key
    /// index 0, and start with the returned receiver.
    ///
    /// - Preconditions: none.
    /// - Inputs: `st` holds the wallet, `account_id` names the account, and `receiver` is the
    ///   receiver to use if the account stores none at key index 0.
    /// - Outputs: the stored receiver at key index 0, or `receiver`.
    /// - Side effects: none.
    fn key_index_zero_receiver_or(
        st: &TestStateT,
        account_id: AccountUuid,
        receiver: PqP2shReceiver,
    ) -> PqP2shReceiver {
        st.wallet()
            .get_pq_receiver_for_index(account_id, PqKeyIndex::ZERO)
            .unwrap()
            .unwrap_or(receiver)
    }

    /// Returns `receivers` with its first receiver replaced by the receiver that an account
    /// stores at key index 0, if the account stores one there.
    ///
    /// - Preconditions: `receivers` is not empty.
    /// - Inputs: `st` holds the wallet, `account_id` names the account, and `receivers` lists
    ///   the receivers to store from key index 0.
    /// - Outputs: the list of receivers to store from key index 0.
    /// - Side effects: none.
    fn from_key_index_zero_receiver(
        st: &TestStateT,
        account_id: AccountUuid,
        receivers: &[PqP2shReceiver],
    ) -> Vec<PqP2shReceiver> {
        let first = key_index_zero_receiver_or(st, account_id, receivers[0]);
        core::iter::once(first)
            .chain(receivers[1..].iter().copied())
            .collect()
    }

    /// Returns `generated`, or, if an account stores a receiver at key index 0, an output that
    /// pays that receiver.
    ///
    /// - Preconditions: `generated` holds a post-quantum coin.
    /// - Inputs: `st` holds the wallet, `account_id` names the account, and `generated` is the
    ///   output to adapt.
    /// - Outputs: `generated` if the account stores no receiver at key index 0. Otherwise, a new
    ///   output. The new output has the outpoint, the value and the mined height of `generated`.
    ///   The new output pays the stored receiver and holds no account data.
    /// - Side effects: none.
    fn paying_key_index_zero_receiver(
        st: &TestStateT,
        account_id: AccountUuid,
        generated: &WalletTransparentOutput<u32>,
    ) -> WalletTransparentOutput<u32> {
        match st
            .wallet()
            .get_pq_receiver_for_index(account_id, PqKeyIndex::ZERO)
            .unwrap()
        {
            None => generated.clone(),
            Some(receiver) => WalletTransparentOutput::from_pq_coin(
                generated.outpoint().clone(),
                receiver_output(&receiver, generated.value()),
                generated.mined_height(),
                None,
                None,
                None,
            ),
        }
    }

    /// Returns the public key that an account registers, or `key` if the account registers
    /// none.
    ///
    /// With the `pq-transparent` feature, the wallet registers the key of the receiver at key
    /// index 0 of the test account when the wallet creates the test account.
    ///
    /// - Preconditions: the account registers no key other than the key at key index 0.
    /// - Inputs: `st` holds the wallet, `account_id` names the account, and `key` is the key to
    ///   use if the account registers none.
    /// - Outputs: the registered key at key index 0, or `key`.
    /// - Side effects: none.
    fn key_index_zero_key_or(
        st: &TestStateT,
        account_id: AccountUuid,
        key: PublicKey,
    ) -> PublicKey {
        let registered = st.wallet().get_pq_spending_key_origins(account_id).unwrap();
        registered
            .first()
            .map_or(key, |(registered_key, _)| *registered_key)
    }

    /// Removes the public key that an account registers at key index 0.
    ///
    /// With the `pq-transparent` feature, the wallet registers the key of the receiver at key
    /// index 0 of the test account when the wallet creates the test account. A test of a
    /// receiver without a registered key removes that key.
    ///
    /// - Preconditions: none.
    /// - Inputs: `st` holds the wallet, and `account_id` names the account.
    /// - Outputs: none.
    /// - Side effects: clears the public key and the key mode of the account's external
    ///   post-quantum row at key index 0, if the row exists.
    fn unregister_key_index_zero(st: &TestStateT, account_id: AccountUuid) {
        st.wallet()
            .db()
            .conn
            .execute(
                "UPDATE addresses SET pq_public_key = NULL, pq_key_mode = NULL
                 WHERE key_scope = :key_scope
                 AND pq_key_index = 0
                 AND account_id = (SELECT id FROM accounts WHERE uuid = :account_uuid)",
                named_params![
                    ":key_scope": KeyScope::PqExternal.encode(),
                    ":account_uuid": account_id.expose_uuid(),
                ],
            )
            .unwrap();
    }

    /// Returns the public key of an account's [ZIP 333] key in the external scope, with the
    /// scheme `Scheme::BONSAI` and the regular key mode.
    ///
    /// - Preconditions: `st` holds a test seed.
    /// - Inputs: `st` holds the wallet and the test seed, `account_index` is the ZIP 32 account
    ///   index of the account that the test seed derives, and `key_index` is the key index.
    /// - Outputs: the public key that [`SeedPqSigner`] derives from the test seed.
    /// - Side effects: none.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333
    #[cfg(feature = "pq-transparent")]
    fn derived_public_key(
        st: &TestStateT,
        account_index: zip32::AccountId,
        key_index: PqKeyIndex,
    ) -> PublicKey {
        let signer = SeedPqSigner::new(SecretVec::new(
            st.test_seed().unwrap().expose_secret().clone(),
        ))
        .unwrap();
        let origin = PqKeyOrigin::zip333(
            st.network().network_type(),
            account_index,
            Scope::External,
            key_index,
            Scheme::BONSAI,
            KeyMode::default(),
        );
        signer.public_key(&origin).unwrap()
    }

    /// Returns the ZIP 32 account index of the test account.
    ///
    /// - Preconditions: `st` holds a test account that a seed derives.
    /// - Inputs: `st` holds the wallet.
    /// - Outputs: the ZIP 32 account index of the test account.
    /// - Side effects: none.
    #[cfg(feature = "pq-transparent-tests")]
    fn test_account_index(st: &TestStateT) -> zip32::AccountId {
        st.test_account()
            .unwrap()
            .account()
            .source()
            .key_derivation()
            .unwrap()
            .account_index()
    }

    /// Records a transparent output paid to the post-quantum row of the account at `key_index`,
    /// in a transaction with id `txid` mined at the chain tip.
    fn record_payment(
        st: &TestStateT,
        account_id: AccountUuid,
        key_index: PqKeyIndex,
        txid: [u8; 32],
        mined: bool,
    ) {
        let conn = &st.wallet().db().conn;
        let (row_id, account_ref, receiver): (i64, i64, Vec<u8>) = conn
            .query_row(
                "SELECT a.id, a.account_id, a.cached_pq_p2sh_receiver
                 FROM addresses a
                 JOIN accounts ON accounts.id = a.account_id
                 WHERE accounts.uuid = :account_uuid AND a.key_scope = :key_scope
                 AND a.pq_key_index = :key_index",
                named_params![
                    ":account_uuid": account_id.expose_uuid(),
                    ":key_scope": KeyScope::PqExternal.encode(),
                    ":key_index": key_index.to_u32(),
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let observed_at = u32::from(st.wallet().chain_height().unwrap().unwrap());
        let mined_at = mined.then_some(observed_at);
        let tx_id: i64 = conn
            .query_row(
                "INSERT INTO transactions (txid, mined_height, min_observed_height)
                 VALUES (:txid, :mined_height, :observed_at)
                 RETURNING id_tx",
                named_params![":txid": &txid[..], ":mined_height": mined_at, ":observed_at": observed_at],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO transparent_received_outputs (
                transaction_id, output_index, account_id, address, coin_kind, script, value_zat,
                address_id
             ) VALUES (
                :tx_id, 0, :account_id, 'unused', :coin_kind, :receiver, 10000, :address_id
             )",
            named_params![
                ":tx_id": tx_id,
                ":account_id": account_ref,
                ":coin_kind": TransparentCoinKind::PqP2sh.encode(),
                ":receiver": receiver,
                ":address_id": row_id,
            ],
        )
        .unwrap();
    }

    #[test]
    fn pq_receiver_request_starts_at_zero_for_an_account_without_receivers() {
        let mut st = setup();
        let account = account_without_pq_receivers(&mut st);
        let request = st
            .wallet()
            .pq_p2sh_receiver_request(account)
            .unwrap()
            .unwrap();
        assert_eq!(request.account_id(), &account);
        assert_eq!(request.indices(), &(index(0)..=index(0)));
    }

    #[test]
    fn stored_receiver_satisfies_the_request() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        assert_eq!(st.wallet().pq_p2sh_receiver_request(account).unwrap(), None);
        assert_eq!(stored_receivers(&st, account), vec![zero]);
    }

    #[test]
    fn mined_payment_to_a_pq_receiver_moves_the_request() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        record_payment(&st, account, index(0), [1; 32], true);
        // The used index 0 moves the watch window of size 1 to index 1.
        let request = st
            .wallet()
            .pq_p2sh_receiver_request(account)
            .unwrap()
            .unwrap();
        assert_eq!(request.indices(), &(index(1)..=index(1)));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(1), &[receiver(1)])
            .unwrap();
        assert_eq!(st.wallet().pq_p2sh_receiver_request(account).unwrap(), None);
    }

    #[test]
    fn receiver_beyond_the_provisioned_end_is_rejected() {
        let mut st = setup();
        let account = account_without_pq_receivers(&mut st);
        assert_matches!(
            st.wallet_mut().store_pq_p2sh_receivers(account, index(1), &[receiver(1)]),
            Err(SqliteClientError::PqReceiverGap { provisioned_end, start })
                if provisioned_end == index(0) && start == index(1)
        );
        assert_eq!(pq_row_count(&st, account), 0);
    }

    #[test]
    fn differing_receiver_is_rejected_and_nothing_is_stored() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        // Index 0 differs from the stored receiver, so the call is refused, and the new
        // receiver at index 1 is not stored either.
        assert_matches!(
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, index(0), &[receiver(9), receiver(1)]),
            Err(SqliteClientError::PqReceiverMismatch(i)) if i == index(0)
        );
        assert_eq!(pq_row_count(&st, account), 1);
        // A call that holds a new receiver at index 2 after a differing receiver at index 1 stores
        // neither.
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(1), &[receiver(1)])
            .unwrap();
        assert_matches!(
            st.wallet_mut().store_pq_p2sh_receivers(
                account,
                index(1),
                &[receiver(8), receiver(2)]
            ),
            Err(SqliteClientError::PqReceiverMismatch(i)) if i == index(1)
        );
        assert_eq!(stored_receivers(&st, account), vec![zero, receiver(1)]);
    }

    #[test]
    fn repeated_receivers_are_ignored() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero, receiver(1)])
            .unwrap();
        assert_eq!(pq_row_count(&st, account), 2);
        assert_eq!(stored_receivers(&st, account), vec![zero, receiver(1)]);
    }

    #[test]
    fn receiver_stored_for_another_account_is_rejected() {
        let mut st = setup();
        let first = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, first, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(first, index(0), &[zero])
            .unwrap();
        let uivk = seed_uivk(&st, 7);
        let second = import_uivk_account(&mut st, uivk);
        assert_matches!(
            st.wallet_mut().store_pq_p2sh_receivers(second, index(0), &[zero]),
            Err(SqliteClientError::PqReceiverConflict(i)) if i == index(0)
        );
        assert_eq!(pq_row_count(&st, first), 1);
        assert_eq!(pq_row_count(&st, second), 0);
    }

    #[test]
    fn receiver_repeated_at_another_index_is_rejected() {
        let mut st = setup();
        let account = account_without_pq_receivers(&mut st);
        assert_matches!(
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, index(0), &[receiver(0), receiver(0)]),
            Err(SqliteClientError::PqReceiverConflict(i)) if i == index(1)
        );
        assert_eq!(pq_row_count(&st, account), 0);
    }

    #[test]
    fn unknown_account_is_rejected() {
        let mut st = setup();
        assert_matches!(
            st.wallet()
                .pq_p2sh_receiver_request(AccountUuid::from_uuid(uuid::Uuid::nil())),
            Err(SqliteClientError::AccountUnknown)
        );
        assert_matches!(
            st.wallet_mut().store_pq_p2sh_receivers(
                AccountUuid::from_uuid(uuid::Uuid::nil()),
                index(0),
                &[receiver(0)]
            ),
            Err(SqliteClientError::AccountUnknown)
        );
    }

    #[test]
    fn store_pq_p2sh_receivers_rolls_back_on_error() {
        let mut st = setup();
        let account = account_without_pq_receivers(&mut st);
        let result = st.wallet_mut().db_mut().transactionally(|wdb| {
            wdb.store_pq_p2sh_receivers(account, index(0), &[receiver(0), receiver(1)])?;
            Err::<(), _>(SqliteClientError::CorruptedData(
                "forced rollback".to_owned(),
            ))
        });
        assert_matches!(result, Err(SqliteClientError::CorruptedData(_)));
        assert_eq!(pq_row_count(&st, account), 0);
    }

    #[test]
    fn account_with_a_uivk_pq_list_has_its_receivers_stored() {
        let mut st = setup();
        let receivers = [receiver(0), receiver(1), receiver(2)];
        let uivk = pq_only_uivk(&st, &receivers);
        let account = import_uivk_account(&mut st, uivk);
        assert_eq!(pq_row_count(&st, account), 3);
        assert_eq!(stored_receivers(&st, account), receivers.to_vec());
        assert_eq!(st.wallet().pq_p2sh_receiver_request(account).unwrap(), None);
    }

    /// Returns the exposure height of the account's row in `key_scope` at diversifier index
    /// `index`. Panics if the wallet stores no such row.
    fn exposure_height(
        st: &TestStateT,
        account_id: AccountUuid,
        key_scope: KeyScope,
        index: u32,
    ) -> Option<u32> {
        stored_exposure_height(st, account_id, key_scope, index).expect("the row is stored")
    }

    /// Returns `Some` of the exposure height of the account's row in `key_scope` at diversifier
    /// index `index`, or `None` if the wallet stores no such row.
    fn stored_exposure_height(
        st: &TestStateT,
        account_id: AccountUuid,
        key_scope: KeyScope,
        index: u32,
    ) -> Option<Option<u32>> {
        st.wallet()
            .db()
            .conn
            .query_row(
                "SELECT a.exposed_at_height
                 FROM addresses a
                 JOIN accounts ON accounts.id = a.account_id
                 WHERE accounts.uuid = :account_uuid AND a.key_scope = :key_scope
                 AND a.diversifier_index_be = :diversifier_index_be",
                named_params![
                    ":account_uuid": account_id.expose_uuid(),
                    ":key_scope": key_scope.encode(),
                    ":diversifier_index_be":
                        encode_diversifier_index_be(DiversifierIndex::from(index)),
                ],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    }

    #[test]
    fn receiver_of_the_exposed_default_address_is_not_reissued() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let account = import_uivk_account(&mut st, uivk);

        // The default address at diversifier index 0 carries the receiver of key index 0, and
        // the account exposed it when the wallet imported the account.
        let default_exposure = exposure_height(&st, account, KeyScope::EXTERNAL, 0);
        assert!(default_exposure.is_some());
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 0), None);
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 1), None);
        assert_eq!(st.wallet().pq_p2sh_receiver_request(account).unwrap(), None);
        assert_matches!(
            st.wallet_mut().get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqWindowFull(range)) if range == (index(0)..=index(0))
        );
    }

    #[test]
    fn exposing_an_address_with_a_pq_receiver_does_not_expose_the_other_address() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let account = import_uivk_account(&mut st, uivk);
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 1), None);

        let address = st
            .wallet_mut()
            .get_address_for_index(
                account,
                DiversifierIndex::from(1u32),
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap();
        assert_eq!(address.pq_p2sh(), Some(&receiver(1)));
        let exposure = exposure_height(&st, account, KeyScope::EXTERNAL, 1);
        assert!(exposure.is_some());
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 1), None);
        assert_matches!(
            st.wallet_mut().get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqWindowFull(range)) if range == (index(0)..=index(0))
        );
    }

    #[test]
    fn receiver_exposed_earlier_keeps_its_exposure_height() {
        const EARLIER_HEIGHT: u32 = 1;
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let account = import_uivk_account(&mut st, uivk);
        st.wallet()
            .db()
            .conn
            .execute(
                "UPDATE addresses SET exposed_at_height = :height
                 WHERE key_scope = :key_scope AND pq_key_index = 1",
                named_params![
                    ":height": EARLIER_HEIGHT,
                    ":key_scope": KeyScope::PqExternal.encode(),
                ],
            )
            .unwrap();

        st.wallet_mut()
            .get_address_for_index(
                account,
                DiversifierIndex::from(1u32),
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap();
        assert!(exposure_height(&st, account, KeyScope::EXTERNAL, 1).unwrap() > EARLIER_HEIGHT);
        assert_eq!(
            exposure_height(&st, account, KeyScope::PqExternal, 1),
            Some(EARLIER_HEIGHT)
        );
    }

    /// A UIVK whose items are the Orchard key of the account derived from the seed
    /// `[seed_byte; 32]` and, if given, the post-quantum list `receivers`.
    #[cfg(feature = "orchard")]
    fn orchard_uivk(
        st: &TestStateT,
        seed_byte: u8,
        receivers: Option<&[PqP2shReceiver]>,
    ) -> UnifiedIncomingViewingKey {
        let orchard_ivk =
            UnifiedSpendingKey::from_seed(st.network(), &[seed_byte; 32], zip32::AccountId::ZERO)
                .unwrap()
                .to_unified_full_viewing_key()
                .orchard()
                .unwrap()
                .to_ivk(zip32::Scope::External);
        let uivk = UnifiedIncomingViewingKey::new(
            None,
            None,
            Some(orchard_ivk),
            vec![],
            None,
            None,
            vec![],
        );
        match receivers {
            Some(receivers) => uivk
                .with_pq_p2sh_receivers(PqP2shReceivers::from_receivers(receivers).unwrap())
                .unwrap(),
            None => uivk,
        }
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn upgrade_to_a_uivk_with_a_longer_list_stores_the_new_receivers() {
        let mut st = setup();
        let uivk = orchard_uivk(&st, 5, Some(&[receiver(0)]));
        let account = import_uivk_account(&mut st, uivk);
        assert_eq!(stored_receivers(&st, account), vec![receiver(0)]);

        let uivk = orchard_uivk(&st, 5, Some(&[receiver(0), receiver(1)]));
        let upgraded = import_uivk_account(&mut st, uivk);
        assert_eq!(upgraded, account);
        assert_eq!(
            stored_receivers(&st, account),
            vec![receiver(0), receiver(1)]
        );
    }

    /// Lists of receivers, as a UIVK carries them, in which no receiver occurs twice.
    fn arb_distinct_pq_p2sh_receivers() -> impl Strategy<Value = Vec<PqP2shReceiver>> {
        arb_pq_p2sh_receivers()
            .prop_map(|list| list.receivers().collect::<Vec<_>>())
            .prop_filter("the receivers are distinct", |list| {
                let encodings = list.iter().map(|receiver| receiver.to_bytes());
                encodings.collect::<BTreeSet<_>>().len() == list.len()
            })
    }

    /// Two lists that hold the same receiver at key index 0, and different receivers at key
    /// index 1.
    fn arb_list_and_changed_list()
    -> impl Strategy<Value = (Vec<PqP2shReceiver>, Vec<PqP2shReceiver>)> {
        const MIN_RECEIVERS: usize = 3;
        arb_distinct_pq_p2sh_receivers()
            .prop_filter("the list holds enough receivers", |list| {
                list.len() >= MIN_RECEIVERS
            })
            .prop_map(|list| {
                let mut changed = list.clone();
                changed.remove(1);
                (list, changed)
            })
    }

    /// A UIVK that adds an Orchard item to a known list upgrades the account, and a shorter
    /// export of that list keeps the known receivers.
    #[cfg(feature = "orchard")]
    #[test]
    fn upgrade_of_a_pq_only_account_with_an_orchard_item_keeps_the_longer_list() {
        let mut st = setup();
        let exp_receivers = vec![receiver(0), receiver(1)];
        let uivk = pq_only_uivk(&st, &exp_receivers);
        let exp_account = import_uivk_account(&mut st, uivk);

        let uivk = orchard_uivk(&st, 5, Some(&exp_receivers[..1]));
        let account = import_uivk_account(&mut st, uivk);

        assert_eq!(account, exp_account);
        assert_eq!(stored_receivers(&st, account), exp_receivers);
        let stored_uivk = st.wallet().get_account(account).unwrap().unwrap().uivk();
        let exp_uivk = orchard_uivk(&st, 5, Some(&exp_receivers));
        assert_eq!(stored_uivk, exp_uivk);

        // An export without the Orchard item holds nothing that the account lacks.
        let uivk = pq_only_uivk(&st, &exp_receivers[..1]);
        let account = import_uivk_account(&mut st, uivk);
        assert_eq!(account, exp_account);
        let stored_uivk = st.wallet().get_account(account).unwrap().unwrap().uivk();
        assert_eq!(stored_uivk, exp_uivk);
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn upgrade_to_a_uivk_whose_list_disagrees_changes_nothing() {
        let mut st = setup();
        let uivk = orchard_uivk(&st, 5, None);
        let account = import_uivk_account(&mut st, uivk);
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
            .unwrap();

        // The UIVK holds no list, so a UIVK with a list subsumes it, but its first receiver
        // differs from the stored one.
        let uivk = orchard_uivk(&st, 5, Some(&[receiver(9)]));
        assert_matches!(
            try_import_uivk_account(&mut st, uivk),
            Err(SqliteClientError::PqReceiverMismatch(i)) if i == index(0)
        );
        assert_eq!(stored_receivers(&st, account), vec![receiver(0)]);
        let stored_uivk = st.wallet().get_account(account).unwrap().unwrap().uivk();
        assert_eq!(stored_uivk.pq_p2sh(), None);

        // A UIVK whose list differs from the list of the account's UIVK does not subsume it.
        let uivk = orchard_uivk(&st, 6, Some(&[receiver(1)]));
        let account = import_uivk_account(&mut st, uivk);
        let uivk = orchard_uivk(&st, 6, Some(&[receiver(2)]));
        assert_matches!(
            try_import_uivk_account(&mut st, uivk),
            Err(SqliteClientError::AccountCollision(id)) if id == account
        );
        assert_eq!(stored_receivers(&st, account), vec![receiver(1)]);
    }

    #[test]
    fn pq_request_without_receivers_reports_the_missing_indices() {
        let mut st = setup();
        let account = account_without_pq_receivers(&mut st);
        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqReceiversNotProvisioned(range))
                if range == (index(0)..=index(0))
        );
    }

    #[test]
    fn pq_request_issues_the_provisioned_receiver_once() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 0), None);

        let (ua, j) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(ua.pq_p2sh(), Some(&zero));
        assert_eq!(j, DiversifierIndex::from(index(0).to_u32()));
        assert!(exposure_height(&st, account, KeyScope::PqExternal, 0).is_some());

        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqWindowFull(range)) if range == (index(0)..=index(0))
        );
    }

    /// Every combination of the `include_change` and `include_standalone` arguments of
    /// `get_transparent_receivers`.
    const RECEIVER_FLAGS: [(bool, bool); 4] =
        [(false, false), (false, true), (true, false), (true, true)];

    /// The transparent receivers of `account` for the given `include_change` and
    /// `include_standalone` arguments, split into the legacy receivers and the post-quantum
    /// P2SH receivers.
    #[allow(clippy::type_complexity)]
    fn split_transparent_receivers(
        st: &TestStateT,
        account: AccountUuid,
        (include_change, include_standalone): (bool, bool),
    ) -> (
        HashMap<TransparentAddress, TransparentAddressMetadata>,
        HashMap<PqP2shReceiver, TransparentAddressMetadata>,
    ) {
        let mut legacy = HashMap::new();
        let mut pq = HashMap::new();
        for (receiver, metadata) in st
            .wallet()
            .get_transparent_receivers(account, include_change, include_standalone)
            .unwrap()
        {
            match receiver {
                TransparentReceiver::Legacy(address) => {
                    legacy.insert(address, metadata);
                }
                TransparentReceiver::PqP2sh(receiver) => {
                    pq.insert(receiver, metadata);
                }
            }
        }
        (legacy, pq)
    }

    #[test]
    fn transparent_receivers_include_the_watched_pq_receivers() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let exp_legacy =
            RECEIVER_FLAGS.map(|flags| split_transparent_receivers(&st, account, flags).0);
        let first = key_index_zero_receiver_or(&st, account, receiver(0));
        // The default watch window holds key index 0 alone, so the wallet does not watch the
        // receiver at key index 1.
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[first, receiver(1)])
            .unwrap();

        let exp_unexposed = TransparentAddressMetadata::pq_p2sh(index(0), Exposure::Unknown, None);
        for (flags, exp_legacy) in RECEIVER_FLAGS.iter().zip(&exp_legacy) {
            let (legacy, pq) = split_transparent_receivers(&st, account, *flags);
            assert_eq!(&legacy, exp_legacy);
            assert_eq!(pq, HashMap::from([(first, exp_unexposed.clone())]));
        }

        st.wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        let chain_tip = st.wallet().chain_height().unwrap().unwrap();
        let exp_exposed = st
            .wallet()
            .get_transparent_address_metadata(account, &first.into())
            .unwrap()
            .unwrap();
        assert_eq!(exp_exposed.pq_key_index(), Some(index(0)));
        assert_matches!(
            exp_exposed.exposure(),
            Exposure::Exposed { at_height, .. } if at_height == chain_tip
        );
        for (flags, exp_legacy) in RECEIVER_FLAGS.iter().zip(&exp_legacy) {
            let (legacy, pq) = split_transparent_receivers(&st, account, *flags);
            assert_eq!(&legacy, exp_legacy);
            assert_eq!(pq, HashMap::from([(first, exp_exposed.clone())]));
        }
    }

    #[test]
    fn transparent_receivers_include_every_stored_pq_receiver_of_an_incoming_viewing_account() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let account = import_uivk_account(&mut st, uivk);

        for flags in RECEIVER_FLAGS {
            let (_, pq) = split_transparent_receivers(&st, account, flags);
            let exp_pq = [receiver(0), receiver(1)]
                .into_iter()
                .map(|receiver| {
                    let metadata = st
                        .wallet()
                        .get_transparent_address_metadata(account, &receiver.into())
                        .unwrap()
                        .unwrap();
                    (receiver, metadata)
                })
                .collect::<HashMap<_, _>>();
            assert_eq!(pq, exp_pq);
            assert_eq!(pq[&receiver(1)].pq_key_index(), Some(index(1)));
        }
    }

    #[test]
    fn payment_to_an_unexposed_receiver_is_not_reissued() {
        for mined in [false, true] {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
            let zero = key_index_zero_receiver_or(&st, account, receiver(0));
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, index(0), &[zero])
                .unwrap();
            record_payment(&st, account, index(0), [2; 32], mined);
            assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 0), None);
            assert_matches!(
                st.wallet_mut()
                    .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
                Err(SqliteClientError::PqWindowFull(range)) if range == (index(0)..=index(0))
            );
        }
    }

    #[test]
    fn all_available_keys_issues_a_pq_only_receiver() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0)]);
        let account = import_uivk_account(&mut st, uivk);
        // Index zero belongs to the exposed default address, so move the issue window.
        record_payment(&st, account, index(0), [3; 32], true);
        let paid_at = st.wallet().chain_height().unwrap().unwrap();
        st.wallet_mut()
            .update_chain_tip(paid_at + (SETTLEMENT_DEPTH - 1))
            .unwrap();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(1), &[receiver(1)])
            .unwrap();
        let (address, index) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .unwrap();
        assert_eq!(index, DiversifierIndex::from(1u32));
        assert_eq!(address.pq_p2sh(), Some(&receiver(1)));
    }

    #[test]
    fn pq_request_with_an_orchard_receiver_is_rejected() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        let request = UnifiedAddressRequest::Custom(
            ReceiverRequirements::ORCHARD
                .with_pq_p2sh(ReceiverRequirement::Require)
                .unwrap(),
        );
        assert_matches!(
            st.wallet_mut().get_next_available_address(account, request),
            Err(SqliteClientError::AddressGeneration(
                AddressGenerationError::ReceiverTypeNotSupported(Typecode::ORCHARD)
            ))
        );
        assert_eq!(pq_row_count(&st, account), 1);
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 0), None);
    }

    #[test]
    fn pq_request_that_allows_an_orchard_receiver_issues_the_pq_only_address() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        let request = UnifiedAddressRequest::Custom(
            ReceiverRequirements::new(
                ReceiverRequirement::Allow,
                ReceiverRequirement::Omit,
                ReceiverRequirement::Omit,
            )
            .unwrap()
            .with_pq_p2sh(ReceiverRequirement::Require)
            .unwrap(),
        );
        let (ua, j) = st
            .wallet_mut()
            .get_next_available_address(account, request)
            .unwrap()
            .unwrap();
        assert_eq!(ua.pq_p2sh(), Some(&zero));
        assert!(!ua.has_orchard());
        assert_eq!(j, DiversifierIndex::from(index(0).to_u32()));
        assert!(exposure_height(&st, account, KeyScope::PqExternal, 0).is_some());
    }

    #[test]
    fn last_generated_pq_address_is_the_last_issued_one() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        assert_eq!(
            st.wallet()
                .get_last_generated_address_matching(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
                .unwrap(),
            None
        );

        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        let (issued, _) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(
            st.wallet()
                .get_last_generated_address_matching(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
                .unwrap(),
            Some(issued)
        );
    }

    #[test]
    fn issued_pq_addresses_inherit_expiry_only_for_uivk_list_receivers() {
        let mut st = setup();
        let expiry_height = BlockHeight::from_u32(1_000_000);
        let expiry_time = 2_000_000_000;
        let list = PqP2shReceivers::from_receivers(&[receiver(0), receiver(1)]).unwrap();
        let container = Uivk::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Ivk::PqP2sh(list)),
                Uitem::Metadata(MetadataItem::ExpiryHeight(expiry_height.into())),
                Uitem::Metadata(MetadataItem::ExpiryTime(expiry_time)),
            ],
        )
        .unwrap();
        let uivk = UnifiedIncomingViewingKey::decode(
            st.network(),
            &container.encode(&st.network().network_type()),
        )
        .unwrap();
        let account = import_uivk_account(&mut st, uivk);
        // The signer supplies the same receiver as the UIVK at index 1 and extends
        // the list of stored receivers at index 2.
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(1), &[receiver(1), receiver(2)])
            .unwrap();

        let request = UnifiedAddressRequest::PQ_P2SH_ONLY;
        for (i, expected_expiry) in [
            (1, (Some(expiry_height), Some(expiry_time))),
            (2, (None, None)),
        ] {
            // Advance past the previous receiver, starting with the exposed default.
            record_payment(&st, account, index(u32::from(i - 1)), [i; 32], true);
            let paid_at = st.wallet().chain_height().unwrap().unwrap();
            st.wallet_mut()
                .update_chain_tip(paid_at + (SETTLEMENT_DEPTH - 1))
                .unwrap();

            let (issued, j) = st
                .wallet_mut()
                .get_next_available_address(account, request)
                .unwrap()
                .unwrap();
            assert_eq!(j, DiversifierIndex::from(u32::from(i)));
            assert_eq!(issued.pq_p2sh(), Some(&receiver(i)));
            assert_eq!(
                (issued.expiry_height(), issued.expiry_time()),
                expected_expiry
            );
            let looked_up = st
                .wallet()
                .get_last_generated_address_matching(account, request)
                .unwrap()
                .unwrap();
            assert_eq!(looked_up.encode(st.network()), issued.encode(st.network()));
        }
    }

    #[test]
    fn last_generated_address_respects_required_orchard() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        st.wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap();
        let both = UnifiedAddressRequest::Custom(
            ReceiverRequirements::ORCHARD
                .with_pq_p2sh(ReceiverRequirement::Require)
                .unwrap(),
        );
        assert_eq!(
            st.wallet()
                .get_last_generated_address_matching(account, both)
                .unwrap(),
            None
        );
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn orchard_pq_external_exposure_does_not_list_a_phantom_pq_only_address() {
        let mut st = setup();
        let uivk = orchard_uivk(&st, 5, Some(&[receiver(0)]));
        let account = import_uivk_account(&mut st, uivk);
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 0), None);
        let listed = st.wallet().list_addresses(account).unwrap();
        assert!(
            listed
                .iter()
                .any(|info| matches!(info.address(), Address::Unified(ua)
            if ua.has_orchard() && ua.pq_p2sh() == Some(&receiver(0))))
        );
        assert!(
            !listed
                .iter()
                .any(|info| matches!(info.address(), Address::Unified(ua)
            if !ua.has_orchard() && ua.pq_p2sh() == Some(&receiver(0))))
        );
        assert_eq!(
            st.wallet()
                .get_last_generated_address_matching(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
                .unwrap(),
            None
        );
        let both = UnifiedAddressRequest::Custom(
            ReceiverRequirements::ORCHARD
                .with_pq_p2sh(ReceiverRequirement::Require)
                .unwrap(),
        );
        assert!(
            st.wallet()
                .get_last_generated_address_matching(account, both)
                .unwrap()
                .unwrap()
                .has_orchard()
        );
    }

    /// Returns the number of times that the listed addresses of the account include `address`.
    fn listed_count(st: &TestStateT, account: AccountUuid, address: &UnifiedAddress) -> usize {
        let encoded = address.encode(st.network());
        st.wallet()
            .list_addresses(account)
            .unwrap()
            .iter()
            .filter(|info| info.address().encode(st.network()) == encoded)
            .count()
    }

    #[test]
    fn issued_pq_address_is_listed_once() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        let (ua, _) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(listed_count(&st, account, &ua), 1);
    }

    #[test]
    fn address_of_a_pq_only_uivk_is_listed_once() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let (default_address, _) = uivk
            .default_address(UnifiedAddressRequest::AllAvailableKeys)
            .unwrap();
        let account = import_uivk_account(&mut st, uivk);

        // The external row and the post-quantum row at index 0 both hold the default address.
        assert_eq!(listed_count(&st, account, &default_address), 1);

        let address = st
            .wallet_mut()
            .get_address_for_index(
                account,
                DiversifierIndex::from(1u32),
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap();
        assert_eq!(listed_count(&st, account, &address), 1);
    }

    #[test]
    fn address_issued_from_a_pq_row_and_shown_by_index_is_listed_once() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let account = import_uivk_account(&mut st, uivk);
        // The default address showed the receiver of key index 0. A settled payment to that
        // receiver moves the issue window to key index 1.
        record_payment(&st, account, index(0), [4; 32], true);
        let paid_at = st.wallet().chain_height().unwrap().unwrap();
        st.wallet_mut()
            .update_chain_tip(paid_at + (SETTLEMENT_DEPTH - 1))
            .unwrap();

        let (issued, _) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        // The external row at diversifier index 1 now holds the address of the issued
        // post-quantum row, and both rows are exposed.
        let shown = st
            .wallet_mut()
            .get_address_for_index(
                account,
                DiversifierIndex::from(1u32),
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap();
        assert_eq!(shown, issued);
        assert!(exposure_height(&st, account, KeyScope::EXTERNAL, 1).is_some());
        assert!(exposure_height(&st, account, KeyScope::PqExternal, 1).is_some());
        assert_eq!(listed_count(&st, account, &issued), 1);
    }

    #[test]
    fn last_generated_address_of_a_pq_only_account_is_its_exposed_default_address() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let (default_address, _) = uivk
            .default_address(UnifiedAddressRequest::AllAvailableKeys)
            .unwrap();
        let account = import_uivk_account(&mut st, uivk);

        // The wallet exposed the default address when it imported the account. The external row
        // holds that address; the post-quantum row of the same receiver is not exposed.
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 0), None);
        for request in [
            UnifiedAddressRequest::AllAvailableKeys,
            UnifiedAddressRequest::PQ_P2SH_ONLY,
        ] {
            assert_eq!(
                st.wallet()
                    .get_last_generated_address_matching(account, request)
                    .unwrap(),
                Some(default_address.clone())
            );
        }
    }

    #[test]
    fn settled_payment_to_the_last_stored_receiver_requests_the_next_one() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        st.wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        record_payment(&st, account, index(0), [1; 32], true);
        let paid_at = st.wallet().chain_height().unwrap().unwrap();

        // At this tip, the payment has `SETTLEMENT_DEPTH` confirmations, so the issue window
        // moves to index 1, for which the wallet stores no receiver.
        st.wallet_mut()
            .update_chain_tip(paid_at + (SETTLEMENT_DEPTH - 1))
            .unwrap();
        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqReceiversNotProvisioned(range))
                if range == (index(1)..=index(1))
        );
        let request = st
            .wallet()
            .pq_p2sh_receiver_request(account)
            .unwrap()
            .unwrap();
        assert_eq!(request.indices(), &(index(1)..=index(1)));
    }

    #[test]
    fn settled_payment_to_an_issued_pq_receiver_moves_the_issue_window() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero, receiver(1)])
            .unwrap();
        let (ua, _) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(ua.pq_p2sh(), Some(&zero));

        record_payment(&st, account, index(0), [1; 32], true);
        let paid_at = st.wallet().chain_height().unwrap().unwrap();

        // The payment has one confirmation, so the issue window stays at index 0.
        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqWindowFull(range)) if range == (index(0)..=index(0))
        );

        // At this tip, the payment has `SETTLEMENT_DEPTH` confirmations.
        st.wallet_mut()
            .update_chain_tip(paid_at + (SETTLEMENT_DEPTH - 1))
            .unwrap();
        let (ua, j) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(ua.pq_p2sh(), Some(&receiver(1)));
        assert_eq!(j, DiversifierIndex::from(index(1).to_u32()));
    }

    /// Requests the post-quantum-only address of the account at key index `key_index` with
    /// `get_address_for_index`, as a wallet application that keeps the account on key index 0
    /// does.
    fn address_at(
        st: &mut TestStateT,
        account: AccountUuid,
        key_index: u32,
    ) -> Result<Option<UnifiedAddress>, SqliteClientError> {
        st.wallet_mut().get_address_for_index(
            account,
            DiversifierIndex::from(key_index),
            UnifiedAddressRequest::PQ_P2SH_ONLY,
        )
    }

    /// Records a payment to the receiver of the account at `key_index`, and moves the chain tip
    /// so that the payment has `SETTLEMENT_DEPTH` confirmations.
    fn settle_payment(st: &mut TestStateT, account: AccountUuid, key_index: PqKeyIndex) {
        record_payment(st, account, key_index, [1; 32], true);
        let paid_at = st.wallet().chain_height().unwrap().unwrap();
        st.wallet_mut()
            .update_chain_tip(paid_at + (SETTLEMENT_DEPTH - 1))
            .unwrap();
    }

    #[test]
    fn key_index_zero_is_given_out_again_after_it_was_issued() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        let (exp_address, _) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        let exp_exposure_height = exposure_height(&st, account, KeyScope::PqExternal, 0);
        let issued_at = st.wallet().chain_height().unwrap().unwrap();
        st.wallet_mut().update_chain_tip(issued_at + 1).unwrap();

        let address = address_at(&mut st, account, 0).unwrap();

        assert_eq!(address, Some(exp_address));
        // Giving the receiver out again keeps the height at which the wallet first exposed it.
        assert_eq!(
            exposure_height(&st, account, KeyScope::PqExternal, 0),
            exp_exposure_height
        );
    }

    #[test]
    fn key_index_zero_is_given_out_after_a_settled_payment_moves_the_issue_window() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero, receiver(1)])
            .unwrap();
        st.wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        settle_payment(&mut st, account, index(0));

        let address = address_at(&mut st, account, 0).unwrap().unwrap();

        assert_eq!(address.pq_p2sh(), Some(&zero));
        // The issue window still slides: the next issued receiver is that of key index 1.
        let (next, j) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(next.pq_p2sh(), Some(&receiver(1)));
        assert_eq!(j, DiversifierIndex::from(index(1).to_u32()));
    }

    #[test]
    fn key_index_zero_is_given_out_after_a_payment_to_it_that_the_wallet_did_not_issue() {
        // A wallet restored from its seed finds a settled payment to key index 0, which it has
        // not issued, so the issue window lies at key index 1.
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        settle_payment(&mut st, account, index(0));
        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqReceiversNotProvisioned(range))
                if range == (index(1)..=index(1))
        );

        let address = address_at(&mut st, account, 0).unwrap().unwrap();

        assert_eq!(address.pq_p2sh(), Some(&zero));
    }

    #[test]
    fn giving_out_key_index_zero_issues_its_receiver() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();

        address_at(&mut st, account, 0).unwrap().unwrap();

        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqWindowFull(range)) if range == (index(0)..=index(0))
        );
    }

    #[test]
    fn a_key_index_in_the_issue_window_is_given_out() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero, receiver(1)])
            .unwrap();
        settle_payment(&mut st, account, index(0));

        let address = address_at(&mut st, account, 1).unwrap().unwrap();

        assert_eq!(address.pq_p2sh(), Some(&receiver(1)));
    }

    #[test]
    fn a_stored_key_index_outside_the_issue_window_is_given_out() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero, receiver(1)])
            .unwrap();

        let address = address_at(&mut st, account, 1).unwrap().unwrap();

        assert_eq!(address.pq_p2sh(), Some(&receiver(1)));
        // The issue window still lies at key index 0, so `get_next_available_address` issues
        // the receiver of key index 0 next.
        let (next, j) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(next.pq_p2sh(), Some(&zero));
        assert_eq!(j, DiversifierIndex::from(index(0).to_u32()));
    }

    #[test]
    fn a_key_index_without_a_stored_receiver_is_not_provisioned() {
        let mut st = setup();
        let account = account_without_pq_receivers(&mut st);

        let result = address_at(&mut st, account, 0);

        assert_matches!(
            result,
            Err(SqliteClientError::PqReceiversNotProvisioned(range))
                if range == (index(0)..=index(0))
        );
    }

    #[test]
    fn a_request_for_key_index_zero_that_requires_orchard_is_refused() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let zero = key_index_zero_receiver_or(&st, account, receiver(0));
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[zero])
            .unwrap();
        let request = UnifiedAddressRequest::Custom(
            ReceiverRequirements::ORCHARD
                .with_pq_p2sh(ReceiverRequirement::Require)
                .unwrap(),
        );

        let result =
            st.wallet_mut()
                .get_address_for_index(account, DiversifierIndex::from(0u32), request);

        assert_matches!(
            result,
            Err(SqliteClientError::AddressGeneration(
                AddressGenerationError::ReceiverTypeNotSupported(Typecode::ORCHARD)
            ))
        );
    }

    #[test]
    fn pq_receiver_of_the_default_address_of_an_imported_account_is_not_issued_again() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let account = import_uivk_account(&mut st, uivk);
        // The default address of the account exposed the receiver of key index 0, and the issue
        // window of size 1 holds only that index until a payment to it settles.
        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqWindowFull(range)) if range == (index(0)..=index(0))
        );
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 1), None);
    }

    /// The post-quantum P2SH receiver that `output` pays.
    fn paid_receiver<A>(output: &WalletTransparentOutput<A>) -> PqP2shReceiver {
        match output.recipient() {
            TransparentReceiver::PqP2sh(receiver) => receiver,
            TransparentReceiver::Legacy(_) => panic!("the output pays a legacy receiver"),
        }
    }

    /// The coin of `output` at the same outpoint, mined at the chain tip, without the account
    /// data that only the wallet knows.
    fn received_at_tip(
        st: &TestStateT,
        output: &WalletTransparentOutput<u32>,
    ) -> WalletTransparentOutput<AccountUuid> {
        let WalletTransparentCoin::Pq(coin) = output.coin() else {
            panic!("the output holds a legacy coin");
        };
        let outpoint = output.outpoint().clone();
        let receiver = paid_receiver(output);
        let mined_height = st.wallet().chain_height().unwrap();
        WalletTransparentOutput::from_pq_parts(
            outpoint,
            coin.clone(),
            receiver,
            mined_height,
            None,
            None,
            None,
        )
        .unwrap()
    }

    /// A V7 transaction, mined at `expiry_height` or below, that spends the PQ output at
    /// `prevout`, which is outside the wallet, and pays all of its value to `coin`.
    fn pq_payment(
        prevout: OutPoint,
        coin: pq::Output<Zatoshis>,
        expiry_height: BlockHeight,
    ) -> Transaction {
        pq_input_transaction(prevout, vec![], vec![coin], expiry_height)
    }

    /// A V7 transaction that spends `prevout` with a PQ input and pays the given outputs.
    fn pq_input_transaction(
        prevout: OutPoint,
        legacy_outputs: Vec<TxOut<Zatoshis>>,
        pq_outputs: Vec<pq::Output<Zatoshis>>,
        expiry_height: BlockHeight,
    ) -> Transaction {
        let value = legacy_outputs
            .iter()
            .map(TxOut::value)
            .chain(pq_outputs.iter().map(pq::Output::value))
            .sum::<Option<_>>()
            .unwrap();
        let input = pq::Input::new(prevout.clone(), Script::default(), FINAL_SEQUENCE).unwrap();
        let bundle = TransparentBundle::from_parts(
            vec![],
            legacy_outputs,
            vec![input],
            pq_outputs,
            TransparentAuthorized,
        );
        transparent_payment(bundle, &prevout, value, expiry_height)
    }

    /// Builds a transparent-only V7 fixture with a single input of known value.
    fn transparent_payment(
        bundle: TransparentBundle<TransparentAuthorized, Zatoshis>,
        prevout: &OutPoint,
        input_value: Zatoshis,
        expiry_height: BlockHeight,
    ) -> Transaction {
        /// The lock time of a transaction that any block can include.
        const NO_LOCK_TIME: u32 = 0;
        TransactionData::from_parts_v7(
            BranchId::Nu8,
            NO_LOCK_TIME,
            expiry_height,
            ZatBalance::zero(),
            |outpoint| (outpoint == prevout).then_some(input_value),
            Zatoshis::ZERO,
            Zatoshis::ZERO,
            Some(bundle),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap()
    }

    /// The height of the block after the chain tip.
    fn next_height(st: &TestStateT) -> TargetHeight {
        TargetHeight::from(st.wallet().chain_height().unwrap().unwrap() + 1)
    }

    /// The balance of `receiver`, with the origin of its key, under the minimum
    /// confirmations policy.
    fn receiver_balance(
        st: &TestStateT,
        account: AccountUuid,
        receiver: PqP2shReceiver,
    ) -> Option<(TransparentKeyOrigin, Balance)> {
        let target_height = next_height(st);
        st.wallet()
            .get_transparent_balances(account, target_height, ConfirmationsPolicy::MIN)
            .unwrap()
            .remove(&TransparentReceiver::from(receiver))
    }

    fn coin_count(st: &TestStateT) -> i64 {
        st.wallet()
            .db()
            .conn
            .query_row(
                "SELECT COUNT(*) FROM transparent_received_outputs",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// The largest amount by which a generated value exceeds the fee threshold. Four values
    /// of at most this much over the threshold sum to less than [`MAX_MONEY`].
    const MAX_ECONOMIC_EXCESS: u64 = MAX_MONEY / 8;

    /// Generates the amount by which a value exceeds the fee threshold.
    fn arb_economic_excess() -> impl Strategy<Value = Zatoshis> {
        (1..=MAX_ECONOMIC_EXCESS).prop_map(|excess| Zatoshis::from_u64(excess).unwrap())
    }

    /// Returns the value `excess` above the fee threshold at `target_height`, which is
    /// economically relevant.
    fn economic_value(st: &TestStateT, target_height: TargetHeight, excess: Zatoshis) -> Zatoshis {
        let threshold = zip317::marginal_fee(st.network(), BlockHeight::from(target_height));
        (threshold + excess).unwrap()
    }

    /// The index of the output that pays the other account in a [`CreatedPayment`]: after the
    /// legacy output and the output to the sender's own PQ receiver.
    const OTHER_OUTPUT_INDEX: u32 = 2;

    /// A transaction that the test account creates from one legacy coin. It pays a legacy
    /// output to the sender, then a PQ output each to a receiver of the sender, a receiver of
    /// another account, and a receiver of no account, all of `output_value`.
    struct CreatedPayment {
        sender: AccountUuid,
        other_account: AccountUuid,
        own: PqP2shReceiver,
        other: PqP2shReceiver,
        prevout: OutPoint,
        mined_height: Option<BlockHeight>,
        target_height: TargetHeight,
        tx: Transaction,
        outputs: Vec<SentTransactionOutput<AccountUuid>>,
        pq_outputs: [pq::Output<Zatoshis>; 3],
        output_value: Zatoshis,
        input_value: Zatoshis,
    }

    impl CreatedPayment {
        /// Stores the receivers and the spent coin in `st`, and builds the transaction. The
        /// receivers must be distinct. If the test account stores a receiver at key index 0,
        /// that receiver replaces the first of `receivers`, and the test account no longer
        /// registers its key.
        fn new(
            st: &mut TestStateT,
            receivers: [PqP2shReceiver; 3],
            prevout: OutPoint,
            output_excess: Zatoshis,
        ) -> Self {
            let sender = st.test_account().unwrap().id();
            let own = key_index_zero_receiver_or(st, sender, receivers[0]);
            unregister_key_index_zero(st, sender);
            let receivers = [own, receivers[1], receivers[2]];
            let [own, other, unowned] = receivers;
            st.wallet_mut()
                .store_pq_p2sh_receivers(sender, PqKeyIndex::ZERO, &[own])
                .unwrap();
            let other_uivk = pq_only_uivk(st, &[other]);
            let other_account = import_uivk_account(st, other_uivk);
            let legacy_address = st
                .wallet()
                .get_transparent_receivers(sender, false, false)
                .unwrap()
                .keys()
                .find_map(|receiver| receiver.legacy().copied())
                .unwrap();

            let target_height = next_height(st);
            let output_value = economic_value(st, target_height, output_excess);
            let input_value = (output_value + output_value + output_value + output_value).unwrap();
            let legacy_script = legacy_address.script();
            let input_coin = TxOut::new(input_value, legacy_script.clone().into());
            let mined_height = st.wallet().chain_height().unwrap();
            let input = WalletTransparentOutput::from_parts(
                prevout.clone(),
                input_coin,
                mined_height,
                Some(sender),
                None,
                None,
            )
            .unwrap();
            st.wallet_mut()
                .put_received_transparent_utxo(&input)
                .unwrap();

            let legacy_output = TxOut::new(output_value, legacy_script.into());
            let pq_outputs = receivers.map(|receiver| receiver_output(&receiver, output_value));
            let legacy_input = TxIn::from_parts(prevout.clone(), Script::default(), FINAL_SEQUENCE);
            let bundle = TransparentBundle::from_parts(
                vec![legacy_input],
                vec![legacy_output],
                vec![],
                Vec::from(pq_outputs.clone()),
                TransparentAuthorized,
            );
            let expiry_height = BlockHeight::from(target_height);
            let tx = transparent_payment(bundle, &prevout, input_value, expiry_height);
            let payment_receivers = [
                TransparentReceiver::from(legacy_address),
                TransparentReceiver::from(own),
                TransparentReceiver::from(other),
                TransparentReceiver::from(unowned),
            ];
            let outputs = payment_receivers
                .into_iter()
                .enumerate()
                .map(|(index, receiver)| {
                    let recipient = Recipient::External {
                        recipient_address: Address::from(receiver).to_zcash_address(st.network()),
                        output_pool: PoolType::Transparent,
                    };
                    SentTransactionOutput::from_parts(index, recipient, output_value, None)
                })
                .collect::<Vec<_>>();
            Self {
                sender,
                other_account,
                own,
                other,
                prevout,
                mined_height,
                target_height,
                tx,
                outputs,
                pq_outputs,
                output_value,
                input_value,
            }
        }

        /// The transaction, as the wallet stores it when it is sent.
        fn sent(&self) -> [SentTransaction<'_, AccountUuid>; 1] {
            [SentTransaction::new(
                &self.tx,
                time::OffsetDateTime::UNIX_EPOCH,
                self.target_height,
                self.sender,
                &self.outputs,
                Zatoshis::ZERO,
                core::slice::from_ref(&self.prevout),
            )]
        }
    }

    /// Generates three distinct PQ receivers.
    fn arb_distinct_receivers() -> impl Strategy<Value = [PqP2shReceiver; 3]> {
        prop::array::uniform3(arb_pq_p2sh_receiver())
            .prop_filter("three distinct receivers", |[a, b, c]| {
                a != b && a != c && b != c
            })
    }

    fn pq_history(st: &TestStateT) -> Vec<TransactionsInvolvingAddress> {
        st.wallet()
            .transaction_data_requests()
            .unwrap()
            .into_iter()
            .filter_map(|r| match r {
                TransactionDataRequest::TransactionsInvolvingAddress(request)
                    if matches!(request.address(), TransparentReceiver::PqP2sh(_)) =>
                {
                    Some(request)
                }
                _ => None,
            })
            .collect()
    }

    /// The request for the history of `receiver` over `start..end`, with the given filters.
    fn history_request(
        receiver: TransparentReceiver,
        start: BlockHeight,
        end: BlockHeight,
        tx_status_filter: TransactionStatusFilter,
        output_status_filter: OutputStatusFilter,
    ) -> TransactionsInvolvingAddress {
        let TransactionDataRequest::TransactionsInvolvingAddress(request) =
            TransactionDataRequest::transactions_involving_address(
                receiver,
                start,
                Some(end),
                None,
                tx_status_filter,
                output_status_filter,
            )
        else {
            unreachable!("the constructor returns a `TransactionsInvolvingAddress` request");
        };
        request
    }

    proptest! {
        #[test]
        fn lookup_address_is_a_pq_only_revision_2_unified_address(
            exp_receiver in arb_pq_p2sh_receiver(),
            start in 0..u32::MAX,
        ) {
            let start = BlockHeight::from(start);
            let request = history_request(
                TransparentReceiver::from(exp_receiver),
                start,
                start + 1,
                TransactionStatusFilter::Mined,
                OutputStatusFilter::All,
            );
            for network in [Network::MainNetwork, Network::TestNetwork] {
                let encoded = request.lookup_address(&network).encode();

                let (actual_network, revision, ua) = AddressContainer::decode(&encoded).unwrap();

                prop_assert_eq!(actual_network, network.network_type());
                prop_assert_eq!(revision, Revision::R2);
                let exp_items = [Uitem::Data(Receiver::PqP2sh(exp_receiver))];
                prop_assert_eq!(ua.items_as_parsed(), &exp_items);
            }
        }
    }

    /// The expected delay, in seconds, of a scheduled history check.
    const CHECK_OFFSET_SECONDS: u32 = 30;

    /// A wallet whose test account watches a list of PQ receivers, with its chain tip more than
    /// one default expiry delta past the first height of the receivers' history.
    struct WatchedReceiver {
        st: TestStateT,
        account_id: AccountUuid,
        /// The first receiver of the list.
        receiver: TransparentReceiver,
        birthday: BlockHeight,
        /// The first height of the receivers' history: the later of the account birthday and
        /// the NU8 activation height.
        start: BlockHeight,
        tip: BlockHeight,
    }

    /// Stores `receivers` for the test account of a wallet on `network`, on which NU8 activates,
    /// and moves the chain tip past one default expiry delta from the first height of their
    /// history.
    fn watched_receiver(network: LocalNetwork, receivers: &[PqP2shReceiver]) -> WatchedReceiver {
        let mut st = setup_on(network);
        let account = st.test_account().unwrap();
        let account_id = account.id();
        let birthday = account.birthday().height();
        let receivers = from_key_index_zero_receiver(&st, account_id, receivers);
        st.wallet_mut()
            .store_pq_p2sh_receivers(account_id, PqKeyIndex::ZERO, &receivers)
            .unwrap();
        let nu8_activation = network.activation_height(NetworkUpgrade::Nu8).unwrap();
        let start = birthday.max(nu8_activation);
        let expiry_delta = default_tx_expiry_delta(BranchId::for_height(&network, start));
        let tip = start + 2 * expiry_delta;
        st.wallet_mut().update_chain_tip(tip).unwrap();
        WatchedReceiver {
            st,
            account_id,
            receiver: TransparentReceiver::from(receivers[0]),
            birthday,
            start,
            tip,
        }
    }

    /// Completes every PQ history request until the wallet makes none.
    fn complete_all_history(st: &mut TestStateT) {
        loop {
            let requests = pq_history(st);
            if requests.is_empty() {
                break;
            }
            for request in requests {
                complete_request(st, request);
            }
        }
    }

    /// The most receivers in a generated imported list.
    const MAX_IMPORTED_RECEIVERS: usize = 8;

    /// Generates a list of at least two distinct receivers, which extends past the default
    /// window.
    fn arb_several_distinct_pq_p2sh_receivers() -> impl Strategy<Value = Vec<PqP2shReceiver>> {
        collection::vec(arb_pq_p2sh_receiver(), 2..=MAX_IMPORTED_RECEIVERS).prop_filter(
            "the receivers are distinct",
            |list| {
                let encodings = list.iter().map(|receiver| receiver.to_bytes());
                encodings.collect::<BTreeSet<_>>().len() == list.len()
            },
        )
    }

    fn complete_request(st: &mut TestStateT, request: TransactionsInvolvingAddress) {
        let last_height = request.block_range_end().unwrap() - 1;
        st.wallet_mut()
            .notify_address_checked(request, last_height)
            .unwrap();
    }

    proptest! {
        // Each case builds a wallet database.
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn pq_receiver_lookup_uses_the_requested_index(receivers in arb_distinct_receivers()) {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
            let [exp_first, exp_second, _] = receivers;
            let exp_first = key_index_zero_receiver_or(&st, account, exp_first);
            let second_index = index(1);
            let unprovisioned_index = index(2);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[exp_first, exp_second])
                .unwrap();

            let wallet = st.wallet();
            let first = wallet
                .get_pq_receiver_for_index(account, PqKeyIndex::ZERO)
                .unwrap();
            let second = wallet.get_pq_receiver_for_index(account, second_index).unwrap();
            let unprovisioned = wallet
                .get_pq_receiver_for_index(account, unprovisioned_index)
                .unwrap();

            prop_assert_eq!(first, Some(exp_first));
            prop_assert_eq!(second, Some(exp_second));
            prop_assert_eq!(unprovisioned, None);
        }

        #[test]
        fn reimport_of_a_prefix_of_the_list_is_accepted(
            exp_list in arb_distinct_pq_p2sh_receivers(),
            prefix_end in any::<prop::sample::Index>(),
        ) {
            let mut st = setup();
            let prefix_len = prefix_end.index(exp_list.len()) + 1;
            let uivk = pq_only_uivk(&st, &exp_list);
            let exp_account = import_uivk_account(&mut st, uivk.clone());

            let prefix_uivk = pq_only_uivk(&st, &exp_list[..prefix_len]);
            let account = import_uivk_account(&mut st, prefix_uivk);

            prop_assert_eq!(account, exp_account);
            prop_assert_eq!(stored_receivers(&st, account), exp_list);
            let stored_uivk = st.wallet().get_account(account).unwrap().unwrap().uivk();
            prop_assert_eq!(stored_uivk, uivk);
        }

        #[test]
        fn reimport_of_a_longer_list_adds_the_new_receivers(
            exp_list in arb_distinct_pq_p2sh_receivers(),
            prefix_end in any::<prop::sample::Index>(),
        ) {
            let mut st = setup();
            let prefix_len = prefix_end.index(exp_list.len()) + 1;
            let prefix_uivk = pq_only_uivk(&st, &exp_list[..prefix_len]);
            let exp_account = import_uivk_account(&mut st, prefix_uivk);

            let uivk = pq_only_uivk(&st, &exp_list);
            let account = import_uivk_account(&mut st, uivk.clone());

            prop_assert_eq!(account, exp_account);
            prop_assert_eq!(stored_receivers(&st, account), exp_list);
            let stored_uivk = st.wallet().get_account(account).unwrap().unwrap().uivk();
            prop_assert_eq!(stored_uivk, uivk);
        }

        #[test]
        fn reimport_of_a_list_with_a_changed_entry_changes_nothing(
            (exp_list, changed_list) in arb_list_and_changed_list(),
        ) {
            let mut st = setup();
            let uivk = pq_only_uivk(&st, &exp_list);
            let exp_account = import_uivk_account(&mut st, uivk.clone());

            let changed_uivk = pq_only_uivk(&st, &changed_list);
            let result = try_import_uivk_account(&mut st, changed_uivk);

            prop_assert!(matches!(
                result, Err(SqliteClientError::AccountCollision(id)) if id == exp_account
            ));
            prop_assert_eq!(stored_receivers(&st, exp_account), exp_list);
            let stored_uivk = st.wallet().get_account(exp_account).unwrap().unwrap().uivk();
            prop_assert_eq!(stored_uivk, uivk);
        }

        #[test]
        fn received_pq_coin_is_counted_but_not_spendable(
            generated in arb_pq_wallet_output::<u32>(prop_oneof![
                Just(Zatoshis::ZERO),
                Just(Zatoshis::const_from_u64(1)),
                arb_zatoshis(),
            ]),
        ) {
            let mut st = setup();
            let exp_account = st.test_account().unwrap().id();
            let generated = paying_key_index_zero_receiver(&st, exp_account, &generated);
            unregister_key_index_zero(&st, exp_account);
            let receiver = paid_receiver(&generated);
            st.wallet_mut()
                .store_pq_p2sh_receivers(exp_account, PqKeyIndex::ZERO, &[receiver])
                .unwrap();
            let exp_receiver = TransparentReceiver::from(receiver);
            let exp_value = generated.value();

            let output = received_at_tip(&st, &generated);
            let outpoint = output.outpoint();
            st.wallet_mut().put_received_transparent_utxo(&output).unwrap();

            // The wallet holds the coin, and does not offer the coin as a spendable output.
            let target_height = next_height(&st);
            let unspent = st
                .wallet()
                .get_unspent_transparent_output(outpoint, target_height)
                .unwrap();
            prop_assert_eq!(unspent, None);
            let stored =
                get_wallet_transparent_output(&st.wallet().db().conn, st.network(), outpoint, None)
                    .unwrap()
                    .unwrap();
            prop_assert_eq!(stored.coin(), generated.coin());
            prop_assert_eq!(stored.recipient(), exp_receiver);
            prop_assert_eq!(stored.recipient_account(), Some(&exp_account));
            prop_assert_eq!(stored.mined_height(), output.mined_height());

            // The balances of the receiver and of the account.
            let threshold = zip317::marginal_fee(st.network(), target_height.into());
            let (exp_pending, exp_uneconomic) = if exp_value <= threshold {
                (Zatoshis::ZERO, exp_value)
            } else {
                (exp_value, Zatoshis::ZERO)
            };
            let balance = receiver_balance(&st, exp_account, receiver);
            if exp_value == Zatoshis::ZERO {
                prop_assert_eq!(balance, None);
            } else {
                let (origin, balance) = balance.unwrap();
                prop_assert_eq!(
                    origin,
                    TransparentKeyOrigin::Pq {
                        scope: zip32::Scope::External
                    }
                );
                prop_assert_eq!(balance.spendable_value(), Zatoshis::ZERO);
                prop_assert_eq!(balance.value_pending_spendability(), exp_pending);
                prop_assert_eq!(balance.uneconomic_value(), exp_uneconomic);
            }
            let summary = st
                .wallet()
                .get_wallet_summary(ConfirmationsPolicy::MIN)
                .unwrap()
                .unwrap();
            let balance = &summary.account_balances()[&exp_account];
            prop_assert_eq!(balance.unshielded_balance(), Balance::ZERO);
            prop_assert_eq!(balance.pq_balance().spendable_value(), Zatoshis::ZERO);
            prop_assert_eq!(balance.pq_balance().value_pending_spendability(), exp_pending);
            prop_assert_eq!(balance.total(), exp_pending);
            prop_assert_eq!(balance.uneconomic_value(), exp_uneconomic);

            // The transaction history.
            let exp_address = Address::from(exp_receiver).encode(st.network());
            let (address, value): (String, u64) = st
                .wallet()
                .db()
                .conn
                .query_row(
                    "SELECT to_address, value FROM v_tx_outputs
                     WHERE txid = :txid AND output_index = :output_index",
                    named_params![":txid": outpoint.hash(), ":output_index": outpoint.n()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            prop_assert_eq!(address, exp_address);
            prop_assert_eq!(value, u64::from(exp_value));

            // Input selection does not cover the coin.
            let selected = st
                .wallet()
                .select_spendable_transparent_outputs(
                    exp_account,
                    target_height,
                    TxVersion::V7,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    None,
                    TargetValue::AtLeast(Zatoshis::const_from_u64(zcash_protocol::value::MAX_MONEY)),
                    usize::MAX,
                    &StandardFeeRule::Zip317,
                    LockFilter::Unfiltered,
                )
                .unwrap();
            prop_assert_eq!(selected, vec![]);
        }

        #[test]
        fn mixed_transparent_balances_keep_legacy_and_pq_separate(
            receiver in arb_pq_p2sh_receiver(),
            pq_outpoint in arb_outpoint(),
            legacy_outpoint in arb_outpoint(),
            pq_excess in arb_economic_excess(),
            legacy_excess in arb_economic_excess(),
        ) {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
            let receiver = key_index_zero_receiver_or(&st, account, receiver);
            unregister_key_index_zero(&st, account);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[receiver])
                .unwrap();
            let target_height = next_height(&st);
            let exp_pq_value = economic_value(&st, target_height, pq_excess);
            let coin = receiver_output(&receiver, exp_pq_value);
            let mined_height = st.wallet().chain_height().unwrap();
            let output = WalletTransparentOutput::from_pq_coin(
                pq_outpoint, coin, mined_height, None, None, None,
            );
            st.wallet_mut().put_received_transparent_utxo(&output).unwrap();

            let legacy_address = st.wallet()
                .get_transparent_receivers(account, false, false)
                .unwrap()
                .keys()
                .find_map(|receiver| receiver.legacy().copied())
                .unwrap();
            let exp_legacy_value = economic_value(&st, target_height, legacy_excess);
            let legacy_coin = TxOut::new(exp_legacy_value, legacy_address.script().into());
            let legacy = WalletTransparentOutput::from_parts(
                legacy_outpoint, legacy_coin, output.mined_height(), Some(account), None, None,
            )
            .unwrap();
            st.wallet_mut().put_received_transparent_utxo(&legacy).unwrap();

            let require_two_confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(2, false);
            for (policy, exp_legacy_spendable, exp_legacy_pending) in [
                (ConfirmationsPolicy::MIN, exp_legacy_value, Zatoshis::ZERO),
                (require_two_confirmations, Zatoshis::ZERO, exp_legacy_value),
            ] {
                let summary = st.wallet().get_wallet_summary(policy).unwrap().unwrap();
                let balance = &summary.account_balances()[&account];
                prop_assert_eq!(balance.unshielded_balance().spendable_value(), exp_legacy_spendable);
                prop_assert_eq!(
                    balance.unshielded_balance().value_pending_spendability(), exp_legacy_pending
                );
                prop_assert_eq!(balance.pq_balance().spendable_value(), Zatoshis::ZERO);
                prop_assert_eq!(balance.pq_balance().value_pending_spendability(), exp_pq_value);
                prop_assert_eq!(Some(balance.total()), exp_legacy_value + exp_pq_value);

                let per_receiver = st.wallet()
                    .get_transparent_balances(account, target_height, policy)
                    .unwrap();
                let (_, pq_balance) = per_receiver[&TransparentReceiver::from(receiver)];
                prop_assert_eq!(&pq_balance, balance.pq_balance());
            }
        }

        #[test]
        fn storing_a_send_rolls_back_when_a_pq_receipt_fails(
            receivers in arb_distinct_receivers(),
            prevout in arb_outpoint(),
            output_excess in arb_economic_excess(),
        ) {
            let mut st = setup();
            let payment = CreatedPayment::new(&mut st, receivers, prevout, output_excess);
            let exp_input_value = payment.input_value;
            // Reject the receipt for the other account, after the send and the sender's
            // receipt are written.
            st.wallet().db().conn.execute_batch(&format!(
                "CREATE TEMP TRIGGER reject_second_pq_receipt
                 BEFORE INSERT ON transparent_received_outputs
                 WHEN NEW.output_index = {OTHER_OUTPUT_INDEX}
                 BEGIN SELECT RAISE(ABORT, 'reject second PQ receipt'); END;"
            )).unwrap();

            let result = st.wallet_mut().db_mut().store_transactions_to_be_sent(&payment.sent());

            prop_assert!(matches!(
                result,
                Err(SqliteClientError::DbError(rusqlite::Error::SqliteFailure(_, Some(message))))
                    if message == "reject second PQ receipt"
            ));
            prop_assert!(st.wallet().get_transaction(payment.tx.txid()).unwrap().is_none());
            prop_assert_eq!(coin_count(&st), 1);
            let snapshot = st.wallet().db().get_wallet_snapshot(ConfirmationsPolicy::MIN).unwrap().unwrap();
            prop_assert_eq!(
                snapshot.account_balances()[&payment.sender].unshielded_balance().spendable_value(),
                exp_input_value,
            );
        }

        #[test]
        fn storing_a_send_twice_records_its_pq_receipts_once(
            receivers in arb_distinct_receivers(),
            prevout in arb_outpoint(),
            output_excess in arb_economic_excess(),
        ) {
            let mut st = setup();
            let payment = CreatedPayment::new(&mut st, receivers, prevout, output_excess);
            let exp_output_value = payment.output_value;

            st.wallet_mut().db_mut().store_transactions_to_be_sent(&payment.sent()).unwrap();
            st.wallet_mut().db_mut().store_transactions_to_be_sent(&payment.sent()).unwrap();

            // The spent coin, the legacy output, and the outputs to the two accounts' PQ
            // receivers.
            prop_assert_eq!(coin_count(&st), 4);
            let snapshot = st.wallet().db().get_wallet_snapshot(ConfirmationsPolicy::MIN).unwrap().unwrap();
            let require_confirmation = ConfirmationsPolicy::new_symmetrical_unchecked(1, false);
            let strict_snapshot = st.wallet().db().get_wallet_snapshot(require_confirmation).unwrap().unwrap();
            for (account, receiver) in [(payment.sender, payment.own), (payment.other_account, payment.other)] {
                let balances = st.wallet()
                    .get_transparent_balances(account, payment.target_height, require_confirmation)
                    .unwrap();
                let (_, receiver_balance) = balances[&TransparentReceiver::from(receiver)];
                prop_assert_eq!(receiver_balance.spendable_value(), Zatoshis::ZERO);
                prop_assert_eq!(receiver_balance.value_pending_spendability(), exp_output_value);
                prop_assert_eq!(snapshot.account_balances()[&account].pq_balance(), &receiver_balance);
                prop_assert_eq!(strict_snapshot.account_balances()[&account].pq_balance(), &receiver_balance);
            }
        }

        #[test]
        fn store_created_pq_outputs_for_each_wallet_recipient(
            receivers in arb_distinct_receivers(),
            prevout in arb_outpoint(),
            output_excess in arb_economic_excess(),
        ) {
            let mut st = setup();
            let payment = CreatedPayment::new(&mut st, receivers, prevout, output_excess);
            let (sender, other_account) = (payment.sender, payment.other_account);
            let exp_output_value = payment.output_value;
            let exp_input_value = payment.input_value;
            let txid = payment.tx.txid();
            st.wallet_mut().db_mut().store_transactions_to_be_sent(&payment.sent()).unwrap();

            // Observe the output to the other account mined.
            let outpoint = OutPoint::new(<[u8; 32]>::from(txid), OTHER_OUTPUT_INDEX);
            let other_coin = payment.pq_outputs[1].clone();
            let observed = WalletTransparentOutput::from_pq_coin(
                outpoint, other_coin, payment.mined_height, None, None, None,
            );
            st.wallet_mut().put_received_transparent_utxo(&observed).unwrap();

            prop_assert_eq!(coin_count(&st), 4);
            let conn = &st.wallet().db().conn;
            let recorded = conn.prepare(
                "SELECT output_index, from_account_uuid, to_account_uuid, value
                 FROM v_tx_outputs WHERE txid = :txid ORDER BY output_index",
            ).unwrap().query_map(named_params![":txid": txid.as_ref()], |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, uuid::Uuid>(1)?,
                    row.get::<_, Option<uuid::Uuid>>(2)?, row.get::<_, u64>(3)?))
            }).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
            let exp_value = u64::from(exp_output_value);
            prop_assert_eq!(
                recorded,
                vec![
                    (0, sender.expose_uuid(), Some(sender.expose_uuid()), exp_value),
                    (1, sender.expose_uuid(), Some(sender.expose_uuid()), exp_value),
                    (OTHER_OUTPUT_INDEX, sender.expose_uuid(), Some(other_account.expose_uuid()), exp_value),
                    (3, sender.expose_uuid(), None, exp_value),
                ],
            );

            let history = st.wallet().get_tx_history().unwrap();
            let legacy_txid = TxId::from_bytes(*payment.prevout.hash());
            let legacy_receipt = history.iter().find(|row| row.txid() == legacy_txid).unwrap();
            prop_assert_eq!(legacy_receipt.total_received(), exp_input_value);
            prop_assert_eq!(legacy_receipt.pq_spent(), Zatoshis::ZERO);
            prop_assert_eq!(legacy_receipt.pq_received(), Zatoshis::ZERO);
            let sent_rows = history.iter().filter(|row| row.txid() == txid).collect::<Vec<_>>();
            prop_assert_eq!(sent_rows.len(), 2);
            for (account, exp_spent, exp_received) in [
                (sender, exp_input_value, (exp_output_value + exp_output_value).unwrap()),
                (other_account, Zatoshis::ZERO, exp_output_value),
            ] {
                let row = sent_rows.iter().find(|row| row.account_id() == &account).unwrap();
                prop_assert_eq!(row.pq_spent(), Zatoshis::ZERO);
                prop_assert_eq!(row.pq_received(), exp_output_value);
                prop_assert_eq!(row.total_spent(), exp_spent);
                prop_assert_eq!(row.total_received(), exp_received);
                let exp_delta = (ZatBalance::from(exp_received) - ZatBalance::from(exp_spent)).unwrap();
                prop_assert_eq!(row.account_value_delta(), exp_delta);
            }
        }

        #[test]
        fn enhancement_of_a_recorded_pq_coin_stores_its_transaction(
            generated in arb_pq_wallet_output::<u32>(arb_zatoshis()),
            prevout in arb_outpoint(),
        ) {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
            let generated = paying_key_index_zero_receiver(&st, account, &generated);
            let receiver = paid_receiver(&generated);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[receiver])
                .unwrap();
            let WalletTransparentCoin::Pq(coin) = generated.coin() else {
                panic!("the output holds a legacy coin");
            };
            let mined_height = st.wallet().chain_height().unwrap().unwrap();
            let tx = pq_payment(prevout.clone(), coin.clone(), mined_height);
            let exp_txid = tx.txid();
            let output_index = tx
                .transparent_bundle()
                .and_then(|bundle| {
                    bundle.outputs_with_index().find_map(|(index, output)| output.pq().map(|_| index))
                })
                .unwrap();
            let outpoint = OutPoint::new(<[u8; 32]>::from(exp_txid), output_index);
            let output = WalletTransparentOutput::from_pq_parts(
                outpoint, coin.clone(), receiver, Some(mined_height), None, None, None,
            )
            .unwrap();
            st.wallet_mut().put_received_transparent_utxo(&output).unwrap();
            let enhancement = TransactionDataRequest::Enhancement(exp_txid);
            prop_assert!(st.wallet().transaction_data_requests().unwrap().contains(&enhancement));
            let params = *st.network();

            decrypt_and_store_transaction(&params, st.wallet_mut(), &tx, Some(mined_height))
                .unwrap();

            let stored = st.wallet().get_transaction(exp_txid).unwrap();
            prop_assert_eq!(stored.map(|stored| stored.txid()), Some(exp_txid));
            let requests = st.wallet().transaction_data_requests().unwrap();
            prop_assert!(!requests.contains(&enhancement));
            let exp_prevout_request =
                TransactionDataRequest::Enhancement(TxId::from_bytes(*prevout.hash()));
            prop_assert!(requests.contains(&exp_prevout_request));
        }

        #[test]
        fn pq_history_is_requested_to_the_chain_tip_in_one_request(
            receivers in arb_distinct_pq_p2sh_receivers(),
        ) {
            let WatchedReceiver { mut st, account_id, receiver, start, tip, .. } =
                watched_receiver(NU8_NETWORK, &receivers);
            let exp_time = st
                .wallet_mut()
                .schedule_next_check(&receiver, CHECK_OFFSET_SECONDS)
                .unwrap();
            prop_assert!(exp_time.is_some());

            let requests = pq_history(&st);

            prop_assert_eq!(requests.len(), 1);
            let first = &requests[0];
            prop_assert_eq!(first.address(), receiver);
            prop_assert_eq!(first.block_range_start(), start);
            prop_assert_eq!(first.block_range_end(), Some(tip + 1));
            prop_assert_eq!(first.request_at(), exp_time);
            prop_assert_eq!(first.tx_status_filter(), &TransactionStatusFilter::Mined);
            prop_assert_eq!(first.output_status_filter(), &OutputStatusFilter::All);
            prop_assert_eq!(exposure_height(&st, account_id, KeyScope::PqExternal, 0), None);
            prop_assert_eq!(coin_count(&st), 0);

            // After the whole range is checked, the wallet requests no history until the chain
            // tip advances, and then requests only the new blocks.
            complete_request(&mut st, first.clone());
            prop_assert!(pq_history(&st).is_empty());
            st.wallet_mut().update_chain_tip(tip + 1).unwrap();
            let requests = pq_history(&st);
            prop_assert_eq!(requests.len(), 1);
            prop_assert_eq!(requests[0].block_range_start(), tip + 1);
            prop_assert_eq!(requests[0].block_range_end(), Some(tip + 2));
        }

        #[test]
        fn pq_history_of_an_account_born_before_nu8_is_requested_from_nu8_activation(
            receivers in arb_distinct_pq_p2sh_receivers(),
        ) {
            let WatchedReceiver { st, receiver, birthday, tip, .. } =
                watched_receiver(LATE_NU8_NETWORK, &receivers);
            prop_assert!(birthday < LATE_NU8_ACTIVATION);

            let requests = pq_history(&st);

            prop_assert_eq!(requests.len(), 1);
            prop_assert_eq!(requests[0].address(), receiver);
            prop_assert_eq!(requests[0].block_range_start(), LATE_NU8_ACTIVATION);
            prop_assert_eq!(requests[0].block_range_end(), Some(tip + 1));
        }

        #[test]
        fn pq_history_of_an_account_born_before_nu8_is_not_requested_below_the_activation_height(
            receivers in arb_distinct_pq_p2sh_receivers(),
        ) {
            let mut st = setup_on(LATE_NU8_NETWORK);
            let account_id = st.test_account().unwrap().id();
            let receivers = from_key_index_zero_receiver(&st, account_id, &receivers);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account_id, PqKeyIndex::ZERO, &receivers)
                .unwrap();
            st.wallet_mut().update_chain_tip(LATE_NU8_ACTIVATION - 1).unwrap();

            prop_assert!(pq_history(&st).is_empty());

            st.wallet_mut().update_chain_tip(LATE_NU8_ACTIVATION).unwrap();
            let requests = pq_history(&st);
            prop_assert_eq!(requests.len(), 1);
            prop_assert_eq!(requests[0].block_range_start(), LATE_NU8_ACTIVATION);
            prop_assert_eq!(requests[0].block_range_end(), Some(LATE_NU8_ACTIVATION + 1));
        }

        #[test]
        fn pq_history_of_an_account_born_after_nu8_is_requested_from_its_birthday(
            receivers in arb_distinct_pq_p2sh_receivers(),
        ) {
            let mut st = setup_on(NU8_NETWORK);
            let chain_state = st.latest_cached_block().unwrap().chain_state().clone();
            let birthday = AccountBirthday::from_parts(chain_state, None);
            let uivk = pq_only_uivk(&st, &receivers);
            st.wallet_mut().db_mut().transactionally(|wdb| {
                add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "view-only",
                    &AccountSource::Imported { purpose: AccountPurpose::ViewOnly, key_source: None },
                    ViewingKey::Incoming(Box::new(uivk)),
                    &birthday,
                    &GapLimits::default(),
                )
            }).unwrap();
            let exp_start = birthday.height();
            prop_assert!(exp_start > SAPLING_ACTIVATION);
            let tip = exp_start + 1_000;
            st.wallet_mut().update_chain_tip(tip).unwrap();

            // The test account also holds the receiver that account creation stored at key
            // index 0, whose history starts from that account's birthday.
            let exp_receivers = receivers
                .iter()
                .copied()
                .map(TransparentReceiver::from)
                .collect::<Vec<_>>();
            let requests = pq_history(&st)
                .into_iter()
                .filter(|request| exp_receivers.contains(&request.address()))
                .collect::<Vec<_>>();

            prop_assert_eq!(requests.len(), receivers.len());
            for request in requests {
                prop_assert_eq!(request.block_range_start(), exp_start);
                prop_assert_eq!(request.block_range_end(), Some(tip + 1));
            }
        }

        #[test]
        fn pq_history_is_not_requested_without_nu8_activation(
            receivers in arb_distinct_pq_p2sh_receivers(),
        ) {
            let mut st = setup();
            prop_assert_eq!(st.network().activation_height(NetworkUpgrade::Nu8), None);
            let account_id = st.test_account().unwrap().id();
            let birthday = st.test_account().unwrap().birthday().height();
            let receivers = from_key_index_zero_receiver(&st, account_id, &receivers);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account_id, PqKeyIndex::ZERO, &receivers)
                .unwrap();
            let tip = birthday + 1_000;
            st.wallet_mut().update_chain_tip(tip).unwrap();

            prop_assert!(pq_history(&st).is_empty());

            // A notification for a receiver's history records nothing.
            let request = history_request(
                TransparentReceiver::from(receivers[0]),
                birthday,
                tip + 1,
                TransactionStatusFilter::Mined,
                OutputStatusFilter::All,
            );
            complete_request(&mut st, request);
            let recorded_ends = st
                .wallet()
                .db()
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM addresses WHERE pq_history_end IS NOT NULL",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap();
            prop_assert_eq!(recorded_ends, 0);
        }

        #[test]
        fn pq_history_advances_only_after_a_complete_contiguous_range(
            receivers in arb_distinct_pq_p2sh_receivers(),
        ) {
            let WatchedReceiver { mut st, receiver, start, tip, .. } =
                watched_receiver(LATE_NU8_NETWORK, &receivers);
            let first = pq_history(&st).remove(0);
            let first_end = tip + 1;

            // A notification must cover the whole requested range.
            let result = st.wallet_mut().notify_address_checked(first.clone(), tip - 1);
            let mismatched = matches!(result, Err(SqliteClientError::NotificationMismatch { .. }));
            prop_assert!(mismatched);
            prop_assert_eq!(pq_history(&st), vec![first.clone()]);

            // A complete range that starts after the first unchecked block does not establish
            // the missing history from the first height.
            let later = history_request(
                receiver, start + 1, first_end, TransactionStatusFilter::Mined, OutputStatusFilter::All,
            );
            complete_request(&mut st, later);
            prop_assert_eq!(pq_history(&st), vec![first.clone()]);

            // The wallet requests PQ history only for mined transactions and all their outputs,
            // and refuses a notification with other filters.
            for (tx_filter, output_filter) in [
                (TransactionStatusFilter::Mined, OutputStatusFilter::Unspent),
                (TransactionStatusFilter::Mempool, OutputStatusFilter::All),
                (TransactionStatusFilter::Mempool, OutputStatusFilter::Unspent),
                (TransactionStatusFilter::All, OutputStatusFilter::All),
                (TransactionStatusFilter::All, OutputStatusFilter::Unspent),
            ] {
                let filtered = history_request(receiver, start, first_end, tx_filter, output_filter);
                let result = st.wallet_mut().notify_address_checked(filtered, tip);
                prop_assert!(matches!(result, Err(SqliteClientError::PqHistoryFilterMismatch)));
                prop_assert_eq!(pq_history(&st), vec![first.clone()]);
            }

            // A range that starts below the NU8 activation height and ends within the
            // requested range advances the history to its end. The wallet then requests the rest
            // of the range, to the chain tip.
            let partial_end = start + 10;
            let partial = history_request(
                receiver, start - 5, partial_end, TransactionStatusFilter::Mined, OutputStatusFilter::All,
            );
            complete_request(&mut st, partial);
            let next = pq_history(&st).remove(0);
            prop_assert_eq!(next.block_range_start(), partial_end);
            prop_assert_eq!(next.block_range_end(), Some(first_end));

            // Repeating a completed range changes nothing.
            complete_request(&mut st, next);
            complete_request(&mut st, first);
            prop_assert!(pq_history(&st).is_empty());
        }

        #[test]
        fn a_response_from_before_a_truncation_records_pq_history_only_to_the_new_tip(
            receivers in arb_distinct_pq_p2sh_receivers(),
        ) {
            let WatchedReceiver { mut st, start, tip, .. } =
                watched_receiver(NU8_NETWORK, &receivers);
            let first = pq_history(&st).remove(0);

            st.truncate_to_height(start);
            complete_request(&mut st, first);
            st.wallet_mut().update_chain_tip(tip).unwrap();

            let requests = pq_history(&st);
            prop_assert_eq!(requests.len(), 1);
            prop_assert_eq!(requests[0].block_range_start(), start + 1);
            prop_assert_eq!(requests[0].block_range_end(), Some(tip + 1));
        }

        #[test]
        fn a_failed_truncation_keeps_pq_history(receivers in arb_distinct_pq_p2sh_receivers()) {
            let WatchedReceiver { mut st, start, tip, .. } =
                watched_receiver(NU8_NETWORK, &receivers);
            complete_all_history(&mut st);

            let result = st.wallet_mut().db_mut().transactionally(|wdb| {
                wdb.truncate_to_height(start)?;
                Err::<(), _>(SqliteClientError::CorruptedData("forced rollback".into()))
            });

            prop_assert!(matches!(result, Err(SqliteClientError::CorruptedData(_))));
            prop_assert_eq!(st.wallet().chain_height().unwrap(), Some(tip));
            prop_assert!(pq_history(&st).is_empty());
        }

        #[test]
        fn rewinding_requests_only_the_discarded_pq_history(
            receivers in arb_distinct_pq_p2sh_receivers(),
        ) {
            let WatchedReceiver { mut st, start, tip, .. } =
                watched_receiver(NU8_NETWORK, &receivers);
            complete_all_history(&mut st);
            let exp_start = start + 1;

            let chain_state = st.latest_cached_block().unwrap().chain_state().clone();
            st.wallet_mut().rewind_to_chain_state(chain_state, Default::default()).unwrap();

            let requests = pq_history(&st);
            prop_assert_eq!(requests.len(), 1);
            prop_assert_eq!(requests[0].block_range_start(), exp_start);

            st.truncate_to_height(start);
            st.wallet_mut().update_chain_tip(tip).unwrap();

            let requests = pq_history(&st);
            prop_assert_eq!(requests.len(), 1);
            prop_assert_eq!(requests[0].block_range_start(), exp_start);
            prop_assert_eq!(requests[0].block_range_end(), Some(tip + 1));
        }

        #[test]
        fn rewinding_below_nu8_activation_requests_pq_history_from_nu8_activation(
            receivers in arb_distinct_pq_p2sh_receivers(),
        ) {
            let WatchedReceiver { mut st, birthday, tip, .. } =
                watched_receiver(LATE_NU8_NETWORK, &receivers);
            complete_all_history(&mut st);

            st.truncate_to_height(birthday);
            st.wallet_mut().update_chain_tip(tip).unwrap();

            let requests = pq_history(&st);
            prop_assert_eq!(requests.len(), 1);
            prop_assert_eq!(requests[0].block_range_start(), LATE_NU8_ACTIVATION);
            prop_assert_eq!(requests[0].block_range_end(), Some(tip + 1));
        }

        #[test]
        fn pq_history_watches_the_entire_imported_list_from_its_account_birthday(
            receivers in arb_several_distinct_pq_p2sh_receivers(),
        ) {
            let mut st = setup_on(NU8_NETWORK);
            let chain_state = st.latest_cached_block().unwrap().chain_state().clone();
            let birthday = AccountBirthday::from_parts(chain_state, None);
            let uivk = pq_only_uivk(&st, &receivers);
            st.wallet_mut().db_mut().transactionally(|wdb| {
                add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "view-only",
                    &AccountSource::Imported { purpose: AccountPurpose::ViewOnly, key_source: None },
                    ViewingKey::Incoming(Box::new(uivk)),
                    &birthday,
                    &GapLimits::default(),
                )
            }).unwrap();
            let exp_birthday = birthday.height();
            st.wallet_mut().update_chain_tip(exp_birthday).unwrap();
            // The requests for the receivers of the test account are not under test.
            let test_account = st.test_account().unwrap().id();
            let test_account_receivers = stored_receivers(&st, test_account)
                .into_iter()
                .map(TransparentReceiver::from)
                .collect::<Vec<_>>();
            let requests = pq_history(&st)
                .into_iter()
                .filter(|request| !test_account_receivers.contains(&request.address()))
                .collect::<Vec<_>>();
            let exp_receivers = receivers.into_iter().map(TransparentReceiver::from).collect::<Vec<_>>();
            let queried_receivers = requests.iter().map(|request| request.address()).collect::<Vec<_>>();
            prop_assert_eq!(queried_receivers, exp_receivers);
            for request in requests {
                prop_assert_eq!(request.block_range_start(), exp_birthday);
                prop_assert_eq!(request.block_range_end(), Some(exp_birthday + 1));
            }
        }

        #[test]
        fn full_transaction_detects_pq_receipts_and_spends(
            generated in arb_pq_wallet_output::<u32>(arb_zatoshis()),
            prevout in arb_outpoint(),
            external_hash in any::<[u8; 20]>(),
        ) {
            let mut st = setup();
            let account = st.test_account().unwrap();
            let account_id = account.id();
            let (legacy_address, _) = account.usk().default_transparent_address();
            let generated = paying_key_index_zero_receiver(&st, account_id, &generated);
            let receiver = paid_receiver(&generated);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account_id, PqKeyIndex::ZERO, &[receiver])
                .unwrap();
            let WalletTransparentCoin::Pq(coin) = generated.coin() else {
                panic!("the output holds a legacy coin");
            };
            let params = *st.network();
            let receive_height = st.wallet().chain_height().unwrap().unwrap() + 1;
            let spend_height = receive_height + 1;
            let other_scheme = pq::Scheme::from_byte(coin.scheme().to_byte() ^ 1);
            let unrelated_coin = pq::Output::new(Zatoshis::ZERO, other_scheme, *coin.commitment());
            let unrelated = pq_payment(prevout.clone(), unrelated_coin.clone(), receive_height);
            decrypt_and_store_transaction(&params, st.wallet_mut(), &unrelated, None).unwrap();
            prop_assert!(st.wallet().get_transaction(unrelated.txid()).unwrap().is_none());

            let legacy_output = TxOut::new(Zatoshis::ZERO, legacy_address.script().into());
            let receipt = pq_input_transaction(
                prevout.clone(),
                vec![legacy_output],
                vec![unrelated_coin, coin.clone()],
                receive_height,
            );
            let exp_legacy_outpoint = OutPoint::new(receipt.txid().into(), 0);
            let exp_unknown_outpoint = OutPoint::new(receipt.txid().into(), 1);
            let exp_pq_outpoint = OutPoint::new(receipt.txid().into(), 2);
            let external_address = TransparentAddress::ScriptHash(external_hash);
            let spend_output = TxOut::new(coin.value(), external_address.script().into());
            let spend = pq_input_transaction(
                exp_pq_outpoint.clone(), vec![spend_output], vec![], spend_height,
            );

            let exp_requests = st.wallet().transaction_data_requests().unwrap();
            let rollback = st.wallet_mut().db_mut().transactionally(|wdb| {
                decrypt_and_store_transaction(&params, wdb, &receipt, Some(receive_height))?;
                decrypt_and_store_transaction(&params, wdb, &spend, Some(spend_height))?;
                Err::<(), _>(SqliteClientError::CorruptedData("forced rollback".into()))
            });
            prop_assert!(matches!(rollback, Err(SqliteClientError::CorruptedData(_))));
            prop_assert_eq!(coin_count(&st), 0);
            prop_assert_eq!(exposure_height(&st, account_id, KeyScope::PqExternal, 0), None);
            for txid in [receipt.txid(), spend.txid()] {
                prop_assert!(st.wallet().get_transaction(txid).unwrap().is_none());
            }
            prop_assert_eq!(st.wallet().transaction_data_requests().unwrap(), exp_requests);

            for mined_height in [None, Some(receive_height), Some(receive_height)] {
                decrypt_and_store_transaction(&params, st.wallet_mut(), &receipt, mined_height)
                    .unwrap();
                let conn = &st.wallet().db().conn;
                let pq_output = get_wallet_transparent_output(conn, &params, &exp_pq_outpoint, None)
                    .unwrap().unwrap();
                prop_assert_eq!(pq_output.coin(), &WalletTransparentCoin::Pq(coin.clone()));
                prop_assert_eq!(pq_output.mined_height(), mined_height);
                let legacy_output = get_wallet_transparent_output(conn, &params, &exp_legacy_outpoint, None)
                    .unwrap().unwrap();
                prop_assert_eq!(legacy_output.recipient(), TransparentReceiver::from(legacy_address));
                let unknown = get_wallet_transparent_output(conn, &params, &exp_unknown_outpoint, None)
                    .unwrap();
                prop_assert_eq!(unknown, None);
                prop_assert_eq!(coin_count(&st), 2);
            }
            let requests = st.wallet().transaction_data_requests().unwrap();
            prop_assert!(requests.contains(&TransactionDataRequest::Enhancement(
                TxId::from_bytes(*prevout.hash()),
            )));
            #[cfg(feature = "spend-index")]
            prop_assert!(requests.contains(&TransactionDataRequest::GetSpendingTx(
                exp_pq_outpoint,
            )));
            prop_assert_eq!(receiver_balance(&st, account_id, receiver).is_some(), coin.value() != Zatoshis::ZERO);

            decrypt_and_store_transaction(&params, st.wallet_mut(), &spend, Some(spend_height))
                .unwrap();
            prop_assert_eq!(st.wallet().get_tx_height(spend.txid()).unwrap(), Some(spend_height));
            prop_assert_eq!(receiver_balance(&st, account_id, receiver), None);
        }

        #[test]
        fn spent_pq_coin_is_not_counted(
            generated in arb_pq_wallet_output::<u32>(arb_zatoshis()),
            spent_before_receipt in any::<bool>(),
        ) {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
            let generated = paying_key_index_zero_receiver(&st, account, &generated);
            let receiver = paid_receiver(&generated);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[receiver])
                .unwrap();
            let output = received_at_tip(&st, &generated);
            let (spend_height, _, spend_txid) =
                st.generate_next_block_transparent(std::slice::from_ref(output.outpoint()), &[]);

            if spent_before_receipt {
                st.scan_cached_blocks(spend_height, 1);
                st.wallet_mut().put_received_transparent_utxo(&output).unwrap();
            } else {
                st.wallet_mut().put_received_transparent_utxo(&output).unwrap();
                st.scan_cached_blocks(spend_height, 1);
            }

            let target_height = next_height(&st);
            let unspent = st
                .wallet()
                .get_unspent_transparent_output(output.outpoint(), target_height)
                .unwrap();
            prop_assert_eq!(unspent, None);
            prop_assert_eq!(receiver_balance(&st, account, receiver), None);
            let history = st.get_tx_from_history(spend_txid).unwrap().unwrap();
            prop_assert_eq!(history.pq_spent(), output.value());
            prop_assert_eq!(history.total_spent(), output.value());
            prop_assert_eq!(history.pq_received(), Zatoshis::ZERO);
            prop_assert_eq!(*history.account_id(), account);
        }

        #[test]
        fn transaction_data_requests_admit_a_pq_coin(
            generated in arb_pq_wallet_output::<u32>(arb_zatoshis()),
        ) {
            let mut st = setup_on(NU8_NETWORK);
            let account = st.test_account().unwrap().id();
            let generated = paying_key_index_zero_receiver(&st, account, &generated);
            let receiver = paid_receiver(&generated);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[receiver])
                .unwrap();
            let output = received_at_tip(&st, &generated);
            st.wallet_mut().put_received_transparent_utxo(&output).unwrap();

            // The coin was observed unspent at the chain tip, so the search for its spend
            // starts with the next block.
            let (next_height, _) = st.generate_empty_block();
            st.scan_cached_blocks(next_height, 1);
            let requests = st.wallet().transaction_data_requests().unwrap();
            let history = pq_history(&st);
            prop_assert_eq!(history.len(), 1);
            prop_assert_eq!(history[0].address(), TransparentReceiver::from(receiver));

            #[cfg(feature = "spend-index")]
            {
                let outpoint = output.outpoint().clone();
                prop_assert!(requests.contains(&TransactionDataRequest::GetSpendingTx(outpoint)));
            }
            // Full receiver history covers the spend without a second query for this coin.
            #[cfg(not(feature = "spend-index"))]
            prop_assert_eq!(
                requests.into_iter().filter(|request| matches!(
                    request,
                    TransactionDataRequest::TransactionsInvolvingAddress(r)
                        if r.address() == TransparentReceiver::from(receiver)
                )).count(),
                1,
            );
        }

        #[test]
        fn put_received_pq_coin_rolls_back_on_error(
            generated in arb_pq_wallet_output::<u32>(arb_zatoshis()),
        ) {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
            let generated = paying_key_index_zero_receiver(&st, account, &generated);
            let receiver = paid_receiver(&generated);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[receiver])
                .unwrap();
            let output = received_at_tip(&st, &generated);
            let exp_requests = st.wallet().transaction_data_requests().unwrap();

            let result = st.wallet_mut().db_mut().transactionally(|wdb| {
                wdb.put_received_transparent_utxo(&output)?;
                Err::<(), _>(SqliteClientError::CorruptedData("forced rollback".to_owned()))
            });

            prop_assert!(matches!(result, Err(SqliteClientError::CorruptedData(_))));
            prop_assert_eq!(coin_count(&st), 0);
            let exposure = exposure_height(&st, account, KeyScope::PqExternal, 0);
            prop_assert_eq!(exposure, None);
            let requests = st.wallet().transaction_data_requests().unwrap();
            prop_assert_eq!(requests, exp_requests);
        }

        #[test]
        fn put_received_pq_coin_over_a_legacy_row_stores_a_pq_coin(
            generated in arb_pq_wallet_output::<u32>(arb_zatoshis()),
        ) {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
            let generated = paying_key_index_zero_receiver(&st, account, &generated);
            let receiver = paid_receiver(&generated);
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[receiver])
                .unwrap();
            let output = received_at_tip(&st, &generated);
            st.wallet_mut().put_received_transparent_utxo(&output).unwrap();

            // Give the stored row the kind and the script length of a legacy P2PKH coin at
            // the same outpoint.
            st.wallet()
                .db()
                .conn
                .execute(
                    "UPDATE transparent_received_outputs
                     SET coin_kind = :legacy_coin_kind, script = zeroblob(25)",
                    named_params![":legacy_coin_kind": TransparentCoinKind::Legacy.encode()],
                )
                .unwrap();

            st.wallet_mut().put_received_transparent_utxo(&output).unwrap();

            let kind: i64 = st
                .wallet()
                .db()
                .conn
                .query_row("SELECT coin_kind FROM transparent_received_outputs", [], |row| {
                    row.get(0)
                })
                .unwrap();
            prop_assert_eq!(kind, TransparentCoinKind::PqP2sh.encode());
            let balances = st.wallet().get_transparent_balances(
                account,
                next_height(&st),
                ConfirmationsPolicy::MIN,
            );
            prop_assert!(balances.is_ok());
        }
    }

    #[test]
    fn registered_pq_keys_are_returned_with_their_origins_in_key_index_order() {
        use transparent::bundle::pq::{
            Scheme,
            bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey},
        };
        use zcash_keys::keys::transparent::pq::{PqKeyOrigin, pq_receiver};

        let mut st = setup();
        let account = st.test_account().unwrap();
        let account_id = account.id();
        let zip32_account = account
            .account()
            .source()
            .key_derivation()
            .unwrap()
            .account_index();
        let network = st.network().network_type();
        let keys = [1, 2, 3].map(|byte| PublicKey::from_bytes(&[byte; PUBLIC_KEY_BYTES]).unwrap());
        let keys = [
            key_index_zero_key_or(&st, account_id, keys[0]),
            keys[1],
            keys[2],
        ];
        let receivers = keys.iter().map(pq_receiver).collect::<Vec<_>>();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account_id, PqKeyIndex::ZERO, &receivers)
            .unwrap();
        unregister_key_index_zero(&st, account_id);
        assert_eq!(
            st.wallet().get_pq_spending_key_origins(account_id).unwrap(),
            []
        );

        // The key at index 2 stays unregistered; registration order does not affect the result.
        for i in [1, 0] {
            st.wallet_mut()
                .register_pq_spending_key(account_id, index(i), keys[i as usize], KeyMode::Regular)
                .unwrap();
        }

        let origin = |i| {
            PqKeyOrigin::zip333(
                network,
                zip32_account,
                zip32::Scope::External,
                index(i),
                Scheme::BONSAI,
                KeyMode::Regular,
            )
        };
        assert_eq!(
            st.wallet().get_pq_spending_key_origins(account_id).unwrap(),
            [(keys[0], origin(0)), (keys[1], origin(1))]
        );
    }

    #[test]
    fn spending_key_origins_of_unknown_account_or_account_without_zip32_index_fail() {
        use transparent::bundle::pq::bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey};
        use zcash_keys::keys::transparent::pq::pq_receiver;

        let mut st = setup();
        assert_matches!(
            st.wallet()
                .get_pq_spending_key_origins(AccountUuid::from_uuid(uuid::Uuid::nil())),
            Err(SqliteClientError::AccountUnknown)
        );

        let key = PublicKey::from_bytes(&[7; PUBLIC_KEY_BYTES]).unwrap();
        let uivk = pq_only_uivk(&st, &[pq_receiver(&key)]);
        let imported = import_uivk_account(&mut st, uivk);
        st.wallet_mut()
            .register_pq_spending_key(imported, PqKeyIndex::ZERO, key, KeyMode::Regular)
            .unwrap();
        assert_matches!(
            st.wallet().get_pq_spending_key_origins(imported),
            Err(SqliteClientError::UnknownZip32Derivation)
        );
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn receivers_of_signer_derived_public_keys_are_stored() {
        let mut st = setup();
        let account_id = st.test_account().unwrap().id();
        // Account creation stored the receiver at key index 0. A settled payment to that receiver
        // moves the watch window, so the wallet requests the receiver at key index 1.
        settle_payment(&mut st, account_id, PqKeyIndex::ZERO);
        let zero = pq_receiver(&derived_public_key(
            &st,
            test_account_index(&st),
            PqKeyIndex::ZERO,
        ));

        let receivers = provision_pq_receivers(&mut st);

        let exp_receivers = core::iter::once(zero).chain(receivers).collect::<Vec<_>>();
        assert_eq!(exp_receivers.len(), 2);
        assert_eq!(stored_receivers(&st, account_id), exp_receivers);
        assert_eq!(
            st.wallet().pq_p2sh_receiver_request(account_id).unwrap(),
            None
        );
    }

    /// A post-quantum row of the `addresses` table: its key index, its receiver, its public key
    /// and its key mode.
    #[cfg(feature = "pq-transparent")]
    type PqRow = (u32, Vec<u8>, Option<Vec<u8>>, Option<u8>);

    /// Reads the post-quantum rows of an account.
    ///
    /// - Preconditions: none.
    /// - Inputs: `st` holds the wallet, and `account_id` names the account.
    /// - Outputs: the rows of the account in the external post-quantum key scope, in the order
    ///   of their key indices.
    /// - Side effects: none.
    #[cfg(feature = "pq-transparent")]
    fn pq_rows(st: &TestStateT, account_id: AccountUuid) -> Vec<PqRow> {
        let conn = &st.wallet().db().conn;
        let mut stmt = conn
            .prepare(
                "SELECT a.pq_key_index, a.cached_pq_p2sh_receiver, a.pq_public_key, a.pq_key_mode
                 FROM addresses a
                 JOIN accounts ON accounts.id = a.account_id
                 WHERE accounts.uuid = :account_uuid AND a.key_scope = :key_scope
                 ORDER BY a.pq_key_index",
            )
            .unwrap();
        stmt.query_map(
            named_params![
                ":account_uuid": account_id.expose_uuid(),
                ":key_scope": KeyScope::PqExternal.encode(),
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    /// Returns the row at key index 0 that account creation stores for an account. The test seed
    /// derives the account at `account_index`.
    ///
    /// - Preconditions: `st` holds a test seed.
    /// - Inputs: `st` holds the test seed, and `account_index` is the ZIP 32 account index.
    /// - Outputs: the row at key index 0, with the receiver and the public key of the account's
    ///   ZIP 333 key at that index, in the regular key mode.
    /// - Side effects: none.
    #[cfg(feature = "pq-transparent")]
    fn expected_key_index_zero_row(st: &TestStateT, account_index: zip32::AccountId) -> PqRow {
        let public_key = derived_public_key(st, account_index, PqKeyIndex::ZERO);
        (
            0,
            pq_receiver(&public_key).to_bytes().to_vec(),
            Some(public_key.as_bytes().to_vec()),
            Some(KeyMode::Regular.to_byte()),
        )
    }

    /// Returns a copy of the test seed.
    ///
    /// - Preconditions: `st` holds a test seed.
    /// - Inputs: `st` holds the test seed.
    /// - Outputs: the copy.
    /// - Side effects: none.
    #[cfg(feature = "pq-transparent")]
    fn copy_of_test_seed(st: &TestStateT) -> SecretVec<u8> {
        SecretVec::new(st.test_seed().unwrap().expose_secret().clone())
    }

    #[cfg(feature = "pq-transparent")]
    #[test]
    fn after_create_account_the_new_account_holds_the_receiver_and_public_key_at_key_index_zero() {
        let mut st = setup();
        let first = st.test_account().unwrap().id();
        let seed = copy_of_test_seed(&st);
        let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));

        let (second, _) = st
            .wallet_mut()
            .create_account("second", &seed, &birthday, None)
            .unwrap();

        assert_eq!(
            pq_rows(&st, first),
            vec![expected_key_index_zero_row(&st, zip32::AccountId::ZERO)]
        );
        let second_index = zip32::AccountId::try_from(1).unwrap();
        assert_eq!(
            pq_rows(&st, second),
            vec![expected_key_index_zero_row(&st, second_index)]
        );
    }

    #[cfg(feature = "pq-transparent")]
    #[test]
    fn after_import_account_hd_the_new_account_holds_the_receiver_and_public_key_at_key_index_zero()
    {
        let mut st = setup();
        let seed = copy_of_test_seed(&st);
        let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
        let account_index = zip32::AccountId::try_from(3).unwrap();

        let (account, _) = st
            .wallet_mut()
            .import_account_hd("imported", &seed, account_index, &birthday, None)
            .unwrap();

        assert_eq!(
            pq_rows(&st, account.id()),
            vec![expected_key_index_zero_row(&st, account_index)]
        );
    }

    #[cfg(feature = "pq-transparent")]
    #[test]
    fn when_the_receiver_or_public_key_at_key_index_zero_cannot_be_stored_the_wallet_adds_no_account()
     {
        const MESSAGE: &str = "rejected post-quantum write";
        let mut st = setup();
        let seed = copy_of_test_seed(&st);
        let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
        let account_index = zip32::AccountId::try_from(3).unwrap();
        let pq_scope = KeyScope::PqExternal.encode();
        let address_count = |st: &TestStateT| -> i64 {
            st.wallet()
                .db()
                .conn
                .query_row("SELECT COUNT(*) FROM addresses", [], |row| row.get(0))
                .unwrap()
        };
        let exp_accounts = st.wallet().get_account_ids().unwrap();
        let exp_address_count = address_count(&st);

        // The first trigger rejects the receiver, and the second rejects its public key.
        for trigger in [
            format!(
                "CREATE TEMP TRIGGER reject_pq_write BEFORE INSERT ON addresses
                 WHEN NEW.key_scope = {pq_scope}
                 BEGIN SELECT RAISE(ABORT, '{MESSAGE}'); END;"
            ),
            format!(
                "CREATE TEMP TRIGGER reject_pq_write BEFORE UPDATE OF pq_public_key ON addresses
                 WHEN NEW.pq_public_key IS NOT NULL
                 BEGIN SELECT RAISE(ABORT, '{MESSAGE}'); END;"
            ),
        ] {
            st.wallet().db().conn.execute_batch(&trigger).unwrap();

            let created = st
                .wallet_mut()
                .create_account("created", &seed, &birthday, None)
                .map(|_| ());
            let imported = st
                .wallet_mut()
                .import_account_hd("imported", &seed, account_index, &birthday, None)
                .map(|_| ());

            for result in [created, imported] {
                assert_matches!(
                    result,
                    Err(SqliteClientError::DbError(rusqlite::Error::SqliteFailure(_, Some(message))))
                        if message == MESSAGE
                );
            }
            assert_eq!(st.wallet().get_account_ids().unwrap(), exp_accounts);
            assert_eq!(address_count(&st), exp_address_count);
            st.wallet()
                .db()
                .conn
                .execute_batch("DROP TRIGGER reject_pq_write")
                .unwrap();
        }
    }

    /// Derives, from the test seed, the receivers that the wallet requests for the test
    /// account's ZIP 333 window, and stores them. Returns the stored receivers.
    #[cfg(feature = "pq-transparent-tests")]
    fn provision_pq_receivers(st: &mut TestStateT) -> Vec<PqP2shReceiver> {
        let account_id = st.test_account().unwrap().id();
        let zip32_account = test_account_index(st);

        let request = st
            .wallet()
            .pq_p2sh_receiver_request(account_id)
            .unwrap()
            .unwrap();
        let start = *request.indices().start();
        let receivers = (start.to_u32()..=request.indices().end().to_u32())
            .map(|i| pq_receiver(&derived_public_key(st, zip32_account, index(i))))
            .collect::<Vec<_>>();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account_id, start, &receivers)
            .unwrap();

        receivers
    }

    #[cfg(feature = "pq-transparent-tests")]
    fn serve_pq_history(
        st: &mut TestStateT,
        history: &[(PqP2shReceiver, BlockHeight, &Transaction)],
    ) {
        let params = *st.network();
        loop {
            let requests = pq_history(st);
            if requests.is_empty() {
                break;
            }
            for request in requests {
                let receiver = request.address();
                let start = request.block_range_start();
                let end = request.block_range_end().unwrap();
                for &(recipient, height, tx) in history {
                    if TransparentReceiver::from(recipient) == receiver
                        && (start..end).contains(&height)
                    {
                        let mut raw = vec![];
                        tx.write(&mut raw).unwrap();
                        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
                        decrypt_and_store_transaction(&params, st.wallet_mut(), &tx, Some(height))
                            .unwrap();
                    }
                }
                complete_request(st, request);
            }
        }
    }

    #[cfg(feature = "pq-transparent-tests")]
    struct PqSpendFixture {
        state: TestStateT,
        account: AccountUuid,
        change_key: PublicKey,
        paid_key: PublicKey,
        paid_origin: PqKeyOrigin,
        outpoint: OutPoint,
        value: Zatoshis,
    }

    #[cfg(feature = "pq-transparent-tests")]
    impl PqSpendFixture {
        // The payment uses index one so that returning change to the spent receiver fails.
        const PAID_INDEX: u32 = 1;
        const RECEIPT: Zatoshis = Zatoshis::const_from_u64(1_000_000);
        const PAYMENT: Zatoshis = Zatoshis::const_from_u64(200_000);

        fn receive() -> Self {
            Self::receive_worth(Self::RECEIPT)
        }

        /// Receives a coin worth `value` at the paid receiver, and registers the keys of the
        /// paid and change receivers.
        fn receive_worth(value: Zatoshis) -> Self {
            let mut fixture = Self::receive_unregistered(value);
            fixture
                .state
                .wallet_mut()
                .register_pq_spending_key(
                    fixture.account,
                    fixture.paid_origin.index(),
                    fixture.paid_key,
                    KeyMode::Regular,
                )
                .unwrap();
            fixture
                .state
                .wallet_mut()
                .register_pq_spending_key(
                    fixture.account,
                    PqKeyIndex::ZERO,
                    fixture.change_key,
                    KeyMode::Regular,
                )
                .unwrap();
            fixture
        }

        /// Receives a coin worth `value` at the paid receiver, without registering any key.
        fn receive_unregistered(value: Zatoshis) -> Self {
            const ACTIVATION_HEIGHT: BlockHeight = BlockHeight::from_u32(100_000);
            let params = LocalNetwork::new(&[(NetworkUpgrade::Nu8, ACTIVATION_HEIGHT)]).unwrap();
            let limits = GapLimits::default();
            let limits = GapLimits::new(
                limits.external(),
                limits.internal(),
                limits.ephemeral(),
                NonZeroU32::new(Self::PAID_INDEX + 1).unwrap(),
            );
            let mut state = TestBuilder::new()
                .with_network(params)
                .with_gap_limits(limits)
                .with_data_store_factory(TestDbFactory::default())
                .with_block_cache(BlockCache::new())
                .with_account_from_sapling_activation(BlockHash([0; 32]))
                .build();
            let (height, _) = state.generate_empty_block();
            state.scan_cached_blocks(height, 1);

            let account = state.test_account().unwrap();
            let zip32_account = account
                .account()
                .source()
                .key_derivation()
                .unwrap()
                .account_index();
            let account = account.id();
            let signer = Self::signer(&state);
            let origin = |i| {
                PqKeyOrigin::zip333(
                    params.network_type(),
                    zip32_account,
                    Scope::External,
                    i,
                    Scheme::BONSAI,
                    KeyMode::Regular,
                )
            };
            let change_key = signer.public_key(&origin(PqKeyIndex::ZERO)).unwrap();
            let paid_index = index(Self::PAID_INDEX);
            let paid_origin = origin(paid_index);
            let paid_key = signer.public_key(&paid_origin).unwrap();
            let change_receiver = pq_receiver(&change_key);
            let paid_receiver = pq_receiver(&paid_key);
            let receivers = [change_receiver, paid_receiver];
            state
                .wallet_mut()
                .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &receivers)
                .unwrap();
            // Account creation registers the keys of the receivers that the account requests.
            // This fixture models receivers that the application stored without registering
            // their keys, so it removes those registrations.
            state
                .wallet()
                .db()
                .conn
                .execute(
                    "UPDATE addresses SET pq_public_key = NULL, pq_key_mode = NULL
                     WHERE key_scope = :key_scope",
                    named_params![":key_scope": KeyScope::PqExternal.encode()],
                )
                .unwrap();
            let coin = pq::Output::new(
                value,
                Scheme::BONSAI,
                pq::Commitment::from_bytes(*paid_receiver.commitment()),
            );
            // A preceding legacy output makes the first PQ output's shared index nonzero.
            let legacy = TxOut::new(
                Self::PAYMENT,
                TransparentAddress::PublicKeyHash([1; 20]).script().into(),
            );
            let receipt =
                pq_input_transaction(OutPoint::new([2; 32], 0), vec![legacy], vec![coin], height);
            let output_index = receipt
                .transparent_bundle()
                .unwrap()
                .pq_output_index(0)
                .unwrap();
            let outpoint = OutPoint::new(receipt.txid().into(), output_index);
            serve_pq_history(&mut state, &[(paid_receiver, height, &receipt)]);
            Self {
                state,
                account,
                change_key,
                paid_key,
                paid_origin,
                outpoint,
                value,
            }
        }

        fn signer(state: &TestStateT) -> SeedPqSigner {
            SeedPqSigner::new(SecretVec::new(
                state.test_seed().unwrap().expose_secret().clone(),
            ))
            .unwrap()
        }

        fn payment_receiver() -> PqP2shReceiver {
            receiver(255)
        }

        /// Proposes the fixture's payment under `confirmations_policy`, permitting the spend of
        /// any post-quantum coin of the account.
        #[allow(clippy::type_complexity)]
        fn propose(
            &mut self,
            confirmations_policy: ConfirmationsPolicy,
        ) -> Result<
            Proposal<StandardFeeRule, <TestDb as InputSource>::NoteRef>,
            zcash_client_backend::data_api::wallet::ProposeTransferErrT<
                TestDb,
                Infallible,
                GreedyInputSelector<TestDb>,
                SingleOutputChangeStrategy<StandardFeeRule, TestDb>,
            >,
        > {
            let params = *self.state.network();
            let pq_address = Address::from(TransparentReceiver::from(Self::payment_receiver()));
            let legacy_address = Address::Transparent(TransparentAddress::PublicKeyHash([3; 20]));
            let request = TransactionRequest::new(vec![
                Payment::without_memo(pq_address.to_zcash_address(&params), Self::PAYMENT),
                Payment::without_memo(legacy_address.to_zcash_address(&params), Self::PAYMENT),
            ])
            .unwrap();
            let change_strategy = SingleOutputChangeStrategy::new(
                StandardFeeRule::Zip317,
                None,
                ShieldedPool::Sapling,
                DustOutputPolicy::default(),
            )
            .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);
            let spend = SpendPolicy::shielded_pools([])
                .with_transparent(TransparentSpendPolicy::any_account_pq_receiver());
            self.state.propose_transfer_with_policy(
                self.account,
                &GreedyInputSelector::new(),
                &change_strategy,
                request,
                confirmations_policy,
                &spend,
            )
        }

        fn proposal(&mut self) -> Proposal<StandardFeeRule, <TestDb as InputSource>::NoteRef> {
            let params = *self.state.network();
            let proposal = self.propose(ConfirmationsPolicy::MIN).unwrap();
            assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));

            let wire = proposal::Proposal::from_standard_proposal(&proposal);
            let decoded = wire
                .try_into_standard_proposal(&params, self.state.wallet())
                .unwrap();
            let selected = decoded.steps().head.transparent_inputs();
            assert_eq!(
                selected
                    .iter()
                    .map(WalletTransparentOutput::outpoint)
                    .collect::<Vec<_>>(),
                [&self.outpoint]
            );
            assert_eq!(
                decoded.steps().head.balance().fee_required(),
                self.expected_fee()
            );
            decoded
        }

        /// Proposes to send to `recipient` the maximum value of the Sapling notes and of the
        /// transparent outputs that `policy` admits. Does not lock the selected inputs: see
        /// [`Self::send_max_locking`].
        #[allow(clippy::type_complexity)]
        fn send_max<FeeRuleT>(
            &mut self,
            fee_rule: &FeeRuleT,
            policy: &TransparentSpendPolicy,
            recipient: &Address,
            mode: MaxSpendMode,
        ) -> Result<
            Proposal<FeeRuleT, <TestDb as InputSource>::NoteRef>,
            ProposeSendMaxErrT<TestDb, Infallible, FeeRuleT>,
        >
        where
            FeeRuleT: Zip317FeeRule + Clone,
            FeeRuleT::Error: From<BalanceError>,
        {
            let lock_inputs = None;
            self.send_max_locking(fee_rule, policy, recipient, mode, lock_inputs)
        }

        /// [`Self::send_max`], locking the selected inputs as `lock_inputs` requests.
        #[allow(clippy::type_complexity)]
        fn send_max_locking<FeeRuleT>(
            &mut self,
            fee_rule: &FeeRuleT,
            policy: &TransparentSpendPolicy,
            recipient: &Address,
            mode: MaxSpendMode,
            lock_inputs: Option<LockRequest>,
        ) -> Result<
            Proposal<FeeRuleT, <TestDb as InputSource>::NoteRef>,
            ProposeSendMaxErrT<TestDb, Infallible, FeeRuleT>,
        >
        where
            FeeRuleT: Zip317FeeRule + Clone,
            FeeRuleT::Error: From<BalanceError>,
        {
            let max_transaction_size = MaxTransactionSize::ZIP_273_DEFAULT;
            self.send_max_with(
                fee_rule,
                policy,
                recipient,
                mode,
                lock_inputs,
                max_transaction_size,
            )
        }

        /// [`Self::send_max_locking`], within `max_transaction_size`.
        #[allow(clippy::type_complexity)]
        fn send_max_with<FeeRuleT>(
            &mut self,
            fee_rule: &FeeRuleT,
            policy: &TransparentSpendPolicy,
            recipient: &Address,
            mode: MaxSpendMode,
            lock_inputs: Option<LockRequest>,
            max_transaction_size: MaxTransactionSize,
        ) -> Result<
            Proposal<FeeRuleT, <TestDb as InputSource>::NoteRef>,
            ProposeSendMaxErrT<TestDb, Infallible, FeeRuleT>,
        >
        where
            FeeRuleT: Zip317FeeRule + Clone,
            FeeRuleT::Error: From<BalanceError>,
        {
            let params = *self.state.network();
            let recipient = recipient.to_zcash_address(&params);
            let wallet_db = self.state.wallet_mut();
            let spend_pools = [ShieldedPool::Sapling];
            let transparent = Some(policy);
            let payment_receiver = PaymentReceiver::Preferred;
            let memo = None;
            let confirmations_policy = ConfirmationsPolicy::MIN;
            let locked_input_policy = LockedInputPolicy::Exclude;
            propose_send_max_transfer_with_transparent::<_, _, _, Infallible>(
                wallet_db,
                &params,
                self.account,
                &spend_pools,
                transparent,
                fee_rule,
                recipient,
                payment_receiver,
                memo,
                mode,
                confirmations_policy,
                &locked_input_policy,
                max_transaction_size,
                lock_inputs,
            )
        }

        /// Encodes `proposal` in the format that wallet SDKs exchange, decodes it, and builds
        /// the transactions of the decoded proposal. Returns the decoded proposal and the ids
        /// of the built transactions.
        fn round_trip_and_build(
            &mut self,
            proposal: &Proposal<StandardFeeRule, <TestDb as InputSource>::NoteRef>,
        ) -> (
            Proposal<StandardFeeRule, <TestDb as InputSource>::NoteRef>,
            Vec<TxId>,
        ) {
            let params = *self.state.network();
            let decoded = proposal::Proposal::from_standard_proposal(proposal)
                .try_into_standard_proposal(&params, self.state.wallet())
                .unwrap();
            let txids = {
                let usk = self.state.test_account().unwrap().usk().clone();
                let mut signer = Self::signer(&self.state);
                signer.register(self.paid_origin, self.paid_key);
                let keys = SpendingKeys::from_unified_spending_key(usk).with_pq_signer(signer);
                let wallet_db = self.state.wallet_mut();
                let clock = test_clock();
                let mut rng = test_rng();
                let spend_prover = MockSpendProver;
                let output_prover = MockOutputProver;
                let ovk_policy = OvkPolicy::Sender;
                let expiry_height = None;
                create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
                    wallet_db,
                    &params,
                    &clock,
                    &mut rng,
                    &spend_prover,
                    &output_prover,
                    &keys,
                    ovk_policy,
                    &decoded,
                    expiry_height,
                )
                .unwrap()
                .into_iter()
                .collect()
            };
            (decoded, txids)
        }

        /// Returns the transaction `txid` that the wallet built.
        fn built_transaction(&self, txid: TxId) -> Transaction {
            self.state.wallet().get_transaction(txid).unwrap().unwrap()
        }

        /// Receives a legacy transparent output worth `value` at a legacy address of the account,
        /// as [`Self::receive_transparent`] does. Returns the outpoint of the output.
        fn receive_legacy(&mut self, funding_prevout: OutPoint, value: Zatoshis) -> OutPoint {
            let legacy_address = self.legacy_address();
            self.receive_transparent(legacy_address, funding_prevout, value)
        }

        /// Stores a legacy transparent output worth `value` at a legacy address of the account,
        /// at `outpoint`, mined at the chain tip, without its funding transaction: the wallet does
        /// not know whether that transaction is a coinbase transaction.
        fn receive_legacy_of_unknown_origin(&mut self, outpoint: OutPoint, value: Zatoshis) {
            let output = {
                let legacy_address = self.legacy_address();
                let txout = TxOut::new(value, Script::from(legacy_address.script()));
                let mined_height = self.state.wallet().chain_height().unwrap();
                let recipient_account = Some(self.account);
                let recipient_key_scope = None;
                let funding_account = None;
                WalletTransparentOutput::from_parts(
                    outpoint,
                    txout,
                    mined_height,
                    recipient_account,
                    recipient_key_scope,
                    funding_account,
                )
                .unwrap()
            };
            self.state
                .wallet_mut()
                .put_received_transparent_utxo(&output)
                .unwrap();
        }

        /// Returns a legacy address of the account.
        fn legacy_address(&self) -> TransparentAddress {
            let include_change = false;
            let include_standalone = false;
            self.state
                .wallet()
                .get_transparent_receivers(self.account, include_change, include_standalone)
                .unwrap()
                .keys()
                .find_map(|receiver| receiver.legacy().copied())
                .unwrap()
        }

        /// Receives a transparent output worth `value` at `address`, in a transaction that spends
        /// `funding_prevout`, is mined at the chain tip, and is stored in the wallet, so that the
        /// wallet knows it is not a coinbase transaction. Returns the outpoint of the output.
        fn receive_transparent(
            &mut self,
            address: TransparentAddress,
            funding_prevout: OutPoint,
            value: Zatoshis,
        ) -> OutPoint {
            /// The index of the received output in the funding transaction.
            const OUTPUT_INDEX: u32 = 0;
            let params = *self.state.network();
            let mined_height = self.state.wallet().chain_height().unwrap().unwrap();
            let funding = {
                let legacy_outputs = {
                    let output = TxOut::new(value, Script::from(address.script()));
                    vec![output]
                };
                let pq_outputs = vec![];
                let expiry_height = mined_height;
                pq_input_transaction(funding_prevout, legacy_outputs, pq_outputs, expiry_height)
            };
            {
                let data = self.state.wallet_mut();
                let mined_height = Some(mined_height);
                decrypt_and_store_transaction(&params, data, &funding, mined_height).unwrap();
            }
            OutPoint::new(funding.txid().into(), OUTPUT_INDEX)
        }

        /// Locks the ZIP 333 coin of the fixture until the next block.
        fn lock_coin(&mut self) {
            let output = {
                let txid = TxId::from_bytes(*self.outpoint.hash());
                OutputRef::new(txid, PoolType::TRANSPARENT, self.outpoint.n())
            };
            let owner = LockOwner::random(&mut test_rng());
            let lock_expiry = BlockHeight::from(next_height(&self.state));
            self.state
                .wallet_mut()
                .lock_outputs(&[output], owner, lock_expiry)
                .unwrap();
        }

        /// Stores a Sapling note worth `value` for the account, in a new scanned block.
        fn receive_sapling_note(&mut self, value: Zatoshis) {
            let (height, _, _) = {
                let dfvk = SaplingPoolTester::test_account_fvk(&self.state);
                self.state
                    .generate_next_block(&dfvk, AddressType::DefaultExternal, value)
            };
            let limit = 1;
            self.state.scan_cached_blocks(height, limit);
        }

        fn expected_fee(&self) -> Zatoshis {
            let target_height = next_height(&self.state);
            (marginal_fee(self.state.network(), target_height.into())
                * NU8_SINGLE_KEY_INPUT_ACTIONS)
                .unwrap()
        }

        fn assert_spend(&mut self, txid: TxId) {
            let params = *self.state.network();
            let height = BlockHeight::from(next_height(&self.state));
            let exp_change_receiver = pq_receiver(&self.change_key);
            let tx = self.built_transaction(txid);
            assert_eq!(tx.version(), TxVersion::V7);
            let bundle = tx.transparent_bundle().unwrap();
            assert_eq!(
                bundle
                    .pq_inputs()
                    .iter()
                    .map(pq::Input::prevout)
                    .collect::<Vec<_>>(),
                [&self.outpoint]
            );
            assert_eq!(bundle.vout().len(), 1);
            let outputs = bundle.pq_outputs();
            assert_eq!(outputs.len(), 2);
            let exp_change = (self.value
                - (Self::PAYMENT + Self::PAYMENT + self.expected_fee()).unwrap())
            .unwrap();
            assert_eq!(outputs[0].value(), Self::PAYMENT);
            assert_eq!(
                outputs[0].commitment().as_bytes(),
                Self::payment_receiver().commitment()
            );
            assert_eq!(outputs[1].value(), exp_change);
            assert_eq!(
                outputs[1].commitment().as_bytes(),
                exp_change_receiver.commitment()
            );
            assert_eq!(
                tx.fee_paid(|outpoint| Ok::<_, BalanceError>(
                    (outpoint == &self.outpoint).then_some(self.value)
                ))
                .unwrap(),
                Some(self.expected_fee())
            );

            let change_index = bundle.pq_output_index(1).unwrap();
            let change = OutPoint::new(txid.into(), change_index);
            let stored =
                get_wallet_transparent_output(self.state.wallet().conn(), &params, &change, None)
                    .unwrap()
                    .unwrap();
            assert_eq!(
                stored.recipient(),
                TransparentReceiver::from(exp_change_receiver)
            );
            assert_eq!(stored.value(), exp_change);
            let sent: (u64, u32) = self
                .state
                .wallet()
                .conn()
                .query_row(
                    "SELECT SUM(sn.value), COUNT(*) FROM sent_notes sn
                 JOIN transactions t ON t.id_tx = sn.transaction_id WHERE t.txid = :txid",
                    named_params![":txid": txid.as_ref()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                sent,
                (
                    u64::from((Self::PAYMENT + Self::PAYMENT + exp_change).unwrap()),
                    3
                )
            );

            self.state.wallet_mut().update_chain_tip(height).unwrap();
            decrypt_and_store_transaction(&params, self.state.wallet_mut(), &tx, Some(height))
                .unwrap();
            let next_height = next_height(&self.state);
            assert!(
                self.state
                    .wallet()
                    .get_unspent_transparent_output(&self.outpoint, next_height)
                    .unwrap()
                    .is_none()
            );
            let unspent = self
                .state
                .wallet()
                .get_unspent_transparent_output(&change, next_height)
                .unwrap()
                .unwrap();
            assert_eq!(unspent.value(), exp_change);
        }
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn register_zip333_spending_key_for_existing_receipt() {
        let PqSpendFixture {
            mut state,
            account,
            change_key,
            paid_key,
            paid_origin,
            outpoint,
            ..
        } = PqSpendFixture::receive_unregistered(PqSpendFixture::RECEIPT);
        let paid_index = paid_origin.index();
        let unknown_index = index(PqSpendFixture::PAID_INDEX + 1);
        let target_height = next_height(&state);
        assert!(
            state
                .wallet()
                .get_unspent_transparent_output(&outpoint, target_height)
                .unwrap()
                .is_none()
        );

        let mut register = |index, key, mode| {
            state
                .wallet_mut()
                .register_pq_spending_key(account, index, key, mode)
        };
        assert_matches!(
            register(unknown_index, paid_key, KeyMode::Regular),
            Err(SqliteClientError::PqSpendingKeyMismatch(i)) if i == unknown_index
        );
        assert_matches!(
            register(paid_index, change_key, KeyMode::Regular),
            Err(SqliteClientError::PqSpendingKeyMismatch(i)) if i == paid_index
        );
        register(paid_index, paid_key, KeyMode::Regular).unwrap();
        register(paid_index, paid_key, KeyMode::Regular).unwrap();
        assert_matches!(
            register(paid_index, change_key, KeyMode::Regular),
            Err(SqliteClientError::PqSpendingKeyMismatch(i)) if i == paid_index
        );
        assert_matches!(
            register(PqKeyIndex::ZERO, change_key, KeyMode::HighVolume),
            Err(SqliteClientError::PqSpendingKeyModeMismatch(
                PqKeyIndex::ZERO
            ))
        );
        register(PqKeyIndex::ZERO, change_key, KeyMode::Regular).unwrap();

        let unspent = state
            .wallet()
            .get_unspent_transparent_output(&outpoint, target_height)
            .unwrap()
            .unwrap();
        assert_eq!(unspent.recipient_account(), Some(&account));
        assert_eq!(
            unspent.serialized_size(TxVersion::V7),
            InputSize::Pq(SINGLE_KEY_INPUT_BYTES)
        );
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn spends_discovered_zip333_coin_and_returns_external_index_zero_change() {
        let mut fixture = PqSpendFixture::receive();
        let proposal = fixture.proposal();
        let params = *fixture.state.network();
        let usk = fixture.state.test_account().unwrap().usk().clone();
        let unregistered = PqSpendFixture::signer(&fixture.state);
        let mut signer = PqSpendFixture::signer(&fixture.state);
        signer.register(fixture.paid_origin, fixture.paid_key);
        let mut failing_signer = PqSpendFixture::signer(&fixture.state);
        let wrong_origin = PqKeyOrigin::zip333(
            fixture.paid_origin.network(),
            fixture.paid_origin.account(),
            Scope::Internal,
            fixture.paid_origin.index(),
            fixture.paid_origin.scheme(),
            fixture.paid_origin.mode(),
        );
        failing_signer.register(wrong_origin, fixture.paid_key);
        let outpoint = fixture.outpoint.clone();
        let mut execute = |keys: &SpendingKeys| {
            create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
                fixture.state.wallet_mut(),
                &params,
                &test_clock(),
                &mut test_rng(),
                &MockSpendProver,
                &MockOutputProver,
                keys,
                OvkPolicy::Sender,
                &proposal,
                None,
            )
        };
        let keys = SpendingKeys::from_unified_spending_key(usk.clone());
        assert_matches!(execute(&keys), Err(Error::PqSignerNotConfigured));
        let keys = keys.with_pq_signer(unregistered);
        assert_matches!(execute(&keys), Err(Error::PqSigningKeyUnavailable(actual)) if actual == outpoint);
        let keys =
            SpendingKeys::from_unified_spending_key(usk.clone()).with_pq_signer(failing_signer);
        assert_matches!(
            execute(&keys),
            Err(Error::PqSigner(error))
                if matches!(error.downcast_ref::<PqSignError>(), Some(PqSignError::Derivation(_)))
        );
        let keys = SpendingKeys::from_unified_spending_key(usk).with_pq_signer(signer);
        let txid = execute(&keys).unwrap().head;
        fixture.assert_spend(txid);
    }

    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    #[test]
    fn shielding_from_a_zip333_receiver_spends_its_coin_into_ironwood() {
        let mut fixture = PqSpendFixture::receive();
        let params = *fixture.state.network();
        let paid_pq_receiver = pq_receiver(&fixture.paid_key);
        let paid_receiver = TransparentReceiver::from(paid_pq_receiver);
        let target_height = next_height(&fixture.state);
        let height = BlockHeight::from(target_height);
        let exp_actions = NU8_SINGLE_KEY_INPUT_ACTIONS + IRONWOOD_SINGLE_OUTPUT_ACTIONS;
        let exp_fee = (marginal_fee(&params, height) * exp_actions).unwrap();
        let exp_shielded = (fixture.value - exp_fee).unwrap();
        let account = fixture.account;
        let balance = |state: &TestStateT| {
            let summary = state
                .wallet()
                .get_wallet_summary(ConfirmationsPolicy::MIN)
                .unwrap()
                .unwrap();
            summary.account_balances()[&account]
        };
        let balance_before = balance(&fixture.state);

        let proposal = fixture
            .state
            .propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[paid_receiver],
                fixture.account,
                ShieldedPool::Ironwood,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
            .unwrap();

        assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));
        let step = &proposal.steps().head;
        assert_eq!(
            step.transparent_inputs()
                .iter()
                .map(WalletTransparentOutput::outpoint)
                .collect::<Vec<_>>(),
            [&fixture.outpoint]
        );
        assert_eq!(step.balance().fee_required(), exp_fee);
        let change = step.balance().proposed_change();
        assert_eq!(change.len(), 1);
        assert_eq!(change[0].output_pool(), PoolType::IRONWOOD);
        assert_eq!(change[0].value(), exp_shielded);

        let usk = fixture.state.test_account().unwrap().usk().clone();
        let mut signer = PqSpendFixture::signer(&fixture.state);
        signer.register(fixture.paid_origin, fixture.paid_key);
        let keys = SpendingKeys::from_unified_spending_key(usk).with_pq_signer(signer);
        let txid = create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
            fixture.state.wallet_mut(),
            &params,
            &test_clock(),
            &mut test_rng(),
            &MockSpendProver,
            &MockOutputProver,
            &keys,
            OvkPolicy::Sender,
            &proposal,
            None,
        )
        .unwrap()
        .head;
        let balance_after = balance(&fixture.state);

        assert_eq!(balance_before.pq_balance().total(), fixture.value);
        assert_eq!(balance_before.ironwood_balance().total(), Zatoshis::ZERO);
        assert_eq!(balance_after.pq_balance().total(), Zatoshis::ZERO);
        assert_eq!(balance_after.ironwood_balance().total(), exp_shielded);
        assert_eq!(
            balance_after.ironwood_balance().spendable_value(),
            Zatoshis::ZERO
        );
        let tx = fixture.built_transaction(txid);
        assert_eq!(tx.version(), TxVersion::V7);
        let bundle = tx.transparent_bundle().unwrap();
        assert_eq!(
            bundle
                .pq_inputs()
                .iter()
                .map(pq::Input::prevout)
                .collect::<Vec<_>>(),
            [&fixture.outpoint]
        );
        assert!(bundle.vin().is_empty());
        assert!(bundle.vout().is_empty());
        assert!(bundle.pq_outputs().is_empty());
        assert!(tx.ironwood_bundle().is_some());
        assert_eq!(
            tx.fee_paid(|outpoint| Ok::<_, BalanceError>(
                (outpoint == &fixture.outpoint).then_some(fixture.value)
            ))
            .unwrap(),
            Some(exp_fee)
        );

        let (mined_height, _) = fixture.state.generate_next_block_including(txid);
        fixture.state.scan_cached_blocks(mined_height, 1);

        let balance_mined = balance(&fixture.state);
        let unspent = fixture
            .state
            .wallet()
            .get_unspent_transparent_output(&fixture.outpoint, next_height(&fixture.state))
            .unwrap();
        assert_eq!(balance_mined.pq_balance().total(), Zatoshis::ZERO);
        assert_eq!(
            balance_mined.ironwood_balance().spendable_value(),
            exp_shielded
        );
        assert_eq!(balance_mined.total(), exp_shielded);
        assert_eq!(unspent, None);
    }

    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    #[test]
    fn shielding_everything_reports_a_locked_zip333_coin_as_left_behind() {
        let mut fixture = PqSpendFixture::receive();
        let target_height = next_height(&fixture.state);
        let paid_pq_receiver = pq_receiver(&fixture.paid_key);
        let paid_receiver = TransparentReceiver::from(paid_pq_receiver);
        let txid = TxId::from_bytes(*fixture.outpoint.hash());
        let output = OutputRef::new(txid, PoolType::TRANSPARENT, fixture.outpoint.n());
        let owner = LockOwner::random(&mut test_rng());
        let lock_expiry = BlockHeight::from(target_height);
        fixture
            .state
            .wallet_mut()
            .lock_outputs(&[output], owner, lock_expiry)
            .unwrap();
        let account = fixture.account;
        let mut propose = |mode| {
            fixture.state.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[paid_receiver],
                account,
                ShieldedPool::Ironwood,
                mode,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
        };

        let everything = propose(MaxSpendMode::Everything);
        let max_spendable = propose(MaxSpendMode::MaxSpendable);

        assert_matches!(
            everything,
            Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
                if value_left == fixture.value
        );
        // Nothing is selectable, so nothing is available to shield.
        assert_matches!(
            max_spendable,
            Err(Error::Change(ChangeError::InsufficientFunds { available, .. }))
                if available == Zatoshis::ZERO
        );
    }

    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    proptest! {
        // Each case builds a wallet and derives post-quantum keys.
        #![proptest_config(ProptestConfig::with_cases(4))]

        /// Under `MaxSpendMode::Everything`, a legacy coin that is worth more than the fee for
        /// its input in a transaction of the suggested version, and less than that fee in a
        /// version 7 transaction, is spent when the ZIP 333 coin is not worth its fee.
        #[test]
        fn shielding_everything_spends_a_legacy_coin_that_is_economic_at_the_suggested_version(
            legacy_outpoints in collection::btree_set(arb_outpoint(), 2),
        ) {
            let fee_rule = version_sensitive_fee_rule();
            let mut fixture = PqSpendFixture::receive_worth(UNECONOMIC_PQ_VALUE);
            let account = fixture.account;
            let legacy_address = fixture
                .state
                .wallet()
                .get_transparent_receivers(account, false, false)
                .unwrap()
                .keys()
                .find_map(|receiver| receiver.legacy().copied())
                .unwrap();
            let mined_height = fixture.state.wallet().chain_height().unwrap();
            let legacy_script = Script::from(legacy_address.script());
            for (outpoint, value) in legacy_outpoints.iter().zip([LARGE_VALUE, VERSION_SENSITIVE_VALUE]) {
                let coin = TxOut::new(value, legacy_script.clone());
                let output = WalletTransparentOutput::from_parts(
                    outpoint.clone(), coin, mined_height, Some(account), None, None,
                )
                .unwrap();
                fixture.state.wallet_mut().put_received_transparent_utxo(&output).unwrap();
            }
            let paid_pq_receiver = pq_receiver(&fixture.paid_key);
            let paid_receiver = TransparentReceiver::from(paid_pq_receiver);
            let legacy_receiver = TransparentReceiver::from(legacy_address);
            let sources = [legacy_receiver, paid_receiver];

            let proposal = fixture
                .state
                .propose_shielding_to_pool(
                    &GreedyInputSelector::new(),
                    &fee_rule,
                    Zatoshis::ZERO,
                    &sources,
                    account,
                    ShieldedPool::Ironwood,
                    MaxSpendMode::Everything,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    None,
                )
                .unwrap();

            let spent = proposal
                .steps()
                .head
                .transparent_inputs()
                .iter()
                .map(|input| input.outpoint().clone())
                .collect::<BTreeSet<_>>();
            prop_assert_eq!(proposal.proposed_version(), None);
            prop_assert_eq!(spent, legacy_outpoints);
        }
    }

    /// A wallet that holds the ZIP 333 coin of [`PqSpendFixture`], and legacy coins that are each
    /// worth more than it, shielded under a transparent input share of one percent of a block.
    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    struct ShieldingCapFixture {
        pq: PqSpendFixture,
        legacy: Vec<OutPoint>,
        source_receivers: [TransparentReceiver; 2],
    }

    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    impl ShieldingCapFixture {
        /// The smallest share of a block that the selector can be given, so that few legacy
        /// coins fill it.
        const BLOCK_SPACE_PERCENT: u32 = 1;
        /// The denominator of a percentage.
        const PERCENT: usize = 100;

        /// Receives the largest number of legacy coins with which the ZIP 333 coin still fits
        /// the share, plus `extra_legacy_coins`.
        fn receive(extra_legacy_coins: usize) -> Self {
            let mut pq = PqSpendFixture::receive();
            let account = pq.account;
            let legacy_address = *pq
                .state
                .wallet()
                .get_last_generated_address_matching(
                    account,
                    UnifiedAddressRequest::AllAvailableKeys,
                )
                .unwrap()
                .unwrap()
                .transparent()
                .and_then(TransparentReceiver::legacy)
                .unwrap();
            let mined_height = BlockHeight::from(next_height(&pq.state)) - 1;
            // More valuable than the ZIP 333 coin, so that the selector considers each legacy
            // coin before it.
            let legacy_value = (PqSpendFixture::RECEIPT + PqSpendFixture::PAYMENT).unwrap();
            let coin = |i: usize| {
                let mut txid = [0; 32];
                let i_bytes = u64::try_from(i).unwrap().to_le_bytes();
                txid[..i_bytes.len()].copy_from_slice(&i_bytes);
                let outpoint = OutPoint::new(txid, 0);
                let txout = TxOut::new(legacy_value, legacy_address.script().into());
                WalletTransparentOutput::from_parts(
                    outpoint,
                    txout,
                    Some(mined_height),
                    Some(account),
                    Some(TransparentKeyScope::EXTERNAL),
                    None,
                )
                .unwrap()
            };

            let InputSize::Legacy(legacy_bytes) = coin(0).serialized_size(TxVersion::V7) else {
                panic!("a P2PKH coin is a legacy input of known size");
            };
            let budget = MAX_BLOCK_BYTES * Self::BLOCK_SPACE_PERCENT as usize / Self::PERCENT;
            let fitting_count = (budget - SINGLE_KEY_INPUT_BYTES) / legacy_bytes;
            let legacy = (0..fitting_count + extra_legacy_coins)
                .map(|i| {
                    let utxo = coin(i);
                    pq.state
                        .wallet_mut()
                        .put_received_transparent_utxo(&utxo)
                        .unwrap();
                    utxo.outpoint().clone()
                })
                .collect();
            let paid_receiver = TransparentReceiver::from(pq_receiver(&pq.paid_key));
            let source_receivers = [TransparentReceiver::from(legacy_address), paid_receiver];

            Self {
                pq,
                legacy,
                source_receivers,
            }
        }

        #[allow(clippy::type_complexity)]
        fn propose(
            &mut self,
            mode: MaxSpendMode,
        ) -> Result<
            Proposal<StandardFeeRule, Infallible>,
            ProposeShieldingErrT<
                TestDb,
                Infallible,
                GreedyInputSelector<TestDb>,
                SingleOutputChangeStrategy<StandardFeeRule, TestDb>,
            >,
        > {
            let selector = GreedyInputSelector::new()
                .with_shielding_block_space_percent(Self::BLOCK_SPACE_PERCENT);
            self.pq.state.propose_shielding_to_pool(
                &selector,
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &self.source_receivers,
                self.pq.account,
                ShieldedPool::Ironwood,
                mode,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
        }
    }

    /// Returns the outpoints of the transparent inputs of the first step of `proposal`.
    #[cfg(feature = "pq-transparent-tests")]
    fn selected_outpoints<FeeRuleT, NoteRef>(
        proposal: &Proposal<FeeRuleT, NoteRef>,
    ) -> BTreeSet<OutPoint> {
        proposal
            .steps()
            .head
            .transparent_inputs()
            .iter()
            .map(|input| input.outpoint().clone())
            .collect()
    }

    /// A legacy address that the wallet does not control.
    #[cfg(feature = "pq-transparent-tests")]
    const EXTERNAL_LEGACY_ADDRESS: TransparentAddress = TransparentAddress::PublicKeyHash([3; 20]);

    /// The hash of a TEX address that the wallet does not control.
    #[cfg(feature = "pq-transparent-tests")]
    const EXTERNAL_TEX_DATA: [u8; 20] = [4; 20];

    /// The actions of an Ironwood bundle with one output: the builder pads an Ironwood bundle to
    /// two actions.
    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    const IRONWOOD_SINGLE_OUTPUT_ACTIONS: u64 = 2;

    /// More than the fee for a P2PKH input at either version, under the standard fee rule and
    /// under `version_sensitive_fee_rule`.
    #[cfg(feature = "pq-transparent-tests")]
    const LARGE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);

    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    #[test]
    fn shielding_spends_a_zip333_coin_that_fits_the_share_left_by_legacy_coins() {
        const EXTRA_LEGACY_COINS: usize = 0;
        let mut fixture = ShieldingCapFixture::receive(EXTRA_LEGACY_COINS);
        let exp_selected = fixture
            .legacy
            .iter()
            .chain([&fixture.pq.outpoint])
            .cloned()
            .collect::<BTreeSet<_>>();

        let max_spendable = fixture.propose(MaxSpendMode::MaxSpendable).unwrap();
        let everything = fixture.propose(MaxSpendMode::Everything).unwrap();

        for proposal in [&max_spendable, &everything] {
            assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));
            assert_eq!(selected_outpoints(proposal), exp_selected);
        }
    }

    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    #[test]
    fn shielding_leaves_behind_a_zip333_coin_that_legacy_coins_crowd_out_of_the_share() {
        const EXTRA_LEGACY_COINS: usize = 1;
        let mut fixture = ShieldingCapFixture::receive(EXTRA_LEGACY_COINS);
        let exp_selected = fixture.legacy.iter().cloned().collect::<BTreeSet<_>>();
        let exp_value_left = fixture.pq.value;

        let max_spendable = fixture.propose(MaxSpendMode::MaxSpendable).unwrap();
        let everything = fixture.propose(MaxSpendMode::Everything);

        assert_eq!(selected_outpoints(&max_spendable), exp_selected);
        assert_matches!(
            everything,
            Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
                if value_left == exp_value_left
        );
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_spends_a_zip333_coin_to_a_legacy_address() {
        let mut fixture = PqSpendFixture::receive();
        let policy = TransparentSpendPolicy::any_account_pq_receiver();
        let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
        let exp_version = TxVersion::V7;
        let exp_spent = BTreeSet::from([fixture.outpoint.clone()]);
        let exp_fee = fixture.expected_fee();
        let exp_payment = (fixture.value - exp_fee).unwrap();
        let exp_pq_inputs = vec![fixture.outpoint.clone()];
        let exp_recipient = Some(EXTERNAL_LEGACY_ADDRESS);

        let proposal = fixture
            .send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            )
            .unwrap();
        let (decoded, txids) = fixture.round_trip_and_build(&proposal);
        let tx = fixture.built_transaction(txids[0]);
        let bundle = tx.transparent_bundle().unwrap();
        let pq_inputs = bundle
            .pq_inputs()
            .iter()
            .map(|input| input.prevout().clone())
            .collect::<Vec<_>>();

        assert_eq!(decoded.proposed_version(), Some(exp_version));
        assert_eq!(selected_outpoints(&decoded), exp_spent);
        assert_eq!(decoded.payment_total(), Ok(exp_payment));
        assert_eq!(decoded.steps().head.balance().fee_required(), exp_fee);
        assert_eq!(txids.len(), 1);
        assert_eq!(tx.version(), exp_version);
        assert_eq!(pq_inputs, exp_pq_inputs);
        assert!(bundle.pq_outputs().is_empty());
        assert_eq!(bundle.vout().len(), 1);
        assert_eq!(bundle.vout()[0].value(), exp_payment);
        assert_eq!(bundle.vout()[0].recipient_address(), exp_recipient);
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_spends_a_zip333_coin_to_a_pq_receiver() {
        let mut fixture = PqSpendFixture::receive();
        let policy = TransparentSpendPolicy::any_account_pq_receiver();
        let exp_receiver = PqSpendFixture::payment_receiver();
        let recipient = Address::from(TransparentReceiver::from(exp_receiver));
        let exp_version = TxVersion::V7;
        let exp_spent = BTreeSet::from([fixture.outpoint.clone()]);
        let exp_fee = fixture.expected_fee();
        let exp_payment = (fixture.value - exp_fee).unwrap();

        let proposal = fixture
            .send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            )
            .unwrap();
        let (decoded, txids) = fixture.round_trip_and_build(&proposal);
        let tx = fixture.built_transaction(txids[0]);
        let bundle = tx.transparent_bundle().unwrap();
        let outputs = bundle.pq_outputs();

        assert_eq!(decoded.proposed_version(), Some(exp_version));
        assert_eq!(selected_outpoints(&decoded), exp_spent);
        assert_eq!(decoded.payment_total(), Ok(exp_payment));
        assert_eq!(decoded.steps().head.balance().fee_required(), exp_fee);
        assert!(bundle.vout().is_empty());
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].value(), exp_payment);
        assert_eq!(
            outputs[0].commitment().as_bytes(),
            exp_receiver.commitment()
        );
    }

    #[cfg(all(feature = "pq-transparent-tests", feature = "orchard"))]
    #[test]
    fn send_max_spends_a_zip333_coin_into_ironwood() {
        let mut fixture = PqSpendFixture::receive();
        let policy = TransparentSpendPolicy::any_account_pq_receiver();
        let recipient = {
            let (address, _) = fixture
                .state
                .test_account()
                .unwrap()
                .usk()
                .default_address(UnifiedAddressRequest::AllAvailableKeys);
            Address::from(address)
        };
        let exp_version = TxVersion::V7;
        let exp_spent = BTreeSet::from([fixture.outpoint.clone()]);
        let exp_pool = PoolType::IRONWOOD;
        let exp_fee = {
            let height = BlockHeight::from(next_height(&fixture.state));
            let exp_actions = NU8_SINGLE_KEY_INPUT_ACTIONS + IRONWOOD_SINGLE_OUTPUT_ACTIONS;
            (marginal_fee(fixture.state.network(), height) * exp_actions).unwrap()
        };
        let exp_payment = (fixture.value - exp_fee).unwrap();

        let proposal = fixture
            .send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            )
            .unwrap();
        let (decoded, txids) = fixture.round_trip_and_build(&proposal);
        let tx = fixture.built_transaction(txids[0]);

        assert_eq!(decoded.proposed_version(), Some(exp_version));
        assert_eq!(selected_outpoints(&decoded), exp_spent);
        assert_eq!(
            decoded.steps().head.payment_pools().get(&0),
            Some(&exp_pool)
        );
        assert_eq!(decoded.payment_total(), Ok(exp_payment));
        assert_eq!(decoded.steps().head.balance().fee_required(), exp_fee);
        assert_eq!(tx.version(), exp_version);
        assert!(tx.ironwood_bundle().is_some());
    }

    #[cfg(feature = "pq-transparent-tests")]
    proptest! {
        // Each case builds a wallet and derives post-quantum keys.
        #![proptest_config(ProptestConfig::with_cases(4))]

        /// A ZIP 333 coin and a legacy coin are spent together in one version 7 transaction, which
        /// pays their value net of its fee.
        #[test]
        fn send_max_spends_a_zip333_coin_and_a_legacy_coin_together(
            funding_prevout in arb_outpoint(),
        ) {
            let mut fixture = PqSpendFixture::receive();
            let legacy_outpoint = fixture.receive_legacy(funding_prevout, LARGE_VALUE);
            let policy = TransparentSpendPolicy::any_account_receiver();
            let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
            let exp_version = TxVersion::V7;
            let exp_spent = BTreeSet::from([fixture.outpoint.clone(), legacy_outpoint.clone()]);
            let exp_input_total = (fixture.value + LARGE_VALUE).unwrap();

            let proposal = fixture
                .send_max(
                    &StandardFeeRule::Zip317,
                    &policy,
                    &recipient,
                    MaxSpendMode::Everything,
                )
                .unwrap();
            let (decoded, txids) = fixture.round_trip_and_build(&proposal);
            let fee = decoded.steps().head.balance().fee_required();
            let payment = decoded.payment_total().unwrap();
            let tx = fixture.built_transaction(txids[0]);
            let bundle = tx.transparent_bundle().unwrap();
            let fee_paid = {
                let input_values = [
                    (fixture.outpoint.clone(), fixture.value),
                    (legacy_outpoint, LARGE_VALUE),
                ];
                tx.fee_paid(|outpoint| {
                    let value = input_values
                        .iter()
                        .find_map(|(spent, value)| (spent == outpoint).then_some(*value));
                    Ok::<_, BalanceError>(value)
                })
                .unwrap()
            };

            prop_assert_eq!(decoded.proposed_version(), Some(exp_version));
            prop_assert_eq!(selected_outpoints(&decoded), exp_spent);
            prop_assert_eq!(payment + fee, Some(exp_input_total));
            prop_assert_eq!(bundle.pq_inputs().len(), 1);
            prop_assert_eq!(bundle.vin().len(), 1);
            prop_assert_eq!(bundle.vout().len(), 1);
            prop_assert_eq!(fee_paid, Some(fee));
        }
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_spends_a_sapling_note_and_a_zip333_coin_together() {
        let mut fixture = PqSpendFixture::receive();
        fixture.receive_sapling_note(LARGE_VALUE);
        let policy = TransparentSpendPolicy::any_account_pq_receiver();
        let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
        let exp_version = TxVersion::V7;
        let exp_spent = BTreeSet::from([fixture.outpoint.clone()]);
        let exp_note_count = 1;
        let exp_input_total = (fixture.value + LARGE_VALUE).unwrap();

        let proposal = fixture
            .send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            )
            .unwrap();
        let (decoded, txids) = fixture.round_trip_and_build(&proposal);
        let step = &decoded.steps().head;
        let note_count = step
            .shielded_inputs()
            .map_or(0, |inputs| inputs.notes().len());
        let fee = step.balance().fee_required();
        let payment = decoded.payment_total().unwrap();
        let tx = fixture.built_transaction(txids[0]);

        assert_eq!(decoded.proposed_version(), Some(exp_version));
        assert_eq!(selected_outpoints(&decoded), exp_spent);
        assert_eq!(note_count, exp_note_count);
        assert_eq!(payment + fee, Some(exp_input_total));
        assert_eq!(tx.version(), exp_version);
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_everything_reports_a_locked_zip333_coin_as_left_behind() {
        let mut fixture = PqSpendFixture::receive();
        fixture.lock_coin();
        let policy = TransparentSpendPolicy::any_account_pq_receiver();
        let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);

        let everything = fixture.send_max(
            &StandardFeeRule::Zip317,
            &policy,
            &recipient,
            MaxSpendMode::Everything,
        );
        let max_spendable = fixture.send_max(
            &StandardFeeRule::Zip317,
            &policy,
            &recipient,
            MaxSpendMode::MaxSpendable,
        );

        assert_matches!(
            everything,
            Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
                if value_left == fixture.value
        );
        assert_matches!(
            max_spendable,
            Err(Error::InsufficientFunds { available, .. }) if available == Zatoshis::ZERO
        );
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_everything_reports_a_locked_zip333_coin_beside_a_note_as_left_behind() {
        let mut fixture = PqSpendFixture::receive();
        fixture.receive_sapling_note(LARGE_VALUE);
        fixture.lock_coin();
        let policy = TransparentSpendPolicy::any_account_pq_receiver();
        let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
        let exp_value_left = fixture.value;
        let exp_spent = BTreeSet::new();

        let everything = fixture.send_max(
            &StandardFeeRule::Zip317,
            &policy,
            &recipient,
            MaxSpendMode::Everything,
        );
        let max_spendable = fixture
            .send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::MaxSpendable,
            )
            .unwrap();
        let fee = max_spendable.steps().head.balance().fee_required();
        let payment = max_spendable.payment_total().unwrap();

        assert_matches!(
            everything,
            Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
                if value_left == exp_value_left
        );
        assert_eq!(selected_outpoints(&max_spendable), exp_spent);
        assert_eq!(payment + fee, Some(LARGE_VALUE));
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_locks_the_inputs_it_selects() {
        /// The number of blocks for which the proposal locks its inputs.
        const LOCK_BLOCKS: u32 = 10;
        let mut fixture = PqSpendFixture::receive();
        fixture.receive_sapling_note(LARGE_VALUE);
        let policy = TransparentSpendPolicy::any_account_pq_receiver();
        let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
        let lock = {
            let owner = LockOwner::random(&mut test_rng());
            Some(LockRequest::new(owner, LOCK_BLOCKS))
        };

        let locking = fixture.send_max_locking(
            &StandardFeeRule::Zip317,
            &policy,
            &recipient,
            MaxSpendMode::Everything,
            lock,
        );
        let after_locking = fixture.send_max(
            &StandardFeeRule::Zip317,
            &policy,
            &recipient,
            MaxSpendMode::MaxSpendable,
        );

        assert!(locking.is_ok());
        assert_matches!(
            after_locking,
            Err(Error::InsufficientFunds { available, .. }) if available == Zatoshis::ZERO
        );
    }

    #[cfg(feature = "pq-transparent-tests")]
    proptest! {
        // Each case builds a wallet and derives post-quantum keys.
        #![proptest_config(ProptestConfig::with_cases(4))]

        /// A policy that names a receiver at which the wallet holds an output of another
        /// account is rejected, as for shielding.
        #[test]
        fn send_max_rejects_a_receiver_of_another_account(
            other_seed in prop::array::uniform32(any::<u8>()),
            funding_prevout in arb_outpoint(),
        ) {
            let mut fixture = PqSpendFixture::receive();
            let foreign_address = {
                let other_account = {
                    let birthday = {
                        let chain_state = fixture
                            .state
                            .latest_cached_block()
                            .unwrap()
                            .chain_state()
                            .clone();
                        let recover_until = None;
                        AccountBirthday::from_parts(chain_state, recover_until)
                    };
                    let other_usk = UnifiedSpendingKey::from_seed(
                        fixture.state.network(),
                        &other_seed,
                        zip32::AccountId::ZERO,
                    )
                    .unwrap();
                    let other_ufvk = other_usk.to_unified_full_viewing_key();
                    let account_name = "other";
                    let purpose = AccountPurpose::ViewOnly;
                    let key_source = None;
                    fixture
                        .state
                        .wallet_mut()
                        .import_account_ufvk(
                            account_name,
                            &other_ufvk,
                            &birthday,
                            purpose,
                            key_source,
                        )
                        .unwrap()
                        .id()
                };
                *fixture
                    .state
                    .wallet()
                    .get_last_generated_address_matching(
                        other_account,
                        UnifiedAddressRequest::AllAvailableKeys,
                    )
                    .unwrap()
                    .unwrap()
                    .transparent()
                    .and_then(TransparentReceiver::legacy)
                    .unwrap()
            };
            fixture.receive_transparent(foreign_address, funding_prevout, LARGE_VALUE);
            let policy = TransparentSpendPolicy::from_one_address(foreign_address);
            let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
            let exp_receiver = TransparentReceiver::from(foreign_address);

            let result = fixture.send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            );

            prop_assert!(matches!(
                result,
                Err(Error::Proposal(ProposalError::ShieldingSourceNotOwned(receiver)))
                    if receiver == exp_receiver
            ));
        }

        /// An output at an ephemeral address is not spent together with a note.
        #[test]
        fn send_max_rejects_an_ephemeral_coin_beside_a_note(
            funding_prevout in arb_outpoint(),
        ) {
            let mut fixture = PqSpendFixture::receive();
            fixture.receive_sapling_note(LARGE_VALUE);
            let ephemeral_address = {
                let account = fixture.account;
                let reserved = {
                    let address_count = 1;
                    let expiry = TransactionExpiry::NEVER;
                    fixture
                        .state
                        .wallet_mut()
                        .reserve_next_n_ephemeral_addresses(account, address_count, expiry)
                        .unwrap()
                };
                reserved[0].0
            };
            fixture.receive_transparent(ephemeral_address, funding_prevout, LARGE_VALUE);
            let policy = TransparentSpendPolicy::from_one_address(ephemeral_address);
            let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);

            let result = fixture.send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            );

            prop_assert!(matches!(
                result,
                Err(Error::Proposal(ProposalError::EphemeralAddressLinkability))
            ));
        }
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_spends_a_zip333_coin_to_a_tex_address() {
        let mut fixture = PqSpendFixture::receive();
        let policy = TransparentSpendPolicy::any_account_pq_receiver();
        let recipient = Address::Tex(EXTERNAL_TEX_DATA);
        let exp_version = TxVersion::V7;
        let exp_spent = BTreeSet::from([fixture.outpoint.clone()]);
        let exp_step_count = 2;
        let exp_recipient = Some(TransparentAddress::PublicKeyHash(EXTERNAL_TEX_DATA));

        let proposal = fixture
            .send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            )
            .unwrap();
        let (decoded, txids) = fixture.round_trip_and_build(&proposal);
        let fees = decoded
            .steps()
            .iter()
            .map(|step| step.balance().fee_required())
            .try_fold(Zatoshis::ZERO, |total, fee| total + fee)
            .unwrap();
        let payment = decoded.payment_total().unwrap();
        let second = fixture.built_transaction(txids[1]);
        let second_outputs = second.transparent_bundle().unwrap().vout();

        assert_eq!(decoded.proposed_version(), Some(exp_version));
        assert_eq!(decoded.steps().len(), exp_step_count);
        assert_eq!(txids.len(), exp_step_count);
        assert_eq!(selected_outpoints(&decoded), exp_spent);
        assert_eq!(payment + fees, Some(fixture.value));
        assert_eq!(second_outputs.len(), 1);
        assert_eq!(second_outputs[0].value(), payment);
        assert_eq!(second_outputs[0].recipient_address(), exp_recipient);
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_with_a_legacy_policy_does_not_spend_a_zip333_coin() {
        let mut fixture = PqSpendFixture::receive();
        let policy = TransparentSpendPolicy::any_account_addr();
        let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);

        let result = fixture.send_max(
            &StandardFeeRule::Zip317,
            &policy,
            &recipient,
            MaxSpendMode::Everything,
        );

        assert_matches!(
            result,
            Err(Error::InsufficientFunds { available, .. }) if available == Zatoshis::ZERO
        );
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_rejects_a_coinbase_policy() {
        let mut fixture = PqSpendFixture::receive();
        let policy = TransparentSpendPolicy::any_account_pq_receiver()
            .with_coinbase(CoinbasePolicy::OnlyCoinbase);
        let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);

        let result = fixture.send_max(
            &StandardFeeRule::Zip317,
            &policy,
            &recipient,
            MaxSpendMode::Everything,
        );

        assert_matches!(result, Err(Error::ProposalNotSupported));
    }

    /// Returns the size of the first transaction of `proposal`, as
    /// `Proposal::check_transaction_size` estimates it.
    #[cfg(feature = "pq-transparent-tests")]
    fn estimated_size<FeeRuleT, NoteRef>(
        proposal: &Proposal<FeeRuleT, NoteRef>,
        params: &LocalNetwork,
    ) -> usize {
        /// A bound below the size of every transaction.
        const TINY_BOUND: usize = 1;
        let bound = MaxTransactionSize::new(TINY_BOUND).unwrap();
        match proposal.check_transaction_size(params, bound) {
            Err(ProposalError::TransactionTooLarge { estimated_size, .. }) => estimated_size,
            other => panic!("expected the transaction to exceed the bound: {other:?}"),
        }
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_rejects_a_sapling_recipient_for_transparent_value_from_nu8() {
        let mut fixture = PqSpendFixture::receive();
        let recipient = {
            let (_, sapling_address) =
                SaplingPoolTester::test_account_fvk(&fixture.state).default_address();
            Address::from(sapling_address)
        };
        let policy = TransparentSpendPolicy::any_account_pq_receiver();

        let result = fixture.send_max(
            &StandardFeeRule::Zip317,
            &policy,
            &recipient,
            MaxSpendMode::Everything,
        );

        assert_matches!(
            result,
            Err(Error::Proposal(ProposalError::ShieldingPoolUnavailable(
                ShieldedPool::Sapling
            )))
        );
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn send_max_leaves_out_a_coin_that_does_not_fit_beside_the_notes() {
        /// Enough notes that they take more space than the shielding share reserves for outputs,
        /// so that the room they leave, and not the share, is the limit that leaves the coin out.
        const NOTE_COUNT: usize = 60;
        let mut fixture = PqSpendFixture::receive();
        for _ in 0..NOTE_COUNT {
            fixture.receive_sapling_note(LARGE_VALUE);
        }
        let params = *fixture.state.network();
        let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
        let pq_policy = TransparentSpendPolicy::any_account_pq_receiver();
        let notes_size = {
            // The account has no legacy coin, so this policy spends the notes only.
            let notes_only_policy = TransparentSpendPolicy::any_account_addr();
            let notes_only = fixture
                .send_max(
                    &StandardFeeRule::Zip317,
                    &notes_only_policy,
                    &recipient,
                    MaxSpendMode::MaxSpendable,
                )
                .unwrap();
            estimated_size(&notes_only, &params)
        };
        // The notes fit within this bound; the notes and the coin do not.
        let bound = {
            let with_coin = fixture
                .send_max(
                    &StandardFeeRule::Zip317,
                    &pq_policy,
                    &recipient,
                    MaxSpendMode::MaxSpendable,
                )
                .unwrap();
            let full_size = estimated_size(&with_coin, &params);
            MaxTransactionSize::new(full_size - 1).unwrap()
        };
        let lock_inputs = None;
        let exp_value_left = fixture.value;
        let exp_spent = BTreeSet::new();

        let everything = fixture.send_max_with(
            &StandardFeeRule::Zip317,
            &pq_policy,
            &recipient,
            MaxSpendMode::Everything,
            lock_inputs,
            bound,
        );
        let max_spendable = fixture
            .send_max_with(
                &StandardFeeRule::Zip317,
                &pq_policy,
                &recipient,
                MaxSpendMode::MaxSpendable,
                lock_inputs,
                bound,
            )
            .unwrap();

        assert!(notes_size <= bound.bytes());
        assert_matches!(
            everything,
            Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
                if value_left == exp_value_left
        );
        assert_eq!(selected_outpoints(&max_spendable), exp_spent);
    }

    #[cfg(feature = "pq-transparent-tests")]
    proptest! {
        // Each case builds a wallet and derives post-quantum keys.
        #![proptest_config(ProptestConfig::with_cases(4))]

        /// Under `MaxSpendMode::Everything`, a coin that is worth its input fee but cannot pay the
        /// fee of the transaction is reported as insufficient funds, not as left behind.
        #[test]
        fn send_max_everything_reports_a_coin_short_of_the_fee_as_insufficient(
            funding_prevout in arb_outpoint(),
        ) {
            /// The amount by which the coin exceeds the fee for its input.
            const ABOVE_INPUT_FEE: Zatoshis = Zatoshis::const_from_u64(1);
            let mut fixture = PqSpendFixture::receive();
            let value = {
                let height = BlockHeight::from(next_height(&fixture.state));
                let input_fee = marginal_fee(fixture.state.network(), height);
                (input_fee + ABOVE_INPUT_FEE).unwrap()
            };
            fixture.receive_legacy(funding_prevout, value);
            let policy = TransparentSpendPolicy::any_account_addr();
            let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
            let exp_available = value;

            let result = fixture.send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            );

            let is_insufficient = matches!(
                result,
                Err(Error::InsufficientFunds { available, .. }) if available == exp_available
            );
            prop_assert!(is_insufficient);
        }

        /// When funds are insufficient for a payment to a post-quantum receiver, a legacy coin is
        /// judged at version 7, which the payment requires, as it is when funds suffice.
        #[test]
        fn send_max_judges_coins_at_the_payment_version_when_funds_are_insufficient(
            funding_prevout in arb_outpoint(),
        ) {
            let fee_rule = version_sensitive_fee_rule();
            let mut fixture = PqSpendFixture::receive_worth(UNECONOMIC_PQ_VALUE);
            fixture.receive_legacy(funding_prevout, VERSION_SENSITIVE_VALUE);
            let policy = TransparentSpendPolicy::any_account_receiver();
            let recipient =
                Address::from(TransparentReceiver::from(PqSpendFixture::payment_receiver()));

            let result = fixture.send_max(&fee_rule, &policy, &recipient, MaxSpendMode::Everything);

            let is_insufficient = matches!(result, Err(Error::InsufficientFunds { .. }));
            prop_assert!(is_insufficient);
        }

        /// A coin whose funding transaction the wallet does not know to be non-coinbase is not
        /// spent, and `MaxSpendMode::Everything` reports it as left behind.
        #[test]
        fn send_max_does_not_spend_a_coin_of_unknown_origin(outpoint in arb_outpoint()) {
            let mut fixture = PqSpendFixture::receive();
            fixture.receive_legacy_of_unknown_origin(outpoint, LARGE_VALUE);
            let policy = TransparentSpendPolicy::any_account_addr();
            let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);

            let everything = fixture.send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            );
            let max_spendable = fixture.send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::MaxSpendable,
            );

            let is_reported_left_behind = matches!(
                everything,
                Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
                    if value_left == LARGE_VALUE
            );
            prop_assert!(is_reported_left_behind);
            let is_insufficient = matches!(
                max_spendable,
                Err(Error::InsufficientFunds { available, .. }) if available == Zatoshis::ZERO
            );
            prop_assert!(is_insufficient);
        }

        /// A policy that admits any legacy address does not spend a coin at an ephemeral address,
        /// and `MaxSpendMode::Everything` reports it as left behind.
        #[test]
        fn send_max_everything_reports_an_ephemeral_coin_as_left_behind(
            funding_prevout in arb_outpoint(),
        ) {
            let mut fixture = PqSpendFixture::receive();
            let ephemeral_address = {
                let account = fixture.account;
                let reserved = {
                    let address_count = 1;
                    let expiry = TransactionExpiry::NEVER;
                    fixture
                        .state
                        .wallet_mut()
                        .reserve_next_n_ephemeral_addresses(account, address_count, expiry)
                        .unwrap()
                };
                reserved[0].0
            };
            fixture.receive_transparent(ephemeral_address, funding_prevout, LARGE_VALUE);
            let policy = TransparentSpendPolicy::any_account_addr();
            let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);

            let everything = fixture.send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::Everything,
            );
            let max_spendable = fixture.send_max(
                &StandardFeeRule::Zip317,
                &policy,
                &recipient,
                MaxSpendMode::MaxSpendable,
            );

            let is_reported_left_behind = matches!(
                everything,
                Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
                    if value_left == LARGE_VALUE
            );
            prop_assert!(is_reported_left_behind);
            let is_insufficient = matches!(
                max_spendable,
                Err(Error::InsufficientFunds { available, .. }) if available == Zatoshis::ZERO
            );
            prop_assert!(is_insufficient);
        }

        /// A policy that admits any receiver spends the legacy coins of a spending account that
        /// has no ZIP 32 account index.
        #[test]
        fn send_max_spends_any_receiver_of_an_account_without_a_zip32_index(
            seed in prop::array::uniform32(any::<u8>()),
            funding_prevout in arb_outpoint(),
        ) {
            let mut fixture = PqSpendFixture::receive();
            let imported = {
                let birthday = {
                    let chain_state = fixture
                        .state
                        .latest_cached_block()
                        .unwrap()
                        .chain_state()
                        .clone();
                    let recover_until = None;
                    AccountBirthday::from_parts(chain_state, recover_until)
                };
                let usk = UnifiedSpendingKey::from_seed(
                    fixture.state.network(),
                    &seed,
                    zip32::AccountId::ZERO,
                )
                .unwrap();
                let ufvk = usk.to_unified_full_viewing_key();
                let account_name = "imported";
                let purpose = AccountPurpose::Spending { derivation: None };
                let key_source = None;
                fixture
                    .state
                    .wallet_mut()
                    .import_account_ufvk(account_name, &ufvk, &birthday, purpose, key_source)
                    .unwrap()
                    .id()
            };
            let outpoint = {
                let address = *fixture
                    .state
                    .wallet()
                    .get_last_generated_address_matching(
                        imported,
                        UnifiedAddressRequest::AllAvailableKeys,
                    )
                    .unwrap()
                    .unwrap()
                    .transparent()
                    .and_then(TransparentReceiver::legacy)
                    .unwrap();
                fixture.receive_transparent(address, funding_prevout, LARGE_VALUE)
            };
            // The fixture proposes for the imported account from here on.
            fixture.account = imported;
            let policy = TransparentSpendPolicy::any_account_receiver();
            let recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
            let exp_spent = BTreeSet::from([outpoint]);

            let proposal = fixture
                .send_max(
                    &StandardFeeRule::Zip317,
                    &policy,
                    &recipient,
                    MaxSpendMode::MaxSpendable,
                )
                .unwrap();

            prop_assert_eq!(selected_outpoints(&proposal), exp_spent);
        }
    }

    #[cfg(feature = "pq-transparent-tests")]
    proptest! {
        // Each case builds a wallet and derives post-quantum keys.
        #![proptest_config(ProptestConfig::with_cases(4))]

        /// A legacy coin worth more than the fee for its input in a transaction of the suggested
        /// version, and less than that fee in a version 7 transaction, is spent when the
        /// transaction is not version 7, and left out without being reported under
        /// `MaxSpendMode::Everything` when paying a post-quantum receiver requires version 7.
        /// A ZIP 333 coin worth less than its fee is never spent.
        #[test]
        fn send_max_judges_legacy_coins_at_the_version_of_the_transaction(
            funding_prevouts in collection::btree_set(arb_outpoint(), 2),
        ) {
            let fee_rule = version_sensitive_fee_rule();
            let mut fixture = PqSpendFixture::receive_worth(UNECONOMIC_PQ_VALUE);
            let mut prevouts = funding_prevouts.into_iter();
            let large_outpoint = fixture.receive_legacy(prevouts.next().unwrap(), LARGE_VALUE);
            let sensitive_outpoint =
                fixture.receive_legacy(prevouts.next().unwrap(), VERSION_SENSITIVE_VALUE);
            let policy = TransparentSpendPolicy::any_account_receiver();
            let legacy_recipient = Address::Transparent(EXTERNAL_LEGACY_ADDRESS);
            let pq_recipient =
                Address::from(TransparentReceiver::from(PqSpendFixture::payment_receiver()));
            let exp_spent_at_suggested_version =
                BTreeSet::from([large_outpoint.clone(), sensitive_outpoint]);
            let exp_spent_at_v7 = BTreeSet::from([large_outpoint]);
            let exp_version_to_legacy = None;
            let exp_version_to_pq = Some(TxVersion::V7);

            let to_legacy = fixture
                .send_max(&fee_rule, &policy, &legacy_recipient, MaxSpendMode::Everything)
                .unwrap();
            let to_pq = fixture
                .send_max(&fee_rule, &policy, &pq_recipient, MaxSpendMode::Everything)
                .unwrap();

            prop_assert_eq!(to_legacy.proposed_version(), exp_version_to_legacy);
            prop_assert_eq!(
                selected_outpoints(&to_legacy),
                exp_spent_at_suggested_version
            );
            prop_assert_eq!(to_pq.proposed_version(), exp_version_to_pq);
            prop_assert_eq!(
                selected_outpoints(&to_pq),
                exp_spent_at_v7
            );
        }
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn signer_registered_with_returned_origins_spends_zip333_coin() {
        let mut fixture = PqSpendFixture::receive();
        let paid_origin = fixture.paid_origin;
        let change_origin = PqKeyOrigin::zip333(
            paid_origin.network(),
            paid_origin.account(),
            Scope::External,
            PqKeyIndex::ZERO,
            paid_origin.scheme(),
            paid_origin.mode(),
        );
        let origins = fixture
            .state
            .wallet()
            .get_pq_spending_key_origins(fixture.account)
            .unwrap();
        assert_eq!(
            origins,
            [
                (fixture.change_key, change_origin),
                (fixture.paid_key, paid_origin)
            ]
        );

        let proposal = fixture.proposal();
        let params = *fixture.state.network();
        let usk = fixture.state.test_account().unwrap().usk().clone();
        let mut signer = PqSpendFixture::signer(&fixture.state);
        for (public_key, origin) in origins {
            signer.register(origin, public_key);
        }
        let keys = SpendingKeys::from_unified_spending_key(usk).with_pq_signer(signer);
        let txid = create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
            fixture.state.wallet_mut(),
            &params,
            &test_clock(),
            &mut test_rng(),
            &MockSpendProver,
            &MockOutputProver,
            &keys,
            OvkPolicy::Sender,
            &proposal,
            None,
        )
        .unwrap()
        .head;
        fixture.assert_spend(txid);
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn pq_receipt_requires_non_coinbase_evidence_before_maturity() {
        let mut fixture = PqSpendFixture::receive();
        let receiver = pq_receiver(&fixture.paid_key);
        let height = fixture.state.wallet().chain_height().unwrap().unwrap();
        // The UTXO stream supplies a mined height but no transaction or block index.
        let outpoint = OutPoint::new([3; 32], 0);
        let receipt = WalletTransparentOutput::from_pq_coin(
            outpoint.clone(),
            receiver_output(&receiver, fixture.value),
            Some(height),
            Some(fixture.account),
            None,
            None,
        );
        fixture
            .state
            .wallet_mut()
            .put_received_transparent_utxo(&receipt)
            .unwrap();
        let wallet = fixture.state.wallet();
        let receiver = TransparentReceiver::from(receiver);
        let mature = height + COINBASE_MATURITY_BLOCKS;
        let check = |height: BlockHeight, expected| {
            let target = TargetHeight::from(height);
            let direct = wallet
                .get_unspent_transparent_output(&outpoint, target)
                .unwrap();
            assert_eq!(direct.is_some(), expected);
            let by_address = wallet
                .get_spendable_transparent_outputs(
                    &receiver,
                    target,
                    ConfirmationsPolicy::MIN,
                    zcash_client_backend::data_api::wallet::SpendPurpose::Shielding,
                    CoinbaseFilter::AllTransparentOutputs,
                    LockFilter::Unfiltered,
                )
                .unwrap();
            let gathered = wallet
                .select_spendable_pq_outputs(
                    fixture.account,
                    target,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    Some(&[receiver]),
                    &BTreeSet::new(),
                    TargetValue::AllFunds(
                        zcash_client_backend::data_api::MaxSpendMode::MaxSpendable,
                    ),
                    usize::MAX,
                    LockFilter::Unfiltered,
                )
                .unwrap();
            for selected in [by_address, gathered] {
                assert_eq!(selected.iter().any(|u| u.outpoint() == &outpoint), expected);
            }
        };
        check(mature - 1, false);
        check(mature, true);
        for (block_index, spendable_before_maturity) in [(0, false), (1, true)] {
            wallet
                .db()
                .conn
                .execute(
                    "UPDATE transactions SET tx_index = ?1 WHERE txid = ?2",
                    rusqlite::params![block_index, outpoint.hash()],
                )
                .unwrap();
            check(mature - 1, spendable_before_maturity);
            check(mature, true);
        }
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn zip333_gather_honors_budget_confirmations_coinbase_filter_and_locks() {
        let mut fixture = PqSpendFixture::receive();
        let target = next_height(&fixture.state);
        let exp_receiver = TransparentReceiver::from(pq_receiver(&fixture.paid_key));
        let lock_filter = LockFilter::Policy(&LockedInputPolicy::Exclude);
        let gather = |state: &TestStateT, budget, confirmations, coinbase, lock_filter| {
            state
                .wallet()
                .select_spendable_pq_outputs(
                    fixture.account,
                    target,
                    confirmations,
                    coinbase,
                    Some(&[exp_receiver]),
                    &BTreeSet::new(),
                    TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                    budget,
                    lock_filter,
                )
                .unwrap()
        };
        let normal = CoinbaseFilter::NonCoinbaseOnly;
        let selected = gather(
            &fixture.state,
            SINGLE_KEY_INPUT_BYTES,
            ConfirmationsPolicy::MIN,
            normal,
            lock_filter,
        );
        assert_eq!(
            selected
                .iter()
                .map(WalletTransparentOutput::outpoint)
                .collect::<Vec<_>>(),
            [&fixture.outpoint]
        );
        assert!(
            gather(
                &fixture.state,
                SINGLE_KEY_INPUT_BYTES - 1,
                ConfirmationsPolicy::MIN,
                normal,
                lock_filter
            )
            .is_empty()
        );
        let two_confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(2, false);
        assert!(
            gather(
                &fixture.state,
                SINGLE_KEY_INPUT_BYTES,
                two_confirmations,
                normal,
                lock_filter
            )
            .is_empty()
        );
        assert!(
            gather(
                &fixture.state,
                SINGLE_KEY_INPUT_BYTES,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::CoinbaseOnly,
                lock_filter
            )
            .is_empty()
        );

        let output = OutputRef::new(
            TxId::from_bytes(*fixture.outpoint.hash()),
            PoolType::TRANSPARENT,
            fixture.outpoint.n(),
        );
        let owner = LockOwner::random(&mut test_rng());
        fixture
            .state
            .wallet_mut()
            .lock_outputs(&[output], owner, target.into())
            .unwrap();
        assert!(
            gather(
                &fixture.state,
                SINGLE_KEY_INPUT_BYTES,
                ConfirmationsPolicy::MIN,
                normal,
                lock_filter
            )
            .is_empty()
        );
    }

    /// Checks that, at the chain tip under `confirmations_policy`, the wallet snapshot (the
    /// balances of the wallet summary, without scan progress) reports `expected` as the
    /// post-quantum balance of `account`, and that [`WalletRead::get_transparent_balances`]
    /// reports `expected` as the balance of `receiver`.
    ///
    /// Precondition: `receiver` is the only post-quantum receiver of `account` that holds funds.
    #[cfg(feature = "pq-transparent-tests")]
    fn assert_pq_balance(
        st: &TestStateT,
        account: AccountUuid,
        receiver: PqP2shReceiver,
        confirmations_policy: ConfirmationsPolicy,
        expected: Balance,
        context: &str,
    ) {
        let snapshot = st
            .wallet()
            .db()
            .get_wallet_snapshot(confirmations_policy)
            .unwrap()
            .unwrap();
        assert_eq!(
            snapshot.account_balances()[&account].pq_balance(),
            &expected,
            "snapshot, {context}"
        );
        let per_receiver = st
            .wallet()
            .get_transparent_balances(account, next_height(st), confirmations_policy)
            .unwrap();
        assert_eq!(
            per_receiver
                .get(&TransparentReceiver::from(receiver))
                .map(|(_, balance)| *balance),
            Some(expected),
            "receiver balance, {context}"
        );
    }

    /// A payment spends a third-party post-quantum coin only once the coin has the
    /// confirmations required of an untrusted output, although the policy permits
    /// zero-confirmation shielding. Until then, the wallet summary and the receiver's balance
    /// report the coin's value as pending spendability, and from then on as spendable.
    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn zip333_payment_requires_untrusted_confirmations() {
        let mut fixture = PqSpendFixture::receive();
        // The fixture's chain holds a single block, so the policy requires a single confirmation
        // of trusted outputs, which places the anchor at that block. The other settings are those
        // of the default policy.
        let confirmations_policy = ConfirmationsPolicy::new(
            NonZeroU32::MIN,
            ConfirmationsPolicy::default().untrusted(),
            true,
        )
        .unwrap();
        let untrusted = u32::from(confirmations_policy.untrusted());
        // `PqSpendFixture::receive` mines the coin at the chain tip.
        let mined_height = fixture.state.wallet().chain_height().unwrap().unwrap();
        let confirmations = |fixture: &PqSpendFixture| {
            u32::from(next_height(&fixture.state)) - u32::from(mined_height)
        };
        let paid_receiver = pq_receiver(&fixture.paid_key);
        let mut pending = Balance::ZERO;
        pending.add_pending_spendable_value(fixture.value).unwrap();
        let mut spendable = Balance::ZERO;
        spendable.add_spendable_value(fixture.value).unwrap();

        assert_eq!(confirmations(&fixture), 1);
        assert_matches!(
            fixture.propose(confirmations_policy),
            Err(Error::InsufficientFunds { .. })
        );
        assert_pq_balance(
            &fixture.state,
            fixture.account,
            paid_receiver,
            confirmations_policy,
            pending,
            "1 confirmation",
        );

        fixture
            .state
            .generate_and_scan_empty_blocks(usize::try_from(untrusted - 2).unwrap());
        assert_eq!(confirmations(&fixture), untrusted - 1);
        assert_matches!(
            fixture.propose(confirmations_policy),
            Err(Error::InsufficientFunds { .. })
        );
        assert_pq_balance(
            &fixture.state,
            fixture.account,
            paid_receiver,
            confirmations_policy,
            pending,
            "untrusted - 1 confirmations",
        );

        fixture.state.generate_and_scan_empty_blocks(1);
        assert_eq!(confirmations(&fixture), untrusted);
        assert_pq_balance(
            &fixture.state,
            fixture.account,
            paid_receiver,
            confirmations_policy,
            spendable,
            "untrusted confirmations",
        );
        let proposal = fixture
            .propose(confirmations_policy)
            .expect("the coin has the required confirmations");
        assert_eq!(
            proposal
                .steps()
                .head
                .transparent_inputs()
                .iter()
                .map(WalletTransparentOutput::outpoint)
                .collect::<Vec<_>>(),
            [&fixture.outpoint]
        );
    }

    /// The change that the wallet sends to its own external post-quantum receiver is trusted: a
    /// payment gathers it once it has the confirmations required of a trusted output, which are
    /// fewer than those required of the third-party coin that it spends. Until then, the wallet
    /// summary and the receiver's balance report its value as change pending confirmation, and
    /// from then on as spendable.
    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn zip333_own_change_is_spendable_at_trusted_depth() {
        let mut fixture = PqSpendFixture::receive();
        let proposal = fixture.proposal();
        let params = *fixture.state.network();
        let usk = fixture.state.test_account().unwrap().usk().clone();
        let mut signer = PqSpendFixture::signer(&fixture.state);
        signer.register(fixture.paid_origin, fixture.paid_key);
        let keys = SpendingKeys::from_unified_spending_key(usk).with_pq_signer(signer);
        let txid = create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
            fixture.state.wallet_mut(),
            &params,
            &test_clock(),
            &mut test_rng(),
            &MockSpendProver,
            &MockOutputProver,
            &keys,
            OvkPolicy::Sender,
            &proposal,
            None,
        )
        .unwrap()
        .head;
        // Mines the spend at the next height, and stores its change.
        let mined_height = BlockHeight::from(next_height(&fixture.state));
        fixture.assert_spend(txid);
        let change_index = fixture
            .built_transaction(txid)
            .transparent_bundle()
            .unwrap()
            .pq_output_index(1)
            .unwrap();
        let change = OutPoint::new(txid.into(), change_index);
        let change_value =
            get_wallet_transparent_output(fixture.state.wallet().conn(), &params, &change, None)
                .unwrap()
                .unwrap()
                .value();
        let change_pq_receiver = pq_receiver(&fixture.change_key);
        let change_receiver = TransparentReceiver::from(change_pq_receiver);

        let confirmations_policy = ConfirmationsPolicy::default();
        assert!(confirmations_policy.allow_zero_conf_shielding());
        let trusted = u32::from(confirmations_policy.trusted());
        let untrusted = u32::from(confirmations_policy.untrusted());
        assert!(trusted < untrusted);
        for confirmations in 1..=untrusted {
            // Moves the chain tip so that the next block gives the change `confirmations`
            // confirmations.
            fixture
                .state
                .wallet_mut()
                .update_chain_tip(mined_height + (confirmations - 1))
                .unwrap();
            let target_height = next_height(&fixture.state);
            assert_eq!(
                target_height,
                TargetHeight::from(mined_height + confirmations)
            );
            let gathered = fixture
                .state
                .wallet()
                .select_spendable_pq_outputs(
                    fixture.account,
                    target_height,
                    confirmations_policy,
                    CoinbaseFilter::NonCoinbaseOnly,
                    Some(&[change_receiver]),
                    &BTreeSet::new(),
                    TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                    SINGLE_KEY_INPUT_BYTES,
                    LockFilter::Policy(&LockedInputPolicy::Exclude),
                )
                .unwrap();
            let expected: &[&OutPoint] = if confirmations >= trusted {
                &[&change]
            } else {
                &[]
            };
            assert_eq!(
                gathered
                    .iter()
                    .map(WalletTransparentOutput::outpoint)
                    .collect::<Vec<_>>(),
                expected,
                "{confirmations} confirmations"
            );

            let mut expected_balance = Balance::ZERO;
            if confirmations >= trusted {
                expected_balance.add_spendable_value(change_value).unwrap();
            } else {
                expected_balance
                    .add_pending_change_value(change_value)
                    .unwrap();
            }
            assert_pq_balance(
                &fixture.state,
                fixture.account,
                change_pq_receiver,
                confirmations_policy,
                expected_balance,
                &format!("{confirmations} confirmations"),
            );
        }
    }

    #[cfg(all(feature = "pq-transparent-tests", feature = "pczt-tests"))]
    #[test]
    fn zip333_pczt_spends_discovered_coin_and_stores_change() {
        let mut fixture = PqSpendFixture::receive();
        let proposal = fixture.proposal();
        let pczt = fixture
            .state
            .create_pczt_from_proposal::<Infallible, _, Infallible>(
                fixture.account,
                OvkPolicy::Sender,
                &proposal,
                None,
            )
            .unwrap();
        assert_eq!(*pczt.global().tx_version(), V7_TX_VERSION);
        assert_eq!(pczt.transparent().pq_outputs().len(), 2);
        let mut seed_signer = PqSpendFixture::signer(&fixture.state);
        let network = fixture.state.network().network_type();
        let pczt = Updater::new(pczt)
            .unwrap()
            .update_transparent_with(|updater| {
                let input = &updater.bundle().pq_inputs()[0];
                assert_eq!(
                    input.body().as_deref(),
                    Some(fixture.paid_key.single_key_body().as_slice())
                );
                assert_eq!(
                    seed_signer
                        .register_pczt_origins(network, input.key_origins())
                        .unwrap(),
                    [fixture.paid_key]
                );
                Ok(())
            })
            .unwrap()
            .finish();
        let mut signer = Signer::new(pczt, network).unwrap();
        signer.sign_pq(&seed_signer).unwrap();
        let txid = extract_and_store_transaction_from_pczt::<_, <TestDb as InputSource>::NoteRef>(
            fixture.state.wallet_mut(),
            &test_clock(),
            &mut test_rng(),
            signer.finish(),
            None,
            None,
        )
        .unwrap();
        fixture.assert_spend(txid);
    }

    /// [`WalletRead::get_received_outputs`] reports the confirmations that a payment requires of
    /// ZIP 333 outputs, with and without the zero-confirmation shielding allowance: the trusted
    /// confirmations of the change that the wallet sends to its own external post-quantum
    /// receiver, counting down with depth in step with the payment gather, and the untrusted
    /// confirmations of the third-party coin that the change transaction spends. Under the
    /// allowance, it reports no confirmations of the third-party coin for shielding.
    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn zip333_received_outputs_report_payment_confirmations() {
        use zcash_client_backend::data_api::wallet::SpendPurpose;

        let mut fixture = PqSpendFixture::receive();
        // `PqSpendFixture::receive` mines the third-party coin at the chain tip.
        let coin_height = fixture.state.wallet().chain_height().unwrap().unwrap();
        let proposal = fixture.proposal();
        let params = *fixture.state.network();
        let usk = fixture.state.test_account().unwrap().usk().clone();
        let mut signer = PqSpendFixture::signer(&fixture.state);
        signer.register(fixture.paid_origin, fixture.paid_key);
        let keys = SpendingKeys::from_unified_spending_key(usk).with_pq_signer(signer);
        let txid = create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
            fixture.state.wallet_mut(),
            &params,
            &test_clock(),
            &mut test_rng(),
            &MockSpendProver,
            &MockOutputProver,
            &keys,
            OvkPolicy::Sender,
            &proposal,
            None,
        )
        .unwrap()
        .head;
        // Mines the spend at the next height, and stores its change.
        let mined_height = BlockHeight::from(next_height(&fixture.state));
        fixture.assert_spend(txid);
        let change_index = fixture
            .built_transaction(txid)
            .transparent_bundle()
            .unwrap()
            .pq_output_index(1)
            .unwrap();
        let change = OutPoint::new(txid.into(), change_index);
        let change_receiver = TransparentReceiver::from(pq_receiver(&fixture.change_key));

        let default_policy = ConfirmationsPolicy::default();
        assert!(default_policy.allow_zero_conf_shielding());
        let no_allowance_policy =
            ConfirmationsPolicy::new(default_policy.trusted(), default_policy.untrusted(), false)
                .unwrap();
        let trusted = u32::from(default_policy.trusted());
        let untrusted = u32::from(default_policy.untrusted());
        assert!(trusted < untrusted);
        let reported = |target_height, policy, spend_purpose, outpoint: &OutPoint| {
            let output_index = usize::try_from(outpoint.n()).unwrap();
            fixture
                .state
                .wallet()
                .get_received_outputs(
                    TxId::from_bytes(*outpoint.hash()),
                    target_height,
                    policy,
                    spend_purpose,
                )
                .unwrap()
                .into_iter()
                .find(|output| {
                    output.pool_type() == PoolType::Transparent
                        && output.output_index() == output_index
                })
                .expect("the wallet received the output")
                .confirmations_until_spendable()
        };
        for confirmations in 1..=untrusted {
            let target_height = TargetHeight::from(mined_height + confirmations);
            let coin_confirmations = u32::from(target_height) - u32::from(coin_height);
            for policy in [default_policy, no_allowance_policy] {
                let context = format!(
                    "{confirmations} confirmations, allowance {}",
                    policy.allow_zero_conf_shielding()
                );

                // The wallet sent the change to itself, so a payment requires the trusted
                // confirmations of it, and the payment gather returns it exactly when none
                // remain.
                let change_confirmations =
                    reported(target_height, policy, SpendPurpose::Payment, &change);
                assert_eq!(
                    change_confirmations,
                    trusted.saturating_sub(confirmations),
                    "change, {context}"
                );
                let gathered = fixture
                    .state
                    .wallet()
                    .select_spendable_pq_outputs(
                        fixture.account,
                        target_height,
                        policy,
                        CoinbaseFilter::NonCoinbaseOnly,
                        Some(&[change_receiver]),
                        &BTreeSet::new(),
                        TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                        SINGLE_KEY_INPUT_BYTES,
                        LockFilter::Policy(&LockedInputPolicy::Exclude),
                    )
                    .unwrap();
                assert_eq!(
                    gathered.iter().any(|output| output.outpoint() == &change),
                    change_confirmations == 0,
                    "change gather, {context}"
                );

                // The spent coin came from a third party, so a payment requires the untrusted
                // confirmations of it; under the allowance, shielding requires none.
                let coin_payment_confirmations = untrusted.saturating_sub(coin_confirmations);
                assert_eq!(
                    reported(
                        target_height,
                        policy,
                        SpendPurpose::Payment,
                        &fixture.outpoint
                    ),
                    coin_payment_confirmations,
                    "third-party coin, {context}"
                );
                assert_eq!(
                    reported(
                        target_height,
                        policy,
                        SpendPurpose::Shielding,
                        &fixture.outpoint
                    ),
                    if policy.allow_zero_conf_shielding() {
                        0
                    } else {
                        coin_payment_confirmations
                    },
                    "third-party coin shielding, {context}"
                );
            }
        }
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn invalid_zip333_change_rolls_back_sent_transaction_and_spend_link() {
        let mut fixture = PqSpendFixture::receive();
        let bad_receiver = PqSpendFixture::payment_receiver();
        let height = next_height(&fixture.state);
        let coin = pq::Output::new(
            PqSpendFixture::PAYMENT,
            Scheme::BONSAI,
            pq::Commitment::from_bytes(*bad_receiver.commitment()),
        );
        let tx = pq_payment(fixture.outpoint.clone(), coin, height.into());
        let outputs = [SentTransactionOutput::from_parts(
            0,
            Recipient::InternalPq {
                receiving_account: fixture.account,
                receiver: bad_receiver,
            },
            PqSpendFixture::PAYMENT,
            None,
        )];
        let spent = [fixture.outpoint.clone()];
        let sent = SentTransaction::new(
            &tx,
            time::OffsetDateTime::UNIX_EPOCH,
            height,
            fixture.account,
            &outputs,
            Zatoshis::ZERO,
            &spent,
        );
        assert_matches!(
            fixture
                .state
                .wallet_mut()
                .store_transactions_to_be_sent(&[sent]),
            Err(SqliteClientError::CorruptedData(_))
        );
        let wallet = fixture.state.wallet();
        assert!(wallet.get_transaction(tx.txid()).unwrap().is_none());
        assert!(
            wallet
                .get_unspent_transparent_output(&fixture.outpoint, height)
                .unwrap()
                .is_some()
        );
    }

    #[cfg(feature = "pq-transparent-tests")]
    proptest! {
        // Each case builds two wallets and derives post-quantum keys.
        #![proptest_config(ProptestConfig::with_cases(4))]

        #[test]
        fn restore_pq_receipts_and_spend_from_seed_and_address_history(
            external_txid in any::<[u8; 32]>(),
            outside_receiver in arb_pq_p2sh_receiver(),
        ) {
            restore_pq_receipts_and_spend(external_txid, outside_receiver);
        }
    }

    /// Restores a wallet from its seed and the address history of its PQ receivers. Two
    /// payments, funded by outputs of the transaction `external_txid` outside the wallet, pay
    /// two receivers of the wallet; the second is spent to `outside_receiver` in its own block.
    #[cfg(feature = "pq-transparent-tests")]
    fn restore_pq_receipts_and_spend(external_txid: [u8; 32], outside_receiver: PqP2shReceiver) {
        // A non-dust payment.
        const PAYMENT: Zatoshis = Zatoshis::const_from_u64(100_000);

        let mut original = setup_on(NU8_NETWORK);
        let account = original.test_account().unwrap();
        let account_id = account.id();
        let birthday = account.birthday().height();
        let first_height = birthday + 1;
        let settled_at = first_height + (SETTLEMENT_DEPTH - 1);
        let second_height = settled_at + 1;
        // Account creation stored the receiver of the account's key at key index 0.
        let first = pq_receiver(&derived_public_key(
            &original,
            test_account_index(&original),
            PqKeyIndex::ZERO,
        ));
        assert_eq!(stored_receivers(&original, account_id), vec![first]);
        let (issued, _) = original
            .wallet_mut()
            .get_next_available_address(account_id, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(issued.pq_p2sh(), Some(&first));

        let first_prevout = OutPoint::new(external_txid, 0);
        let receipt0 = pq_payment(
            first_prevout,
            receiver_output(&first, PAYMENT),
            first_height,
        );
        original.wallet_mut().update_chain_tip(settled_at).unwrap();
        serve_pq_history(&mut original, &[(first, first_height, &receipt0)]);

        let second = provision_pq_receivers(&mut original)[0];
        let (issued, _) = original
            .wallet_mut()
            .get_next_available_address(account_id, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(issued.pq_p2sh(), Some(&second));
        assert_eq!(stored_receivers(&original, account_id), vec![first, second]);

        let second_prevout = OutPoint::new(external_txid, 1);
        let receipt1 = pq_payment(
            second_prevout,
            receiver_output(&second, PAYMENT),
            second_height,
        );
        let exp_first_outpoint = OutPoint::new(receipt0.txid().into(), 0);
        let exp_second_outpoint = OutPoint::new(receipt1.txid().into(), 0);
        // The second payment and its spend are in the same block, in dependency order.
        let spend = pq_payment(
            exp_second_outpoint.clone(),
            receiver_output(&outside_receiver, PAYMENT),
            second_height,
        );
        let history = [
            (first, first_height, &receipt0),
            (second, second_height, &receipt1),
            (second, second_height, &spend),
        ];
        original
            .wallet_mut()
            .update_chain_tip(second_height)
            .unwrap();
        serve_pq_history(&mut original, &history);

        // This wallet knows the same seed and chain tip, with no transaction records carried
        // over. Account creation stored only the receiver at key index 0. The server supplies
        // only the history of each requested receiver.
        let mut restored = setup_on(NU8_NETWORK);
        let account_id = restored.test_account().unwrap().id();
        let exp_scan_height = restored
            .wallet()
            .block_fully_scanned()
            .unwrap()
            .unwrap()
            .block_height();
        restored
            .wallet_mut()
            .update_chain_tip(second_height)
            .unwrap();
        assert_eq!(stored_receivers(&restored, account_id), vec![first]);
        let requests = pq_history(&restored);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].address(), TransparentReceiver::from(first));
        assert_eq!(requests[0].block_range_start(), birthday);
        serve_pq_history(&mut restored, &history);
        assert_eq!(coin_count(&restored), 1);
        assert_eq!(
            restored.wallet().get_tx_height(receipt1.txid()).unwrap(),
            None
        );

        assert_eq!(provision_pq_receivers(&mut restored), vec![second]);
        let requests = pq_history(&restored);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].address(), TransparentReceiver::from(second));
        assert_eq!(requests[0].block_range_start(), birthday);
        serve_pq_history(&mut restored, &history);

        let conn = &restored.wallet().db().conn;
        let params = restored.network();
        for (outpoint, exp_receiver, exp_height) in [
            (exp_first_outpoint, first, first_height),
            (exp_second_outpoint, second, second_height),
        ] {
            let output = get_wallet_transparent_output(conn, params, &outpoint, None)
                .unwrap()
                .unwrap();
            assert_eq!(output.recipient(), TransparentReceiver::from(exp_receiver));
            assert_eq!(output.mined_height(), Some(exp_height));
            assert_eq!(output.value(), PAYMENT);
        }
        assert_eq!(
            restored.wallet().get_tx_height(spend.txid()).unwrap(),
            Some(second_height)
        );
        assert!(receiver_balance(&restored, account_id, first).is_some());
        assert_eq!(receiver_balance(&restored, account_id, second), None);
        assert_eq!(coin_count(&restored), 2);
        assert_eq!(
            restored
                .wallet()
                .block_fully_scanned()
                .unwrap()
                .unwrap()
                .block_height(),
            exp_scan_height
        );

        // Advancing the window does not stop watching its older receivers.
        restored
            .wallet_mut()
            .update_chain_tip(second_height + 1)
            .unwrap();
        let requests = pq_history(&restored);
        let queried_receivers = requests
            .iter()
            .map(|request| request.address())
            .collect::<Vec<_>>();
        assert_eq!(
            queried_receivers,
            vec![
                TransparentReceiver::from(first),
                TransparentReceiver::from(second)
            ]
        );
        assert!(
            requests
                .iter()
                .all(|r| r.block_range_start() == second_height + 1)
        );
    }

    #[test]
    fn a_confirmed_pq_coin_at_a_receiver_with_a_registered_key_is_spendable() {
        use transparent::bundle::pq::bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey};
        use zcash_keys::keys::transparent::pq::pq_receiver;

        let mut st = setup();
        let account = st.test_account().unwrap().id();
        let fixed_key = PublicKey::from_bytes(&[7; PUBLIC_KEY_BYTES]).unwrap();
        let public_key = key_index_zero_key_or(&st, account, fixed_key);
        let receiver = pq_receiver(&public_key);
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[receiver])
            .unwrap();
        st.wallet_mut()
            .register_pq_spending_key(account, PqKeyIndex::ZERO, public_key, KeyMode::Regular)
            .unwrap();

        let target_height = next_height(&st);
        let value = economic_value(&st, target_height, Zatoshis::const_from_u64(10_000));
        let mined_height = st.wallet().chain_height().unwrap();
        let output = WalletTransparentOutput::from_pq_coin(
            OutPoint::new([3; 32], 0),
            receiver_output(&receiver, value),
            mined_height,
            None,
            None,
            None,
        );
        st.wallet_mut()
            .put_received_transparent_utxo(&output)
            .unwrap();

        // The coin has one confirmation at the target height.
        let require_two_confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(2, false);
        for (policy, exp_spendable, exp_pending) in [
            (ConfirmationsPolicy::MIN, value, Zatoshis::ZERO),
            (require_two_confirmations, Zatoshis::ZERO, value),
        ] {
            let summary = st.wallet().get_wallet_summary(policy).unwrap().unwrap();
            let balance = summary.account_balances()[&account].pq_balance();
            assert_eq!(balance.spendable_value(), exp_spendable);
            assert_eq!(balance.value_pending_spendability(), exp_pending);

            let per_receiver = st
                .wallet()
                .get_transparent_balances(account, target_height, policy)
                .unwrap();
            let (_, receiver_balance) = per_receiver[&TransparentReceiver::from(receiver)];
            assert_eq!(&receiver_balance, balance);
        }
    }

    /// Runs [`init_wallet_db`](crate::wallet::init::init_wallet_db) on the test wallet with
    /// the test seed.
    #[cfg(feature = "pq-transparent-tests")]
    fn init_with_the_test_seed(st: &mut TestStateT) {
        let seed = SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
        crate::wallet::init::init_wallet_db(st.wallet_mut().db_mut(), Some(seed)).unwrap();
    }

    /// The public key and the origin that the test seed derives at key index `i` of the test
    /// account, in the default key mode.
    #[cfg(feature = "pq-transparent-tests")]
    fn test_seed_key(st: &TestStateT, i: u32) -> (PublicKey, PqKeyOrigin) {
        let zip32_account = st
            .test_account()
            .unwrap()
            .account()
            .source()
            .key_derivation()
            .unwrap()
            .account_index();
        let origin = PqKeyOrigin::zip333(
            st.network().network_type(),
            zip32_account,
            Scope::External,
            index(i),
            Scheme::BONSAI,
            KeyMode::default(),
        );
        let signer = SeedPqSigner::new(SecretVec::new(
            st.test_seed().unwrap().expose_secret().clone(),
        ))
        .unwrap();
        (signer.public_key(&origin).unwrap(), origin)
    }

    /// The value of the test account's spendable PQ coins under the minimum confirmations
    /// policy.
    #[cfg(feature = "pq-transparent-tests")]
    fn spendable_pq_value(st: &TestStateT, account: AccountUuid) -> Zatoshis {
        st.wallet()
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .unwrap()
            .account_balances()[&account]
            .pq_balance()
            .spendable_value()
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn init_with_the_seed_registers_the_key_of_a_stored_receiver_without_one() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        init_with_the_test_seed(&mut st);
        let (key, origin) = test_seed_key(&st, 0);
        let receiver = pq_receiver(&key);
        assert_eq!(stored_receivers(&st, account), [receiver]);

        // Remove the key, as for a receiver that an application stored before provisioning.
        st.wallet()
            .db()
            .conn
            .execute(
                "UPDATE addresses SET pq_public_key = NULL, pq_key_mode = NULL
                 WHERE key_scope = :key_scope AND pq_key_index = 0",
                named_params![":key_scope": KeyScope::PqExternal.encode()],
            )
            .unwrap();
        assert_eq!(
            st.wallet().get_pq_spending_key_origins(account).unwrap(),
            []
        );

        let target_height = next_height(&st);
        let value = economic_value(&st, target_height, Zatoshis::const_from_u64(10_000));
        let mined_height = st.wallet().chain_height().unwrap();
        let output = WalletTransparentOutput::from_pq_coin(
            OutPoint::new([3; 32], 0),
            receiver_output(&receiver, value),
            mined_height,
            None,
            None,
            None,
        );
        st.wallet_mut()
            .put_received_transparent_utxo(&output)
            .unwrap();
        assert_eq!(spendable_pq_value(&st, account), Zatoshis::ZERO);

        // The coin at key index 0 moves the watch window to key index 1, so the request names
        // only key index 1; the key of key index 0 is registered nonetheless.
        init_with_the_test_seed(&mut st);
        let (next_key, next_origin) = test_seed_key(&st, 1);
        assert_eq!(
            stored_receivers(&st, account),
            [receiver, pq_receiver(&next_key)]
        );
        assert_eq!(
            st.wallet().get_pq_spending_key_origins(account).unwrap(),
            [(key, origin), (next_key, next_origin)]
        );
        assert_eq!(spendable_pq_value(&st, account), value);
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn init_with_the_seed_leaves_a_stored_receiver_that_the_seed_does_not_derive_without_a_key() {
        let limits = GapLimits::default();
        let mut st = TestBuilder::new()
            .with_gap_limits(GapLimits::new(
                limits.external(),
                limits.internal(),
                limits.ephemeral(),
                NonZeroU32::new(3).unwrap(),
            ))
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let (h0, _) = st.generate_empty_block();
        st.scan_cached_blocks(h0, 1);
        let account = st.test_account().unwrap().id();

        // Remove the receivers that the wallet stored when it created the account, as for an
        // account that an application created before provisioning.
        st.wallet()
            .db()
            .conn
            .execute(
                "DELETE FROM addresses WHERE key_scope = :key_scope",
                named_params![":key_scope": KeyScope::PqExternal.encode()],
            )
            .unwrap();

        // Key index 0 holds the receiver that the seed derives; key index 1 holds a receiver
        // that the seed does not derive. Neither has a key.
        let keys = [0, 1, 2].map(|i| test_seed_key(&st, i));
        let first = pq_receiver(&keys[0].0);
        let foreign = receiver(9);
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, &[first, foreign])
            .unwrap();

        // Provisioning registers the key of key index 0, leaves key index 1 without a key, and
        // stores and registers the requested key index 2. A second call changes nothing.
        for _ in 0..2 {
            init_with_the_test_seed(&mut st);
            assert_eq!(
                stored_receivers(&st, account),
                [first, foreign, pq_receiver(&keys[2].0)]
            );
            assert_eq!(
                st.wallet().get_pq_spending_key_origins(account).unwrap(),
                [keys[0], keys[2]]
            );
        }
    }
}
