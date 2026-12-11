//! Storage of the post-quantum P2SH receivers of an account in the external key scope, the
//! request for the receivers that the wallet lacks, and the issuance of stored receivers.
//!
//! The stored key indices of an account form a prefix `[0, N)` of the [ZIP 333] index space:
//! [`store_receivers`] admits a receiver only at a key index that is already stored or at `N`.
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use std::{collections::BTreeSet, num::NonZeroU32, ops::RangeInclusive};

use rusqlite::{OptionalExtension, named_params};
use zcash_address::unified::PqP2shReceiver;
use zcash_keys::{
    address::{Address, UnifiedAddress},
    keys::{
        AddressGenerationError, UnifiedIncomingViewingKey,
        transparent::{gap_limits::GapLimits, pq::PqKeyIndex, window::Window},
    },
};
use zcash_protocol::consensus;
use zip32::DiversifierIndex;

use super::{decode_key_index, settled_at_or_below, used_key_indices};
use crate::{
    AccountRef,
    error::SqliteClientError,
    wallet::{
        KeyScope, chain_tip_height,
        encoding::{ReceiverFlags, encode_diversifier_index_be},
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
/// Side effects: inserts into `addresses` a row in [`KeyScope::PqExternal`] for each receiver at
/// a key index without a stored receiver. A new row at key index `j` takes the exposure height
/// that [`mark_exposed_with_external_row`] gives it: the exposure height of the account's
/// exposed external Unified Address at diversifier index `j` that carries a post-quantum P2SH
/// receiver, and no exposure height if there is none. Under [ZIP 333], that address carries the
/// receiver of key index `j`, so the wallet has shown that receiver already. After an error,
/// some of these rows may remain in `conn`; the caller must roll the transaction back.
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
            ":diversifier_index_be": encode_diversifier_index_be(key_index.into()),
            ":address": address.encode(params),
            ":receiver_flags": ReceiverFlags::from(&address).bits(),
            ":key_index": key_index.to_u32(),
            ":receiver": &receiver_bytes[..],
        ])?;
        mark_exposed_with_external_row(conn, account_id, key_index.into())?;
    }
    Ok(())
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

/// Marks the post-quantum P2SH row of an account at a diversifier index as exposed when the
/// account's external Unified Address at the same diversifier index is exposed and carries a
/// post-quantum P2SH receiver.
///
/// Under [ZIP 333], the Unified Address at diversifier index `j` carries the receiver of key
/// index `j`, so exposing that address shows the receiver of the row in
/// [`KeyScope::PqExternal`] at key index `j`. This relies on the external address at
/// diversifier index `j` carrying the receiver stored at key index `j`: the wallet derives that
/// address from the account's post-quantum P2SH list, which [`store_uivk_receivers`] keeps in
/// agreement with the stored receivers.
///
/// Preconditions: None.
///
/// Inputs:
/// - `account_id`: the account.
/// - `diversifier_index`: the diversifier index of both rows.
///
/// Outputs: `Ok(())`, or [`SqliteClientError::DbError`] if the statement fails.
///
/// Side effects: if both rows exist, the external row is exposed and its receiver flags include
/// [`ReceiverFlags::PQ_P2SH`], sets the exposure height of the post-quantum row to the lesser
/// of its own exposure height, if any, and that of the external row. Changes nothing otherwise.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
pub(crate) fn mark_exposed_with_external_row(
    conn: &rusqlite::Transaction,
    account_id: AccountRef,
    diversifier_index: DiversifierIndex,
) -> Result<(), SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "UPDATE addresses
         SET exposed_at_height = MIN(
             IFNULL(addresses.exposed_at_height, ext.exposed_at_height),
             ext.exposed_at_height
         )
         FROM addresses AS ext
         WHERE addresses.account_id = :account_id
         AND addresses.key_scope = :pq_key_scope
         AND addresses.diversifier_index_be = :diversifier_index_be
         AND ext.account_id = addresses.account_id
         AND ext.key_scope = :external_key_scope
         AND ext.diversifier_index_be = addresses.diversifier_index_be
         AND ext.exposed_at_height IS NOT NULL
         AND (ext.receiver_flags & :pq_p2sh_flag) != 0",
    )?;
    stmt.execute(named_params![
        ":account_id": account_id.0,
        ":pq_key_scope": KeyScope::PqExternal.encode(),
        ":external_key_scope": KeyScope::EXTERNAL.encode(),
        ":diversifier_index_be": encode_diversifier_index_be(diversifier_index),
        ":pq_p2sh_flag": ReceiverFlags::PQ_P2SH.bits(),
    ])?;
    Ok(())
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
/// - `params`: the network of the wallet.
/// - `gap_limits`: the gap limits of the wallet.
/// - `account_id`: the account.
///
/// Outputs: the post-quantum-only Unified Address that the wallet stores for the issued key
/// index, and that key index. Returns an error in these cases:
/// - [`SqliteClientError::ChainHeightUnknown`], if the wallet knows no chain tip.
/// - [`SqliteClientError::PqReceiversNotProvisioned`], if each stored receiver in the window is
///   issued or has received an output in a mined transaction, and the window holds key indices
///   without a stored receiver; the error holds those key indices.
/// - [`SqliteClientError::PqWindowFull`], if each key index of the window has a stored receiver
///   that is issued or has received an output in a mined transaction; the error holds the
///   position after the last key index of the window.
/// - [`SqliteClientError::AddressGeneration`] with
///   [`AddressGenerationError::DiversifierSpaceExhausted`], if the index space is exhausted.
/// - [`SqliteClientError::CorruptedData`], if the row of the selected key index holds an invalid
///   key index, or an address that does not carry the receiver stored in that row.
/// - The errors of [`used_key_indices`] and [`provisioned_len`], and
///   [`SqliteClientError::DbError`] if a statement fails.
///
/// Side effects: sets the exposure height of the row of the issued key index to the chain tip.
/// The function writes nothing when it returns an error.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
/// [`SETTLEMENT_DEPTH`]: zcash_keys::keys::transparent::window::SETTLEMENT_DEPTH
pub(crate) fn issue_address<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account_id: AccountRef,
) -> Result<(UnifiedAddress, PqKeyIndex), SqliteClientError> {
    let chain_tip = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    let settled: BTreeSet<PqKeyIndex> = match settled_at_or_below(chain_tip) {
        Some(height) => used_key_indices(conn, account_id, KeyScope::PqExternal, Some(height))?,
        None => BTreeSet::new(),
    };
    let window = Window::compute(&settled, gap_limits.pq_external()).ok_or(
        SqliteClientError::AddressGeneration(AddressGenerationError::DiversifierSpaceExhausted),
    )?;

    let mut stmt_candidate = conn.prepare_cached(concat!(
        "SELECT a.id, a.pq_key_index, a.address, a.cached_pq_p2sh_receiver
         FROM addresses a
         WHERE a.account_id = :account_id
         AND a.key_scope = :key_scope
         AND a.pq_key_index BETWEEN :first AND :last
         AND a.exposed_at_height IS NULL
         -- A receiver that has received an output in a mined transaction is never issued, even
         -- where the path that recorded the output did not set `exposed_at_height`.
         AND NOT ",
        mined_use_of_address!(),
        "
         ORDER BY a.pq_key_index
         LIMIT 1"
    ))?;
    let candidate: Option<(i64, i64, String, Vec<u8>)> = stmt_candidate
        .query_row(
            named_params![
                ":account_id": account_id.0,
                ":key_scope": KeyScope::PqExternal.encode(),
                ":first": window.start().to_u32(),
                ":last": window.last().to_u32(),
                ":max_height": None::<u32>,
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;

    let Some((row_id, key_index, address, receiver_bytes)) = candidate else {
        let (_, missing) = window.split_at_provisioned(provisioned_len(conn, account_id)?);
        return Err(match missing {
            Some(indices) => SqliteClientError::PqReceiversNotProvisioned(indices),
            None => SqliteClientError::PqWindowFull(window.last().to_u32().saturating_add(1)),
        });
    };
    let key_index = decode_key_index::<PqKeyIndex>(key_index)?;
    let ua = match Address::decode(params, &address) {
        Some(Address::Unified(ua))
            if ua
                .pq_p2sh()
                .is_some_and(|receiver| receiver.to_bytes()[..] == receiver_bytes[..]) =>
        {
            ua
        }
        _ => {
            return Err(SqliteClientError::CorruptedData(format!(
                "The address stored for post-quantum key index {} does not carry the stored \
                 receiver",
                key_index.to_u32()
            )));
        }
    };

    conn.execute(
        "UPDATE addresses SET exposed_at_height = :height WHERE id = :id",
        named_params![":height": u32::from(chain_tip), ":id": row_id],
    )?;
    Ok((*ua, key_index))
}

/// Returns the exposed post-quantum P2SH address of an account with the greatest key index in
/// [`KeyScope::PqExternal`].
///
/// Preconditions: None.
///
/// Inputs: `account_id`: the account.
///
/// Outputs: `Some((address, diversifier_index))`, where `address` is the post-quantum-only
/// Unified Address stored in that row and `diversifier_index` is its key index, or `None` if
/// the account has no exposed row in that scope. Returns [`SqliteClientError::CorruptedData`]
/// if the row holds an invalid key index or an address that is not a Unified Address, and
/// [`SqliteClientError::DbError`] if the query fails.
///
/// Side effects: None.
pub(crate) fn last_exposed_address<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_id: AccountRef,
) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, SqliteClientError> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT pq_key_index, address
             FROM addresses
             WHERE account_id = :account_id
             AND key_scope = :key_scope
             AND exposed_at_height IS NOT NULL
             ORDER BY pq_key_index DESC
             LIMIT 1",
            named_params![
                ":account_id": account_id.0,
                ":key_scope": KeyScope::PqExternal.encode(),
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    row.map(|(key_index, address)| {
        let key_index = decode_key_index::<PqKeyIndex>(key_index)?;
        match Address::decode(params, &address) {
            Some(Address::Unified(ua)) => Ok((*ua, DiversifierIndex::from(key_index))),
            _ => Err(SqliteClientError::CorruptedData(format!(
                "The address stored for post-quantum key index {} is not a unified address",
                key_index.to_u32()
            ))),
        }
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rusqlite::{OptionalExtension as _, named_params};
    use zcash_address::unified::{
        Encoding as _, Ivk, PqP2shReceiver, PqP2shReceivers, PqScheme, Revision, Typecode, Uitem,
        Uivk,
    };
    use zcash_client_backend::data_api::{
        Account as _, AccountBirthday, AccountPurpose, AccountSource, WalletRead, WalletWrite,
        testing::{TestBuilder, TestState},
    };
    use zcash_keys::{
        address::UnifiedAddress,
        keys::{
            AddressGenerationError, ReceiverRequirement, ReceiverRequirements,
            UnifiedAddressRequest, UnifiedIncomingViewingKey, UnifiedSpendingKey,
            transparent::{pq::PqKeyIndex, window::SETTLEMENT_DEPTH},
        },
    };
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{consensus::Parameters as _, local_consensus::LocalNetwork};
    use zip32::DiversifierIndex;

    use crate::{
        AccountUuid, GapLimits,
        error::SqliteClientError,
        testing::{
            BlockCache,
            db::{TestDb, TestDbFactory},
        },
        wallet::{KeyScope, ViewingKey, add_account, encoding::encode_diversifier_index_be},
    };

    #[cfg(feature = "pq-transparent-tests")]
    use {
        secrecy::{ExposeSecret, SecretVec},
        transparent::bundle::pq::{Scheme, bonsai::KeyMode},
        zcash_keys::keys::transparent::pq::{PqKeyOrigin, SeedPqSigner, pq_receiver},
        zip32::Scope,
    };

    type TestStateT = TestState<BlockCache, TestDb, LocalNetwork>;

    fn receiver(byte: u8) -> PqP2shReceiver {
        PqP2shReceiver::from_parts(PqScheme::BONSAI, [byte; 32])
    }

    fn index(i: u32) -> PqKeyIndex {
        PqKeyIndex::from_u32(i).unwrap()
    }

    /// A wallet with one account derived from a seed, whose UIVK has no post-quantum list, and
    /// with one scanned block.
    fn setup() -> TestStateT {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let (h0, _) = st.generate_empty_block();
        st.scan_cached_blocks(h0, 1);
        st
    }

    fn pq_row_count(st: &TestStateT) -> i64 {
        st.wallet()
            .db()
            .conn
            .query_row(
                "SELECT COUNT(*) FROM addresses WHERE key_scope = :key_scope",
                named_params![":key_scope": KeyScope::PqExternal.encode()],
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

    /// Records a transparent output paid to the post-quantum row of the account at `key_index`,
    /// in a transaction with id `txid` mined at the chain tip.
    fn record_mined_payment(
        st: &TestStateT,
        account_id: AccountUuid,
        key_index: PqKeyIndex,
        txid: [u8; 32],
    ) {
        let conn = &st.wallet().db().conn;
        let (row_id, account_ref): (i64, i64) = conn
            .query_row(
                "SELECT a.id, a.account_id
                 FROM addresses a
                 JOIN accounts ON accounts.id = a.account_id
                 WHERE accounts.uuid = :account_uuid AND a.key_scope = :key_scope
                 AND a.pq_key_index = :key_index",
                named_params![
                    ":account_uuid": account_id.expose_uuid(),
                    ":key_scope": KeyScope::PqExternal.encode(),
                    ":key_index": key_index.to_u32(),
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let tip = u32::from(st.wallet().chain_height().unwrap().unwrap());
        let tx_id: i64 = conn
            .query_row(
                "INSERT INTO transactions (txid, mined_height, min_observed_height)
                 VALUES (:txid, :height, :height)
                 RETURNING id_tx",
                named_params![":txid": &txid[..], ":height": tip],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO transparent_received_outputs (
                transaction_id, output_index, account_id, address, script, value_zat, address_id
             ) VALUES (:tx_id, 0, :account_id, 'unused', x'', 10000, :address_id)",
            named_params![
                ":tx_id": tx_id,
                ":account_id": account_ref,
                ":address_id": row_id,
            ],
        )
        .unwrap();
    }

    #[test]
    fn pq_receiver_request_starts_at_zero_for_an_account_without_receivers() {
        let st = setup();
        let account = st.test_account().unwrap().id();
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
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
            .unwrap();
        assert_eq!(st.wallet().pq_p2sh_receiver_request(account).unwrap(), None);
        assert_eq!(stored_receivers(&st, account), vec![receiver(0)]);
    }

    #[test]
    fn mined_payment_to_a_pq_receiver_moves_the_request() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
            .unwrap();
        record_mined_payment(&st, account, index(0), [1; 32]);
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
        let account = st.test_account().unwrap().id();
        assert_matches!(
            st.wallet_mut().store_pq_p2sh_receivers(account, index(1), &[receiver(1)]),
            Err(SqliteClientError::PqReceiverGap { provisioned_end, start })
                if provisioned_end == index(0) && start == index(1)
        );
        assert_eq!(pq_row_count(&st), 0);
    }

    #[test]
    fn differing_receiver_is_rejected_and_nothing_is_stored() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
            .unwrap();
        // Index 0 differs from the stored receiver, so the call is refused, and the new
        // receiver at index 1 is not stored either.
        assert_matches!(
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, index(0), &[receiver(9), receiver(1)]),
            Err(SqliteClientError::PqReceiverMismatch(i)) if i == index(0)
        );
        assert_eq!(pq_row_count(&st), 1);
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
        assert_eq!(
            stored_receivers(&st, account),
            vec![receiver(0), receiver(1)]
        );
    }

    #[test]
    fn repeated_receivers_are_ignored() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
            .unwrap();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0), receiver(1)])
            .unwrap();
        assert_eq!(pq_row_count(&st), 2);
        assert_eq!(
            stored_receivers(&st, account),
            vec![receiver(0), receiver(1)]
        );
    }

    #[test]
    fn receiver_stored_for_another_account_is_rejected() {
        let mut st = setup();
        let first = st.test_account().unwrap().id();
        st.wallet_mut()
            .store_pq_p2sh_receivers(first, index(0), &[receiver(0)])
            .unwrap();
        let uivk = seed_uivk(&st, 7);
        let second = import_uivk_account(&mut st, uivk);
        assert_matches!(
            st.wallet_mut().store_pq_p2sh_receivers(second, index(0), &[receiver(0)]),
            Err(SqliteClientError::PqReceiverConflict(i)) if i == index(0)
        );
        assert_eq!(pq_row_count(&st), 1);
    }

    #[test]
    fn receiver_repeated_at_another_index_is_rejected() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        assert_matches!(
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, index(0), &[receiver(0), receiver(0)]),
            Err(SqliteClientError::PqReceiverConflict(i)) if i == index(1)
        );
        assert_eq!(pq_row_count(&st), 0);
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
        let account = st.test_account().unwrap().id();
        let result = st.wallet_mut().db_mut().transactionally(|wdb| {
            wdb.store_pq_p2sh_receivers(account, index(0), &[receiver(0), receiver(1)])?;
            Err::<(), _>(SqliteClientError::CorruptedData(
                "forced rollback".to_owned(),
            ))
        });
        assert_matches!(result, Err(SqliteClientError::CorruptedData(_)));
        assert_eq!(pq_row_count(&st), 0);
    }

    #[test]
    fn account_with_a_uivk_pq_list_has_its_receivers_stored() {
        let mut st = setup();
        let receivers = [receiver(0), receiver(1), receiver(2)];
        let uivk = pq_only_uivk(&st, &receivers);
        let account = import_uivk_account(&mut st, uivk);
        assert_eq!(pq_row_count(&st), 3);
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
    fn receiver_of_the_exposed_default_address_is_stored_as_exposed() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let account = import_uivk_account(&mut st, uivk);

        // The default address at diversifier index 0 carries the receiver of key index 0, and
        // the account exposed it when the wallet imported the account.
        let default_exposure = exposure_height(&st, account, KeyScope::EXTERNAL, 0);
        assert!(default_exposure.is_some());
        assert_eq!(
            exposure_height(&st, account, KeyScope::PqExternal, 0),
            default_exposure
        );
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 1), None);
        assert_eq!(st.wallet().pq_p2sh_receiver_request(account).unwrap(), None);
    }

    #[test]
    fn exposing_an_address_with_a_pq_receiver_exposes_the_stored_receiver() {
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
        assert_eq!(
            exposure_height(&st, account, KeyScope::PqExternal, 1),
            exposure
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

    #[test]
    fn exposing_an_address_with_a_pq_receiver_rolls_back_on_error() {
        let mut st = setup();
        let uivk = pq_only_uivk(&st, &[receiver(0), receiver(1)]);
        let account = import_uivk_account(&mut st, uivk);
        let stored_rows = |st: &TestStateT| {
            (
                stored_exposure_height(st, account, KeyScope::EXTERNAL, 1),
                stored_exposure_height(st, account, KeyScope::PqExternal, 1),
            )
        };
        let rows_before = stored_rows(&st);
        assert_eq!(rows_before.1, Some(None));

        let result = st.wallet_mut().db_mut().transactionally(|wdb| {
            wdb.get_address_for_index(
                account,
                DiversifierIndex::from(1u32),
                UnifiedAddressRequest::AllAvailableKeys,
            )?;
            // Both writes of the exposure are visible inside the transaction.
            let exposed_rows: i64 = wdb.conn.0.query_row(
                "SELECT COUNT(*)
                 FROM addresses a
                 JOIN accounts ON accounts.id = a.account_id
                 WHERE accounts.uuid = :account_uuid
                 AND a.diversifier_index_be = :diversifier_index_be
                 AND a.exposed_at_height IS NOT NULL",
                named_params![
                    ":account_uuid": account.expose_uuid(),
                    ":diversifier_index_be":
                        encode_diversifier_index_be(DiversifierIndex::from(1u32)),
                ],
                |row| row.get(0),
            )?;
            assert_eq!(exposed_rows, 2);
            Err::<(), _>(SqliteClientError::CorruptedData(
                "forced rollback".to_owned(),
            ))
        });
        assert_matches!(result, Err(SqliteClientError::CorruptedData(_)));
        // The rows at diversifier index 1 are as they were before the transaction.
        assert_eq!(stored_rows(&st), rows_before);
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
        let account = st.test_account().unwrap().id();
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
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
            .unwrap();
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 0), None);

        let (ua, j) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(ua.pq_p2sh(), Some(&receiver(0)));
        assert_eq!(j, DiversifierIndex::from(index(0)));
        assert!(exposure_height(&st, account, KeyScope::PqExternal, 0).is_some());

        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqWindowFull(1))
        );
    }

    #[test]
    fn pq_request_with_an_orchard_receiver_is_rejected() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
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
        assert_eq!(pq_row_count(&st), 1);
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 0), None);
    }

    #[test]
    fn pq_request_that_allows_an_orchard_receiver_issues_the_pq_only_address() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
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
        assert_eq!(ua.pq_p2sh(), Some(&receiver(0)));
        assert!(!ua.has_orchard());
        assert_eq!(j, DiversifierIndex::from(index(0)));
        assert!(exposure_height(&st, account, KeyScope::PqExternal, 0).is_some());
    }

    #[test]
    fn last_generated_pq_address_is_the_last_issued_one() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        assert_eq!(
            st.wallet()
                .get_last_generated_address_matching(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
                .unwrap(),
            None
        );

        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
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
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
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
    fn settled_payment_to_the_last_stored_receiver_requests_the_next_one() {
        let mut st = setup();
        let account = st.test_account().unwrap().id();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
            .unwrap();
        st.wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        record_mined_payment(&st, account, index(0), [1; 32]);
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
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0), receiver(1)])
            .unwrap();
        let (ua, _) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(ua.pq_p2sh(), Some(&receiver(0)));

        record_mined_payment(&st, account, index(0), [1; 32]);
        let paid_at = st.wallet().chain_height().unwrap().unwrap();

        // The payment has one confirmation, so the issue window stays at index 0.
        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqWindowFull(1))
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
        assert_eq!(j, DiversifierIndex::from(index(1)));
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
            Err(SqliteClientError::PqWindowFull(1))
        );
        assert_eq!(exposure_height(&st, account, KeyScope::PqExternal, 1), None);
    }

    #[cfg(feature = "pq-transparent-tests")]
    #[test]
    fn receivers_of_signer_derived_public_keys_are_stored() {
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
        let signer = SeedPqSigner::new(SecretVec::new(
            st.test_seed().unwrap().expose_secret().clone(),
        ))
        .unwrap();

        let request = st
            .wallet()
            .pq_p2sh_receiver_request(account_id)
            .unwrap()
            .unwrap();
        let start = *request.indices().start();
        let receivers = (start.to_u32()..=request.indices().end().to_u32())
            .map(|i| {
                let origin = PqKeyOrigin::new(
                    network,
                    zip32_account,
                    Scope::External,
                    index(i),
                    Scheme::BONSAI,
                    KeyMode::default(),
                );
                pq_receiver(&signer.public_key(&origin).unwrap())
            })
            .collect::<Vec<_>>();
        st.wallet_mut()
            .store_pq_p2sh_receivers(account_id, start, &receivers)
            .unwrap();

        assert_eq!(stored_receivers(&st, account_id), receivers);
        assert_eq!(
            st.wallet().pq_p2sh_receiver_request(account_id).unwrap(),
            None
        );
    }
}
