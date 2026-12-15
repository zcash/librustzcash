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
use zcash_client_backend::data_api::Account as _;
use zcash_keys::{
    address::UnifiedAddress,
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
        Account, KeyScope, chain_tip_height,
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
    let settled: BTreeSet<PqKeyIndex> = match settled_at_or_below(chain_tip) {
        Some(height) => used_key_indices(conn, account_id, KeyScope::PqExternal, Some(height))?,
        None => BTreeSet::new(),
    };
    let window = Window::compute(&settled, gap_limits.pq_external()).ok_or(
        SqliteClientError::AddressGeneration(AddressGenerationError::DiversifierSpaceExhausted),
    )?;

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
    let ua = UnifiedAddress::from_pq_p2sh_receiver(
        #[cfg(feature = "orchard")]
        None,
        receiver,
        expiry_height,
        expiry_time,
    );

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
    use std::collections::BTreeSet;

    use assert_matches::assert_matches;
    use proptest::prelude::*;
    use rusqlite::{OptionalExtension as _, named_params};
    use transparent::{
        address::Script,
        bundle::{
            Authorized as TransparentAuthorized, Bundle as TransparentBundle, OutPoint, TxIn,
            TxOut, pq, testing::arb_outpoint,
        },
    };
    use zcash_address::unified::{
        Encoding as _, Ivk, MetadataItem, PqP2shReceiver, PqP2shReceivers, PqScheme, Revision,
        Typecode, Uitem, Uivk,
        testing::{arb_pq_p2sh_receiver, arb_pq_p2sh_receivers},
    };
    use zcash_client_backend::{
        data_api::{
            Account as _, AccountBirthday, AccountPurpose, AccountSource, Balance, CoinbaseFilter,
            InputSource as _, SentTransaction, SentTransactionOutput, TargetValue,
            TransactionDataRequest, TransparentKeyOrigin, WalletRead, WalletTest as _, WalletWrite,
            testing::{TestBuilder, TestState},
            wallet::{
                ConfirmationsPolicy, TargetHeight, decrypt_and_store_transaction,
                input_selection::LockFilter,
            },
        },
        fees::StandardFeeRule,
        wallet::{
            Recipient, WalletTransparentCoin, WalletTransparentOutput,
            testing::arb_pq_wallet_output,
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
        consensus::{BlockHeight, BranchId, Parameters as _},
        local_consensus::LocalNetwork,
        value::{MAX_MONEY, ZatBalance, Zatoshis, testing::arb_zatoshis},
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

    #[cfg(not(feature = "spend-index"))]
    use zcash_client_backend::data_api::OutputStatusFilter;

    #[cfg(feature = "pq-transparent-tests")]
    use {
        secrecy::{ExposeSecret, SecretVec},
        transparent::bundle::pq::{Scheme, bonsai::KeyMode},
        zcash_keys::keys::transparent::pq::{PqKeyOrigin, SeedPqSigner, pq_receiver},
        zip32::Scope,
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
        assert_eq!(j, DiversifierIndex::from(index(0).to_u32()));
        assert!(exposure_height(&st, account, KeyScope::PqExternal, 0).is_some());

        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY),
            Err(SqliteClientError::PqWindowFull(range)) if range == (index(0)..=index(0))
        );
    }

    #[test]
    fn payment_to_an_unexposed_receiver_is_not_reissued() {
        for mined in [false, true] {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
            st.wallet_mut()
                .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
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
        assert_eq!(j, DiversifierIndex::from(index(0).to_u32()));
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
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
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
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0)])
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
        st.wallet_mut()
            .store_pq_p2sh_receivers(account, index(0), &[receiver(0), receiver(1)])
            .unwrap();
        let (ua, _) = st
            .wallet_mut()
            .get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
            .unwrap()
            .unwrap();
        assert_eq!(ua.pq_p2sh(), Some(&receiver(0)));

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
        let value = coin.value();
        let input = pq::Input::new(prevout.clone(), Script::default(), FINAL_SEQUENCE).unwrap();
        let bundle = TransparentBundle::from_parts(
            vec![],
            vec![],
            vec![input],
            vec![coin],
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
        /// receivers must be distinct.
        fn new(
            st: &mut TestStateT,
            receivers: [PqP2shReceiver; 3],
            prevout: OutPoint,
            output_excess: Zatoshis,
        ) -> Self {
            let sender = st.test_account().unwrap().id();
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

    proptest! {
        // Each case builds a wallet database.
        #![proptest_config(ProptestConfig::with_cases(16))]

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
        fn spent_pq_coin_is_not_counted(
            generated in arb_pq_wallet_output::<u32>(arb_zatoshis()),
            spent_before_receipt in any::<bool>(),
        ) {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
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
            let mut st = setup();
            let account = st.test_account().unwrap().id();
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

            #[cfg(feature = "spend-index")]
            {
                let outpoint = output.outpoint().clone();
                prop_assert!(requests.contains(&TransactionDataRequest::GetSpendingTx(outpoint)));
            }
            // An address-based request cannot name a post-quantum receiver, so the wallet makes
            // no request for the spend. The remaining requests check its ephemeral addresses.
            #[cfg(not(feature = "spend-index"))]
            for request in requests {
                if let TransactionDataRequest::TransactionsInvolvingAddress(request) = request {
                    prop_assert_eq!(request.output_status_filter(), &OutputStatusFilter::Unspent);
                }
            }
        }

        #[test]
        fn put_received_pq_coin_rolls_back_on_error(
            generated in arb_pq_wallet_output::<u32>(arb_zatoshis()),
        ) {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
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
                let origin = PqKeyOrigin::zip333(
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
