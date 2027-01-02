//! Storage of the policy of a threshold wallet of the draft Revision 1 of [ZIP 48], and of the
//! post-quantum P2SH receivers of that policy.
//!
//! This module uses these terms:
//! - A policy is a [`WalletPolicy`].
//! - A position is the place of a cosigner in the ordered list of cosigners of a policy.
//! - A child is the child index ([`PqKeyIndex`]) of a key.
//! - A contribution is one public key at one position and one child.
//! - A defined child is a child at which every position has a contribution. A policy has a
//!   receiver at each defined child, and at no other child.
//! - A policy account is the wallet account that stores one policy.
//!
//! The tables `threshold_policy_accounts`, `threshold_policy_cosigners` and `threshold_policy_keys`
//! hold the policy of a policy account. The `addresses` table holds the receiver of each defined
//! child in [`KeyScope::PqExternal`], at the key index equal to the child.
//!
//! The full viewing key of a policy account holds the policy in the form that [ZIP 316]
//! specifies. A viewing key holds one range of consecutive children, and the defined children of a
//! policy can have gaps. The viewing key therefore holds only the first range of defined children.
//! The policy tables hold every contribution, and this module derives the viewing key from them.
//! The viewing key authorizes no address, and does not name the cosigners.
//!
//! [ZIP 48]: https://zips.z.cash/zip-0048
//! [ZIP 316]: https://zips.z.cash/zip-0316
//! [`KeyScope::PqExternal`]: crate::wallet::KeyScope::PqExternal

use std::collections::BTreeSet;

use nonempty::NonEmpty;
use rusqlite::{OptionalExtension, named_params};
use transparent::bundle::pq::bonsai::{KeyMode, PublicKey};
use zcash_address::unified::{Zip273IndexMapping, Zip273Receiver};
use zcash_client_backend::data_api::{
    Account as _, AccountBirthday, AccountPurpose, AccountSource,
};
use zcash_keys::keys::{
    UnifiedFullViewingKey,
    zip273::{
        FullViewingKey, PqKeyIndex,
        zip48::{CosignerId, KeyBatch, KeyBatchError, WalletPolicy},
    },
};
use zcash_protocol::{
    consensus::{self, NetworkConstants},
    zip315,
};
use zip32::fingerprint::SeedFingerprint;

use super::{decode_key_index, pq};
use crate::{
    AccountRef, AccountUuid, GapLimits,
    error::SqliteClientError,
    wallet::{Account, ViewingKey, add_account, replace_policy_viewing_key},
};

/// Adds a policy account for `policy`, stores `policy`, and stores the receiver of each defined
/// child of `policy`.
///
/// The account is a view-only account. [`policy_viewing_key`] gives its full viewing key.
///
/// Preconditions: those of [`WalletWrite::import_account_threshold_policy`].
///
/// Inputs:
/// - `conn`: the transaction that holds every write, so that a caller can make this operation
///   atomic with others.
/// - `params`: the network parameters of the wallet.
/// - `account_name`, `birthday`, `key_source`: the name, the birthday and the key source of the
///   account, as [`add_account`] takes them.
/// - `policy`: the policy.
/// - `gap_limits`: the gap limits of the wallet.
///
/// Outputs: the policy account, or one of these errors:
/// - [`SqliteClientError::ThresholdPolicyNetworkMismatch`], if the coin type of the network of
///   `policy` is not the coin type of the network of `params`.
/// - [`SqliteClientError::ThresholdPolicyWithoutAddress`], if `policy` has no defined child.
/// - [`SqliteClientError::AccountCollision`], if a policy account stores a policy with the
///   threshold and the cosigners of `policy`, in any order.
/// - [`SqliteClientError::PqReceiverConflict`], if an account stores the receiver of a defined
///   child at another key index or for another account.
/// - The errors of [`add_account`], and [`SqliteClientError::DbError`] if a
///   statement fails.
///
/// Side effects: those of [`add_account`], one row in `threshold_policy_accounts`, one row in
/// `threshold_policy_cosigners` for each position, one row in `threshold_policy_keys` for each
/// contribution, and the side effects of [`pq::store_receiver`] for each defined child. The
/// function records no address of the account as exposed. After an error, some rows may remain in
/// `conn`; the caller must roll the transaction back.
///
/// [`WalletWrite::import_account_threshold_policy`]: zcash_client_backend::data_api::WalletWrite::import_account_threshold_policy
pub(crate) fn import_account<P: consensus::Parameters + zip315::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_name: &str,
    policy: &WalletPolicy,
    birthday: &AccountBirthday,
    key_source: Option<&str>,
    gap_limits: &GapLimits,
) -> Result<Account, SqliteClientError> {
    // A policy represents Regtest by Testnet, so the networks are compared by coin type.
    let wallet_network = params.network_type();
    let policy_network = policy.network();
    if policy_network.coin_type() != wallet_network.coin_type() {
        return Err(SqliteClientError::ThresholdPolicyNetworkMismatch {
            expected: wallet_network,
            actual: policy_network,
        });
    }

    let ufvk =
        policy_viewing_key(policy)?.ok_or(SqliteClientError::ThresholdPolicyWithoutAddress)?;

    // Unlike other imports, this never upgrades an existing account in place.
    if let Some(existing) = account_for_policy(conn, policy)? {
        return Err(SqliteClientError::AccountCollision(existing));
    }

    let source = AccountSource::Imported {
        purpose: AccountPurpose::ViewOnly,
        key_source: key_source.map(|s| s.to_owned()),
    };
    let account = add_account(
        conn,
        params,
        account_name,
        &source,
        ViewingKey::stored(ufvk)?,
        birthday,
        gap_limits,
    )?;
    let account_id = account.internal_id();

    conn.execute(
        "INSERT INTO threshold_policy_accounts (account_id, required)
         VALUES (:account_id, :required)",
        named_params![
            ":account_id": account_id.0,
            ":required": policy.required(),
        ],
    )?;
    let mut stmt_cosigner = conn.prepare_cached(
        "INSERT INTO threshold_policy_cosigners (
            account_id, position, seed_fingerprint, hd_account_index, key_mode
         ) VALUES (
            :account_id, :position, :seed_fingerprint, :hd_account_index, :key_mode
         )",
    )?;
    for (position, cosigner) in (0u32..).zip(policy.cosigners()) {
        let id = cosigner.id();
        stmt_cosigner.execute(named_params![
            ":account_id": account_id.0,
            ":position": position,
            ":seed_fingerprint": id.seed_fingerprint().to_bytes(),
            ":hd_account_index": u32::from(id.account()),
            ":key_mode": id.mode().to_byte(),
        ])?;
    }
    store_contributions(conn, account_id, policy, None)?;

    store_child_receivers(conn, params, account_id, policy, &BTreeSet::new())?;

    Ok(account)
}

/// Adds the contributions that a policy account lacks to the policy that it stores, and stores
/// the receiver of each child that the new contributions define.
///
/// Preconditions: those of [`WalletWrite::extend_account_threshold_policy`].
///
/// Inputs:
/// - `conn`: the transaction that holds every write, so that a caller can make this operation
///   atomic with others.
/// - `params`: the network parameters of the wallet.
/// - `account_uuid`: the policy account.
/// - `policy`: the stored policy of the account, with zero or more further contributions.
///
/// Outputs: `Ok(())`, or one of these errors:
/// - [`SqliteClientError::NotAThresholdPolicyAccount`], if the account is not a policy account.
/// - [`SqliteClientError::ThresholdPolicyNotAnExtension`], if `policy` does not
///   [extend](WalletPolicy::extends) the stored policy. The function then writes nothing.
/// - [`SqliteClientError::PqReceiverMismatch`], if the account stores another receiver at the
///   key index equal to a child that `policy` defines and the stored policy does not.
/// - [`SqliteClientError::PqReceiverConflict`], if an account stores the receiver of such a
///   child at another key index or for another account.
/// - The errors of [`get_policy`], [`policy_viewing_key`] and [`replace_policy_viewing_key`], and
///   [`SqliteClientError::DbError`] if a statement fails.
///
/// Side effects: one row in `threshold_policy_keys` for each contribution of `policy` that the
/// account lacks, and the side effects of [`pq::store_receiver`] for each child that `policy`
/// defines and the stored policy does not. If the first range of defined children changes, the
/// function also replaces the viewing key of the account. A `policy` equal to the stored policy
/// writes nothing. After an error other than the first two, some rows may remain in `conn`; the
/// caller must roll the transaction back.
///
/// [`WalletWrite::extend_account_threshold_policy`]: zcash_client_backend::data_api::WalletWrite::extend_account_threshold_policy
pub(crate) fn extend_account<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_uuid: AccountUuid,
    policy: &WalletPolicy,
) -> Result<(), SqliteClientError> {
    let (account_id, stored) = load_policy(conn, params, account_uuid)?
        .ok_or(SqliteClientError::NotAThresholdPolicyAccount(account_uuid))?;
    if !policy.extends(&stored) {
        return Err(SqliteClientError::ThresholdPolicyNotAnExtension(
            account_uuid,
        ));
    }

    store_contributions(conn, account_id, policy, Some(&stored))?;

    let stored_children = stored.address_indices().collect::<BTreeSet<_>>();
    store_child_receivers(conn, params, account_id, policy, &stored_children)?;

    // A new contribution can add a defined child to the first range, or below it.
    if policy.first_address_range() != stored.first_address_range() {
        let ufvk =
            policy_viewing_key(policy)?.ok_or(SqliteClientError::ThresholdPolicyWithoutAddress)?;
        replace_policy_viewing_key(conn, params, account_id, &ufvk)?;
    }
    Ok(())
}

/// Returns the full viewing key that the wallet stores for a policy account.
///
/// The key holds the contributions of `policy` in its first range of consecutive defined children.
/// The contributions outside that range are only in the policy tables. The index mapping of the key
/// is empty, because the wallet issues no address of a policy account. The key does not name the
/// cosigners, because a user can share the key with a party that only watches the addresses.
///
/// Preconditions: None.
///
/// Inputs: `policy`: the policy.
///
/// Outputs: the key, or `None` if `policy` has no defined child. Returns
/// [`SqliteClientError::UnifiedEncoding`] if the key has no encoding, for example because it is
/// too long.
///
/// Side effects: None.
fn policy_viewing_key(
    policy: &WalletPolicy,
) -> Result<Option<UnifiedFullViewingKey>, SqliteClientError> {
    let ufvk = policy
        .first_address_range()
        .map(|range| {
            // Every cosigner has a key at each child of the range.
            let export = policy
                .export_range(range, |_| false)
                .expect("a policy can export its first range of addresses");
            UnifiedFullViewingKey::from_zip273(
                FullViewingKey::threshold(export),
                Some(Zip273IndexMapping::empty()),
            )
        })
        .transpose()?;
    Ok(ufvk)
}

/// Returns the policy account that stores a policy with the threshold and the cosigners of
/// `policy`, in any order, or `None` if there is no such account.
///
/// The order of the cosigners has no effect on the receivers of a policy, because a threshold
/// body sorts its keys.
///
/// Preconditions: the network of `policy` is the network of the wallet.
///
/// Inputs: `policy`: the policy. The function ignores its contributions.
///
/// Outputs: the account. Returns [`SqliteClientError::DbError`] if a query fails, and the errors of
/// [`stored_cosigners`].
///
/// Side effects: None.
fn account_for_policy(
    conn: &rusqlite::Connection,
    policy: &WalletPolicy,
) -> Result<Option<AccountUuid>, SqliteClientError> {
    let candidates = conn
        .prepare_cached(
            "SELECT a.id, a.uuid
             FROM threshold_policy_accounts p
             JOIN accounts a ON a.id = p.account_id
             WHERE p.required = :required",
        )?
        .query_map(named_params![":required": policy.required()], |row| {
            Ok((AccountRef(row.get(0)?), AccountUuid(row.get(1)?)))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (account_id, account_uuid) in candidates {
        // No cosigner occurs twice in a policy, so two lists of the same length have the same
        // cosigners if one contains each cosigner of the other.
        let stored = stored_cosigners(conn, account_id)?;
        if stored.len() == policy.cosigners().len()
            && stored.iter().all(|id| policy.cosigner(id).is_some())
        {
            return Ok(Some(account_uuid));
        }
    }
    Ok(None)
}

/// Returns the policy that an account stores.
///
/// Every query of this function reads the same database snapshot, so a concurrent write on
/// another connection cannot change the policy during the read. If `conn` is in a transaction,
/// the function reads in that transaction. Otherwise the function reads in a transaction of its
/// own.
///
/// Preconditions: None.
///
/// Inputs: `params`: the network parameters of the wallet. `account_uuid`: the account.
///
/// Outputs: the policy with every stored contribution, or `None` if the account is not a policy
/// account. The network of the policy is the network of `params`, as [`WalletPolicy::new`]
/// represents it. Returns an error in these cases:
/// - [`SqliteClientError::AccountUnknown`], if the wallet holds no account `account_uuid`.
/// - [`SqliteClientError::CorruptedData`], if a stored value does not decode, if the stored
///   positions are not consecutive from 0, or if [`WalletPolicy::new`], [`KeyBatch::new`] or
///   [`WalletPolicy::extend`] refuses the stored values.
/// - [`SqliteClientError::DbError`], if a query fails.
///
/// Side effects: None.
pub(crate) fn get_policy<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
) -> Result<Option<WalletPolicy>, SqliteClientError> {
    // SQLite does not nest transactions, and a connection is in autocommit mode exactly when it
    // is not in a transaction.
    let _snapshot = conn
        .is_autocommit()
        .then(|| conn.unchecked_transaction())
        .transpose()?;
    let loaded = load_policy(conn, params, account_uuid)?;
    Ok(loaded.map(|(_, policy)| policy))
}

/// Returns the policy account that stores one of the given receivers.
///
/// The receiver of a threshold policy commits to the threshold and to the key of each cosigner, so
/// two policy accounts never have a receiver in common.
///
/// Preconditions: None.
///
/// Inputs: `receivers`: the receivers, at any children.
///
/// Outputs: the policy account that stores the first receiver that a policy account stores, or
/// `None` if no policy account stores any of them. Returns [`SqliteClientError::DbError`] if a
/// query fails.
///
/// Side effects: None.
pub(crate) fn account_for_receivers(
    conn: &rusqlite::Connection,
    receivers: impl IntoIterator<Item = Zip273Receiver>,
) -> Result<Option<AccountRef>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT p.account_id FROM threshold_policy_accounts p
         JOIN addresses a ON a.account_id = p.account_id
         WHERE a.cached_pq_p2sh_receiver = :receiver",
    )?;
    receivers
        .into_iter()
        .find_map(|receiver| {
            stmt.query_row(
                named_params![":receiver": &receiver.to_bytes()[..]],
                |row| row.get(0).map(AccountRef),
            )
            .optional()
            .transpose()
        })
        .transpose()
        .map_err(SqliteClientError::from)
}

/// Returns whether an account is a policy account.
///
/// Preconditions: None.
///
/// Inputs: `account_id`: the account.
///
/// Outputs: whether `threshold_policy_accounts` has a row for the account, or
/// [`SqliteClientError::DbError`] if the query fails.
///
/// Side effects: None.
pub(crate) fn is_policy_account(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
) -> Result<bool, SqliteClientError> {
    let is_policy_account = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM threshold_policy_accounts WHERE account_id = :account_id)",
        named_params![":account_id": account_id.0],
        |row| row.get(0),
    )?;
    Ok(is_policy_account)
}

/// Checks that the wallet can issue addresses of an account.
///
/// [ZIP 48] forbids a wallet to show an address of a policy before the wallet has verified the
/// threshold and the number of cosigners, and the user has confirmed a backup of the policy.
/// The wallet database holds no record of these facts, so the wallet issues no address of a
/// policy account.
///
/// Preconditions: None.
///
/// Inputs: `account`: the account.
///
/// Outputs: `Ok(())` if the account is not a policy account, or one of these errors:
/// - [`SqliteClientError::ThresholdPolicyAddressIssuance`], if the account is a policy account.
/// - The errors of [`is_policy_account`].
///
/// Side effects: None.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
pub(crate) fn check_issuance(
    conn: &rusqlite::Connection,
    account: &Account,
) -> Result<(), SqliteClientError> {
    if is_policy_account(conn, account.internal_id())? {
        Err(SqliteClientError::ThresholdPolicyAddressIssuance(
            account.id(),
        ))
    } else {
        Ok(())
    }
}

/// Returns the internal identifier of an account and the policy that the account stores, or
/// `None` if the account is not a policy account.
///
/// Preconditions: `conn` is in a transaction, so that every query reads the same snapshot.
///
/// The inputs, the errors and the side effects are those of [`get_policy`].
fn load_policy<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
) -> Result<Option<(AccountRef, WalletPolicy)>, SqliteClientError> {
    let (account_id, required) = conn
        .query_row(
            "SELECT a.id, p.required
             FROM accounts a
             LEFT JOIN threshold_policy_accounts p ON p.account_id = a.id
             WHERE a.uuid = :account_uuid",
            named_params![":account_uuid": account_uuid.0],
            |row| Ok((AccountRef(row.get(0)?), row.get::<_, Option<i64>>(1)?)),
        )
        .optional()?
        .ok_or(SqliteClientError::AccountUnknown)?;
    let Some(required) = required else {
        return Ok(None);
    };
    let required = u8::try_from(required).map_err(|_| {
        SqliteClientError::CorruptedData(format!("Invalid threshold {required} of a policy"))
    })?;

    let ids = stored_cosigners(conn, account_id)?;
    let mut batches = vec![];
    for (position, id) in (0u32..).zip(&ids) {
        let contributions = stored_contributions(conn, account_id, position)?;
        let position_batches = consecutive_batches(*id, contributions).map_err(|e| {
            SqliteClientError::CorruptedData(format!(
                "Invalid stored contributions at position {position} of a policy: {e}"
            ))
        })?;
        batches.extend(position_batches);
    }

    let policy = WalletPolicy::new(params.network_type(), required, &ids)
        .and_then(|policy| policy.extend(&batches))
        .map_err(|e| SqliteClientError::CorruptedData(format!("Invalid stored policy: {e}")))?;
    Ok(Some((account_id, policy)))
}

/// Returns the identities of the cosigners of the policy of a policy account, in the order of
/// their positions.
///
/// Returns [`SqliteClientError::CorruptedData`] if the stored positions are not consecutive
/// from 0, or if a stored seed fingerprint, account index or key mode is invalid, and
/// [`SqliteClientError::DbError`] if the query fails.
fn stored_cosigners(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
) -> Result<Vec<CosignerId>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT position, seed_fingerprint, hd_account_index, key_mode
         FROM threshold_policy_cosigners
         WHERE account_id = :account_id
         ORDER BY position",
    )?;
    let mut rows = stmt.query(named_params![":account_id": account_id.0])?;
    let mut ids = vec![];
    for next_position in 0u32.. {
        let Some(row) = rows.next()? else {
            break;
        };
        let position: i64 = row.get(0)?;
        if position != i64::from(next_position) {
            return Err(SqliteClientError::CorruptedData(format!(
                "A policy has a cosigner at position {position} and none at position \
                 {next_position}"
            )));
        }
        let seed_fingerprint = SeedFingerprint::from_bytes(row.get::<_, [u8; 32]>(1)?);
        let account_index: u32 = row.get(2)?;
        let account = zip32::AccountId::try_from(account_index).map_err(|_| {
            SqliteClientError::CorruptedData(format!(
                "Invalid ZIP 32 account index {account_index}"
            ))
        })?;
        let mode_byte: u8 = row.get(3)?;
        let mode = KeyMode::from_byte(mode_byte).ok_or_else(|| {
            SqliteClientError::CorruptedData(format!("Invalid post-quantum key mode {mode_byte}"))
        })?;
        ids.push(CosignerId::new(seed_fingerprint, account, mode));
    }
    Ok(ids)
}

/// Returns the contributions at a position of the policy of a policy account, in the order of
/// their children.
///
/// Returns [`SqliteClientError::CorruptedData`] if a stored key index or public key is invalid,
/// and [`SqliteClientError::DbError`] if the query fails.
fn stored_contributions(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
    position: u32,
) -> Result<Vec<(PqKeyIndex, PublicKey)>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT key_index, public_key
         FROM threshold_policy_keys
         WHERE account_id = :account_id AND position = :position
         ORDER BY key_index",
    )?;
    let rows = stmt
        .query_map(
            named_params![":account_id": account_id.0, ":position": position],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(key_index, public_key)| {
            let child = decode_key_index::<PqKeyIndex>(key_index)?;
            let public_key = PublicKey::from_bytes(&public_key).map_err(|_| {
                SqliteClientError::CorruptedData(format!(
                    "Invalid public key of a policy at child {key_index}"
                ))
            })?;
            Ok((child, public_key))
        })
        .collect()
}

/// Groups the contributions of one cosigner into batches of consecutive children.
///
/// Preconditions: `contributions` is in ascending order of its children, and holds no child
/// twice.
///
/// Inputs: `cosigner`: the cosigner. `contributions`: each child with the public key of
/// `cosigner` at that child.
///
/// Outputs: the batches, in ascending order of their first children. Each batch holds a
/// maximal run of consecutive children, so that the batches together hold exactly
/// `contributions`. Returns the error of [`KeyBatch::new`] if a batch is invalid.
///
/// Side effects: None.
fn consecutive_batches(
    cosigner: CosignerId,
    contributions: Vec<(PqKeyIndex, PublicKey)>,
) -> Result<Vec<KeyBatch>, KeyBatchError> {
    let mut runs: Vec<(PqKeyIndex, NonEmpty<PublicKey>)> = vec![];
    for (child, public_key) in contributions {
        match runs.last_mut() {
            Some((start, keys)) if follows_run(*start, keys.len(), child) => keys.push(public_key),
            _ => runs.push((child, NonEmpty::new(public_key))),
        }
    }
    runs.into_iter()
        .map(|(start, keys)| KeyBatch::new(cosigner, start, keys))
        .collect()
}

/// Returns whether `child` is the child after the last child of the run of `len` consecutive
/// children from `start`.
fn follows_run(start: PqKeyIndex, len: usize, child: PqKeyIndex) -> bool {
    let next = u32::try_from(len)
        .ok()
        .and_then(|len| start.to_u32().checked_add(len));
    next == Some(child.to_u32())
}

/// Stores the contributions of a policy that a policy account lacks.
///
/// Preconditions: `threshold_policy_cosigners` has a row for each position of `policy`. If
/// `previous` is given, `policy` [extends](WalletPolicy::extends) `previous`, and the account
/// stores exactly the contributions of `previous`.
///
/// Inputs: `account_id`: the policy account. `policy`: the policy. `previous`: the policy that
/// the account stores, or `None` if the account stores no contribution.
///
/// Outputs: `Ok(())`, or [`SqliteClientError::DbError`] if a statement fails.
///
/// Side effects: one row in `threshold_policy_keys` for each contribution of `policy` that
/// `previous` lacks. After an error, some rows may remain in `conn`; the caller must roll the
/// transaction back.
fn store_contributions(
    conn: &rusqlite::Transaction,
    account_id: AccountRef,
    policy: &WalletPolicy,
    previous: Option<&WalletPolicy>,
) -> Result<(), SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO threshold_policy_keys (account_id, position, key_index, public_key)
         VALUES (:account_id, :position, :key_index, :public_key)",
    )?;
    for (position, cosigner) in (0u32..).zip(policy.cosigners()) {
        let stored = previous.and_then(|previous| previous.cosigner(cosigner.id()));
        for (child, public_key) in cosigner.keys() {
            if stored.is_some_and(|stored| stored.key(child).is_some()) {
                continue;
            }
            stmt.execute(named_params![
                ":account_id": account_id.0,
                ":position": position,
                ":key_index": child.to_u32(),
                ":public_key": public_key.as_bytes().as_slice(),
            ])?;
        }
    }
    Ok(())
}

/// Stores the receivers of the defined children of a policy that a policy account lacks.
///
/// Preconditions: None.
///
/// Inputs: `params`: the network parameters of the wallet. `account_id`: the policy account.
/// `policy`: the policy. `stored_children`: the defined children of `policy` whose receivers
/// the account stores.
///
/// Outputs: `Ok(())`, or the errors of [`pq::store_receiver`].
///
/// Side effects: those of [`pq::store_receiver`] for the receiver of each defined child of
/// `policy` outside `stored_children`, at the key index equal to the child. After an error,
/// some rows may remain in `conn`; the caller must roll the transaction back.
fn store_child_receivers<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_id: AccountRef,
    policy: &WalletPolicy,
    stored_children: &BTreeSet<PqKeyIndex>,
) -> Result<(), SqliteClientError> {
    let new_children = policy
        .address_indices()
        .filter(|child| !stored_children.contains(child));
    for child in new_children {
        // `address_indices` yields the children at which every cosigner has a key, and
        // `receiver` returns `Some` at exactly those children.
        let receiver = policy
            .receiver(child)
            .expect("a policy has a receiver at each of its defined children");
        pq::store_receiver(conn, params, account_id, child, &receiver)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, sync::mpsc};

    use assert_matches::assert_matches;
    use proptest::prelude::*;
    use rusqlite::{
        hooks::{AuthAction, AuthContext, Authorization},
        named_params,
    };
    use transparent::bundle::{OutPoint, testing::arb_outpoint};
    use zcash_address::unified::{Zip273IndexMapping, Zip273Receiver};
    use zcash_client_backend::{
        data_api::{
            Account as _, AccountBirthday, AccountPurpose, AccountSource, ChangeReceivers,
            CoinbaseFilter, InputSource, MaxSpendMode, TargetValue, WalletRead, WalletWrite,
            testing::TestBuilder,
            wallet::{ConfirmationsPolicy, input_selection::LockFilter},
        },
        wallet::WalletTransparentOutput,
    };
    use zcash_keys::{
        address::TransparentReceiver,
        keys::{
            UnifiedAddressRequest, UnifiedFullViewingKey,
            zip273::{
                FullViewingKey, PqKeyIndex, receiver_output,
                zip48::{
                    CosignerId, MAX_COSIGNERS, MIN_COSIGNERS, WalletPolicy,
                    testing::{
                        KeyLists, MAX_GENERATED_KEYS, arb_key_lists, arb_wallet_policy, key_batch,
                    },
                },
            },
        },
    };
    use zcash_primitives::block::{BlockHash, testing::arb_block_hash};
    use zcash_protocol::{
        consensus::{NetworkType, Parameters as _},
        value::Zatoshis,
        zip315::Epoch,
    };
    use zip32::DiversifierIndex;

    use super::consecutive_batches;
    use crate::{
        AccountUuid, WalletDb,
        error::SqliteClientError,
        testing::db::{TestDbFactory, test_clock, test_rng},
        wallet::{
            Account, KeyScope, ViewingKey, get_account_ref,
            transparent::{
                get_wallet_transparent_output,
                pq::{
                    provisioned_len,
                    tests::{
                        NU8_NETWORK, TestStateT, arb_economic_excess, economic_value, next_height,
                        pq_history, pq_only_uivk, setup, setup_on, stored_receivers,
                        try_import_uivk_account,
                    },
                },
            },
        },
    };

    #[cfg(feature = "zewif")]
    use crate::wallet::make_account_spending;

    /// The number of keys of each cosigner in [`arb_policy_stages`]: one key each for child 0,
    /// for the higher child and for the undefined child.
    const STAGE_KEYS: usize = 3;

    /// The lowest higher child that [`arb_policy_stages`] generates. It is above child 1, so
    /// that the policy has no receiver at child 1.
    const MIN_HIGHER_CHILD: usize = 2;

    /// The greatest higher child that [`arb_policy_stages`] generates. The rules of a policy do
    /// not depend on the distance between two children.
    const MAX_HIGHER_CHILD: usize = 64;

    /// The greatest distance from the higher child to the undefined child that
    /// [`arb_policy_stages`] generates.
    const MAX_UNDEFINED_CHILD_DISTANCE: usize = 8;

    /// The first key index at which a stage of [`arb_policy_stages`] has no receiver: child 0 is
    /// defined, and the next defined child is at or above [`MIN_HIGHER_CHILD`].
    const FIRST_GAP: u32 = 1;

    /// The position, counted from 1, of the query for the contributions of the second cosigner
    /// among the queries for contributions that one read of a policy makes.
    const SECOND_COSIGNER_QUERY: usize = 2;

    /// A policy in three stages, where each stage extends the stage before it.
    #[derive(Clone, Debug)]
    struct PolicyStages {
        /// The first stage. Every cosigner has a contribution at child 0, and the first
        /// cosigner has a contribution at `higher_child`. Child 0 is the only defined child.
        first: WalletPolicy,
        /// The second stage: `first`, with a contribution of every other cosigner at
        /// `higher_child`, and a contribution of the first cosigner at a child above
        /// `higher_child`. Child 0 and `higher_child` are the only defined children.
        second: WalletPolicy,
        /// The defined child of `second` above child 0. No cosigner has a contribution at a
        /// child between child 0 and this child.
        higher_child: PqKeyIndex,
        /// The third stage: `second`, with a contribution of every other cosigner at
        /// `highest_child`. Child 0, `higher_child` and `highest_child` are the only defined
        /// children.
        third: WalletPolicy,
        /// The child above `higher_child` at which only the first cosigner has a contribution
        /// in `second`.
        highest_child: PqKeyIndex,
    }

    /// Generates key lists of `list_len` keys for each cosigner, and a threshold for a policy
    /// of these cosigners.
    fn arb_lists_and_threshold(list_len: usize) -> impl Strategy<Value = (KeyLists, u8)> {
        arb_key_lists(MIN_COSIGNERS..=MAX_COSIGNERS, list_len..=list_len).prop_flat_map(|lists| {
            let cosigners = u8::try_from(lists.len()).expect("at most 20 cosigners");
            (Just(lists), 1..=cosigners)
        })
    }

    /// Returns the Testnet policy of the cosigners of `lists` with the threshold `required`
    /// and no contribution.
    fn empty_policy(lists: &KeyLists, required: u8) -> WalletPolicy {
        let ids = lists.iter().map(|(id, _)| *id).collect::<Vec<_>>();
        WalletPolicy::new(NetworkType::Test, required, &ids).unwrap()
    }

    /// Generates a policy in three stages.
    fn arb_policy_stages() -> impl Strategy<Value = PolicyStages> {
        (
            arb_lists_and_threshold(STAGE_KEYS),
            MIN_HIGHER_CHILD..=MAX_HIGHER_CHILD,
            1..=MAX_UNDEFINED_CHILD_DISTANCE,
        )
            .prop_map(|((lists, required), higher_child, distance)| {
                let undefined_child = higher_child + distance;
                let ((first_id, first_keys), others) = lists.split_first().unwrap();
                let first_batches = lists
                    .iter()
                    .map(|(id, keys)| key_batch(*id, 0, &keys[..1]))
                    .chain([key_batch(*first_id, higher_child, &first_keys[1..2])])
                    .collect::<Vec<_>>();
                let second_batches = others
                    .iter()
                    .map(|(id, keys)| key_batch(*id, higher_child, &keys[1..2]))
                    .chain([key_batch(*first_id, undefined_child, &first_keys[2..])])
                    .collect::<Vec<_>>();
                let first = empty_policy(&lists, required)
                    .extend(&first_batches)
                    .unwrap();
                let second = first.extend(&second_batches).unwrap();
                let third_batches = others
                    .iter()
                    .map(|(id, keys)| key_batch(*id, undefined_child, &keys[2..]))
                    .collect::<Vec<_>>();
                let third = second.extend(&third_batches).unwrap();
                let higher_child = PqKeyIndex::from_u32(u32::try_from(higher_child).unwrap());
                let highest_child = PqKeyIndex::from_u32(u32::try_from(undefined_child).unwrap());
                PolicyStages {
                    first,
                    second,
                    higher_child: higher_child.unwrap(),
                    third,
                    highest_child: highest_child.unwrap(),
                }
            })
    }

    /// Generates a policy with child 0 as a defined child: a policy with consecutive defined
    /// children from child 0, or a stage of [`arb_policy_stages`], which has a contribution
    /// at an undefined child.
    fn arb_importable_policy() -> impl Strategy<Value = WalletPolicy> {
        prop_oneof![
            arb_wallet_policy(),
            arb_policy_stages().prop_map(|stages| stages.first),
            arb_policy_stages().prop_map(|stages| stages.second),
        ]
    }

    /// Generates a policy in which every cosigner but the first has contributions, so that the
    /// policy has no defined child.
    fn arb_policy_without_a_defined_child() -> impl Strategy<Value = WalletPolicy> {
        (1..=MAX_GENERATED_KEYS)
            .prop_flat_map(arb_lists_and_threshold)
            .prop_map(|(lists, required)| {
                let batches = lists[1..]
                    .iter()
                    .map(|(id, keys)| key_batch(*id, 0, keys))
                    .collect::<Vec<_>>();
                empty_policy(&lists, required).extend(&batches).unwrap()
            })
    }

    /// Generates two policies, where the second extends the first. The only defined child of the
    /// first policy is above child 1. The second policy also defines child 0 and the children
    /// after it, up to one undefined child directly below the defined child of the first policy.
    fn arb_policy_and_extension_below() -> impl Strategy<Value = (WalletPolicy, WalletPolicy)> {
        (2..=MAX_GENERATED_KEYS)
            .prop_flat_map(arb_lists_and_threshold)
            .prop_map(|(lists, required)| {
                let batches_at = |start: usize, range: std::ops::Range<usize>| {
                    lists
                        .iter()
                        .map(|(id, keys)| key_batch(*id, start, &keys[range.clone()]))
                        .collect::<Vec<_>>()
                };
                let gap = lists[0].1.len() - 1;
                let first = empty_policy(&lists, required)
                    .extend(&batches_at(gap + 1, gap..gap + 1))
                    .unwrap();
                let second = first.extend(&batches_at(0, 0..gap)).unwrap();
                (first, second)
            })
    }

    /// Returns the viewing key of the first range of consecutive defined children of `policy`,
    /// without the origins of the cosigners, and with an empty index mapping.
    fn exported_viewing_key(policy: &WalletPolicy) -> UnifiedFullViewingKey {
        let children = policy.address_indices().collect::<Vec<_>>();
        let start = children[0];
        let end = *children
            .iter()
            .zip(start.to_u32()..)
            .take_while(|(child, expected)| child.to_u32() == *expected)
            .last()
            .unwrap()
            .0;
        UnifiedFullViewingKey::from_zip273(
            FullViewingKey::threshold(policy.export_range(start..=end, |_| false).unwrap()),
            Some(Zip273IndexMapping::empty()),
        )
        .unwrap()
    }

    /// Asserts that the full viewing key of `account` is `exp_ufvk`, and that its incoming viewing
    /// key is the one that `exp_ufvk` derives.
    fn assert_viewing_keys(account: &Account, exp_ufvk: &UnifiedFullViewingKey) {
        let exp_uivk = exp_ufvk.to_unified_incoming_viewing_key().unwrap();
        assert_eq!(
            account.ufvk().unwrap().encode(&NU8_NETWORK),
            exp_ufvk.encode(&NU8_NETWORK)
        );
        assert_eq!(account.uivk(), exp_uivk);
    }

    /// Returns the cosigners of `policy`, in the order of the policy.
    fn cosigner_ids(policy: &WalletPolicy) -> Vec<CosignerId> {
        policy
            .cosigners()
            .iter()
            .map(|cosigner| *cosigner.id())
            .collect()
    }

    /// Returns the policy on `network` that has the threshold of `policy`, the cosigners `ids`,
    /// and the contributions of `policy` at the children that `keep_child` accepts.
    fn rebuilt(
        policy: &WalletPolicy,
        network: NetworkType,
        ids: &[CosignerId],
        keep_child: impl Fn(PqKeyIndex) -> bool,
    ) -> WalletPolicy {
        let batches = policy
            .cosigners()
            .iter()
            .flat_map(|cosigner| {
                let contributions = cosigner
                    .keys()
                    .filter(|(child, _)| keep_child(*child))
                    .map(|(child, key)| (child, *key))
                    .collect::<Vec<_>>();
                consecutive_batches(*cosigner.id(), contributions).unwrap()
            })
            .collect::<Vec<_>>();
        WalletPolicy::new(network, policy.required(), ids)
            .and_then(|policy| policy.extend(&batches))
            .unwrap()
    }

    /// Returns the policy that has the threshold, the cosigners and the contributions of
    /// `policy` on `network`.
    fn on_network(policy: &WalletPolicy, network: NetworkType) -> WalletPolicy {
        rebuilt(policy, network, &cosigner_ids(policy), |_| true)
    }

    /// Generates a policy in three stages, and the cosigners of the policy in another order.
    fn arb_policy_stages_and_other_order() -> impl Strategy<Value = (PolicyStages, Vec<CosignerId>)>
    {
        arb_policy_stages().prop_flat_map(|stages| {
            let ids = cosigner_ids(&stages.first);
            let other_order = Just(ids.clone())
                .prop_shuffle()
                .prop_filter("the order of the policy", move |order| *order != ids);
            (Just(stages), other_order)
        })
    }

    /// Returns each defined child of `policy` with the receiver of the policy at that child.
    fn defined_receivers(policy: &WalletPolicy) -> BTreeMap<PqKeyIndex, Zip273Receiver> {
        policy
            .address_indices()
            .map(|child| (child, policy.receiver(child).unwrap()))
            .collect()
    }

    /// Imports a policy account for `policy`, with the Sapling activation height as its birthday.
    fn try_import_policy(
        st: &mut TestStateT,
        policy: &WalletPolicy,
        prior_block_hash: BlockHash,
    ) -> Result<AccountUuid, SqliteClientError> {
        let birthday = AccountBirthday::from_sapling_activation(st.network(), prior_block_hash);
        st.wallet_mut()
            .import_account_threshold_policy("policy", policy, &birthday, None)
            .map(|account| account.id())
    }

    /// Returns the number of rows in the three tables that hold policies.
    fn policy_row_count(st: &TestStateT) -> i64 {
        st.wallet()
            .db()
            .conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM threshold_policy_accounts)
                      + (SELECT COUNT(*) FROM threshold_policy_cosigners)
                      + (SELECT COUNT(*) FROM threshold_policy_keys)",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// Returns the number of rows in the `addresses` table in the external post-quantum key
    /// scope.
    fn pq_address_row_count(st: &TestStateT) -> i64 {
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

    /// Returns the number of rows of `account` in the `addresses` table, in any key scope, that
    /// have an exposure height.
    fn exposed_row_count(st: &TestStateT, account: AccountUuid) -> i64 {
        let conn = &st.wallet().db().conn;
        let account_ref = get_account_ref(conn, account).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM addresses
             WHERE account_id = :account_id AND exposed_at_height IS NOT NULL",
            named_params![":account_id": account_ref.0],
            |row| row.get(0),
        )
        .unwrap()
    }

    proptest! {
        // Each case builds a wallet database.
        #![proptest_config(ProptestConfig::with_cases(8))]

        #[test]
        fn imported_policy_round_trips(
            exp_policy in arb_importable_policy(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let other_account = st.test_account().unwrap().id();
            let exp_ufvk = exported_viewing_key(&exp_policy);
            let exp_source = AccountSource::Imported {
                purpose: AccountPurpose::ViewOnly,
                key_source: None,
            };
            let exp_receivers = defined_receivers(&exp_policy).into_values().collect::<Vec<_>>();

            let account = try_import_policy(&mut st, &exp_policy, prior_block_hash).unwrap();
            let policy = st.wallet().get_account_threshold_policy(account).unwrap();
            let stored_account = st.wallet().get_account(account).unwrap().unwrap();
            let other_policy = st.wallet().get_account_threshold_policy(other_account).unwrap();

            prop_assert_eq!(policy, Some(exp_policy));
            prop_assert_eq!(stored_account.source(), &exp_source);
            assert_viewing_keys(&stored_account, &exp_ufvk);
            prop_assert_eq!(stored_receivers(&st, account), exp_receivers);
            prop_assert_eq!(other_policy, None);
        }

        #[test]
        fn policy_account_watches_the_receiver_of_each_defined_child(
            policy in arb_importable_policy(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup_on(NU8_NETWORK);
            let exp_receivers = defined_receivers(&policy)
                .into_iter()
                .map(|(child, receiver)| (Some(child), TransparentReceiver::from(receiver)))
                .collect::<BTreeMap<_, _>>();
            let account = try_import_policy(&mut st, &policy, prior_block_hash).unwrap();

            let receivers = st
                .wallet()
                .get_transparent_receivers(account, true, true)
                .unwrap()
                .into_iter()
                .map(|(receiver, metadata)| (metadata.pq_key_index(), receiver))
                .collect::<BTreeMap<_, _>>();
            let history = pq_history(&st)
                .into_iter()
                .map(|request| request.address())
                .collect::<Vec<_>>();

            prop_assert_eq!(&receivers, &exp_receivers);
            for exp_receiver in exp_receivers.values() {
                prop_assert!(history.contains(exp_receiver));
            }
        }

        #[test]
        fn policy_account_counts_its_receivers_up_to_the_first_gap(
            policy in arb_importable_policy(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let exp_len = policy
                .address_indices()
                .zip(0u32..)
                .take_while(|(child, key_index)| child.to_u32() == *key_index)
                .count();
            let account = try_import_policy(&mut st, &policy, prior_block_hash).unwrap();
            let conn = &st.wallet().db().conn;
            let account_ref = get_account_ref(conn, account).unwrap();

            let len = provisioned_len(conn, account_ref).unwrap();

            prop_assert_eq!(usize::try_from(len).unwrap(), exp_len);
        }

        #[test]
        fn policy_account_holds_coins_that_selection_does_not_offer(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
            outpoints in prop::array::uniform2(arb_outpoint())
                .prop_filter("two distinct outpoints", |[a, b]| a != b),
            excesses in prop::array::uniform2(arb_economic_excess()),
        ) {
            let mut st = setup();
            let policy = &stages.second;
            let exp_account = try_import_policy(&mut st, policy, prior_block_hash).unwrap();
            let target_height = next_height(&st);
            let mined_height = st.wallet().chain_height().unwrap();
            let children = [PqKeyIndex::ZERO, stages.higher_child];
            let receivers = children.map(|child| policy.receiver(child).unwrap());
            let values = excesses.map(|excess| economic_value(&st, target_height, excess));
            let exp_total = (values[0] + values[1]).unwrap();

            for ((receiver, value), outpoint) in receivers.iter().zip(values).zip(&outpoints) {
                let coin = receiver_output(receiver, value);
                let output = WalletTransparentOutput::from_pq_coin(
                    outpoint.clone(),
                    coin,
                    mined_height,
                    None,
                    None,
                    None,
                );
                st.wallet_mut().put_received_transparent_utxo(&output).unwrap();
            }
            let recipient_accounts = outpoints
                .iter()
                .map(|outpoint: &OutPoint| {
                    let conn = &st.wallet().db().conn;
                    get_wallet_transparent_output(conn, st.network(), outpoint, None)
                        .unwrap()
                        .unwrap()
                        .recipient_account()
                        .copied()
                })
                .collect::<Vec<_>>();
            let snapshot = st
                .wallet()
                .db()
                .get_wallet_snapshot(ConfirmationsPolicy::MIN)
                .unwrap()
                .unwrap();
            let balance = &snapshot.account_balances()[&exp_account];
            let watched = receivers.map(TransparentReceiver::from);
            let selected = st
                .wallet()
                .select_spendable_pq_outputs(
                    exp_account,
                    target_height,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    Some(&watched),
                    &Default::default(),
                    TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                    usize::MAX,
                    LockFilter::Unfiltered,
                )
                .unwrap();

            prop_assert_eq!(recipient_accounts, vec![Some(exp_account); outpoints.len()]);
            prop_assert_eq!(balance.pq_balance().value_pending_spendability(), exp_total);
            prop_assert_eq!(balance.pq_balance().spendable_value(), Zatoshis::ZERO);
            prop_assert_eq!(balance.total(), exp_total);
            prop_assert_eq!(selected, vec![]);
        }

        #[test]
        fn imported_or_extended_policy_account_has_no_exposed_address(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let account = try_import_policy(&mut st, &stages.first, prior_block_hash).unwrap();

            let addresses_after_import = st.wallet().list_addresses(account).unwrap();
            let exposed_after_import = exposed_row_count(&st, account);
            st.wallet_mut().extend_account_threshold_policy(account, &stages.second).unwrap();
            let exposed_after_extension = exposed_row_count(&st, account);

            prop_assert!(addresses_after_import.is_empty());
            prop_assert_eq!(exposed_after_import, 0);
            prop_assert_eq!(exposed_after_extension, 0);
        }

        #[test]
        fn policy_account_refuses_to_issue_an_address(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
            request in prop::sample::select(vec![
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip219),
                UnifiedAddressRequest::ALLOW_ALL,
                UnifiedAddressRequest::ZIP273_ONLY,
            ]),
        ) {
            let mut st = setup();
            let account = try_import_policy(&mut st, &stages.second, prior_block_hash).unwrap();
            let children = [PqKeyIndex::ZERO, stages.higher_child];

            let next = st.wallet_mut().get_next_available_address(account, request);
            let by_index = children.map(|child| {
                let index = DiversifierIndex::from(child.to_u32());
                st.wallet_mut().get_address_for_index(account, index, request)
            });

            assert_matches!(
                next,
                Err(SqliteClientError::ThresholdPolicyAddressIssuance(id)) if id == account
            );
            for result in by_index {
                assert_matches!(
                    result,
                    Err(SqliteClientError::ThresholdPolicyAddressIssuance(id)) if id == account
                );
            }
            prop_assert_eq!(exposed_row_count(&st, account), 0);
        }

        #[test]
        fn policy_account_that_received_a_payment_returns_no_default_or_last_generated_address(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
            outpoint in arb_outpoint(),
            excess in arb_economic_excess(),
        ) {
            let mut st = setup();
            let policy = &stages.second;
            let account = try_import_policy(&mut st, policy, prior_block_hash).unwrap();
            let receiver = policy.receiver(stages.higher_child).unwrap();
            let value = economic_value(&st, next_height(&st), excess);
            let output = WalletTransparentOutput::from_pq_coin(
                outpoint,
                receiver_output(&receiver, value),
                st.wallet().chain_height().unwrap(),
                None,
                None,
                None,
            );

            st.wallet_mut().put_received_transparent_utxo(&output).unwrap();

            let height = next_height(&st);
            prop_assert_eq!(st.wallet().get_default_address(account, height.into()).unwrap(), None);
            prop_assert_eq!(
                st.wallet().get_last_generated_address(account, height.into()).unwrap(),
                None
            );
            // The payment marks the address as exposed, so the wallet lists the address.
            prop_assert_eq!(exposed_row_count(&st, account), 1);
            prop_assert_eq!(st.wallet().list_addresses(account).unwrap().len(), 1);
            for request in [
                UnifiedAddressRequest::ZIP273_ONLY,
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip219),
            ] {
                let address = st
                    .wallet()
                    .get_last_generated_address_matching(account, request)
                    .unwrap();
                prop_assert_eq!(address, None);
            }
        }

        #[test]
        fn policy_account_requests_no_receivers(
            policy in arb_importable_policy(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let account = try_import_policy(&mut st, &policy, prior_block_hash).unwrap();

            let request = st.wallet().pq_p2sh_receiver_request(account).unwrap();

            prop_assert_eq!(request, None);
        }

        #[test]
        fn policy_account_refuses_receivers_outside_its_policy(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let account = try_import_policy(&mut st, &stages.first, prior_block_hash).unwrap();
            // The receiver of a child that the stored policy does not define yet.
            let receiver = stages.second.receiver(stages.higher_child).unwrap();
            let first_gap = PqKeyIndex::from_u32(FIRST_GAP).unwrap();
            let exp_receivers = stored_receivers(&st, account);

            let result = st
                .wallet_mut()
                .store_pq_p2sh_receivers(account, first_gap, &[receiver]);

            assert_matches!(
                result,
                Err(SqliteClientError::ReceiversOfThresholdPolicyAccount(refused)) if refused == account
            );
            prop_assert_eq!(stored_receivers(&st, account), exp_receivers);
        }

        #[test]
        fn extended_policy_adds_contributions_and_receivers(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let exp_first_receivers =
                defined_receivers(&stages.first).into_values().collect::<Vec<_>>();
            let exp_receivers = defined_receivers(&stages.second).into_values().collect::<Vec<_>>();
            let account = try_import_policy(&mut st, &stages.first, prior_block_hash).unwrap();
            let first_receivers = stored_receivers(&st, account);

            st.wallet_mut().extend_account_threshold_policy(account, &stages.second).unwrap();
            let policy = st.wallet().get_account_threshold_policy(account).unwrap();
            let receivers = stored_receivers(&st, account);
            // A policy extends itself, so the second update adds nothing.
            st.wallet_mut().extend_account_threshold_policy(account, &stages.second).unwrap();
            let policy_after_repeat = st.wallet().get_account_threshold_policy(account).unwrap();
            let receivers_after_repeat = stored_receivers(&st, account);

            prop_assert_eq!(first_receivers, exp_first_receivers);
            prop_assert_eq!(&policy, &Some(stages.second.clone()));
            prop_assert_eq!(&receivers, &exp_receivers);
            prop_assert_eq!(policy_after_repeat, policy);
            prop_assert_eq!(receivers_after_repeat, receivers);
        }

        #[test]
        fn viewing_key_of_an_extended_policy_starts_at_its_lowest_defined_child(
            (first, second) in arb_policy_and_extension_below(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let account = try_import_policy(&mut st, &first, prior_block_hash).unwrap();
            let imported = st.wallet().get_account(account).unwrap().unwrap();

            st.wallet_mut().extend_account_threshold_policy(account, &second).unwrap();
            let extended = st.wallet().get_account(account).unwrap().unwrap();
            let policy = st.wallet().get_account_threshold_policy(account).unwrap();

            assert_viewing_keys(&imported, &exported_viewing_key(&first));
            assert_viewing_keys(&extended, &exported_viewing_key(&second));
            prop_assert!(first.receiver(PqKeyIndex::ZERO).is_none());
            prop_assert_ne!(first.first_address_range(), second.first_address_range());
            prop_assert_eq!(
                stored_receivers(&st, account),
                defined_receivers(&second).into_values().collect::<Vec<_>>()
            );
            prop_assert_eq!(policy, Some(second));
        }

        #[test]
        fn viewing_key_of_a_policy_account_identifies_the_account(
            (first, second) in arb_policy_and_extension_below(),
            (other, _) in arb_policy_and_extension_below(),
            prior_block_hash in arb_block_hash(),
        ) {
            prop_assume!(first.cosigners() != other.cosigners());
            let mut st = setup();
            let exp_account = try_import_policy(&mut st, &first, prior_block_hash).unwrap();
            let find = |st: &TestStateT, policy: &WalletPolicy| {
                st.wallet()
                    .get_account_for_ufvk(&exported_viewing_key(policy))
                    .unwrap()
                    .map(|account| account.id())
            };

            let imported = find(&st, &first);
            st.wallet_mut().extend_account_threshold_policy(exp_account, &second).unwrap();
            let before_extension = find(&st, &first);
            let extended = find(&st, &second);
            let unknown = find(&st, &other);

            prop_assert_eq!(imported, Some(exp_account));
            prop_assert_eq!(before_extension, Some(exp_account));
            prop_assert_eq!(extended, Some(exp_account));
            prop_assert_eq!(unknown, None);
        }

        #[test]
        fn policy_account_can_receive_no_change(
            (first, second) in arb_policy_and_extension_below(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let exp_change = ChangeReceivers::new(false, false, None);
            let account = try_import_policy(&mut st, &first, prior_block_hash).unwrap();

            let without_child_zero = st.wallet().get_change_receivers(account).unwrap();
            st.wallet_mut().extend_account_threshold_policy(account, &second).unwrap();
            let with_child_zero = st.wallet().get_change_receivers(account).unwrap();

            prop_assert!(second.receiver(PqKeyIndex::ZERO).is_some());
            prop_assert_eq!(without_child_zero, exp_change);
            prop_assert_eq!(with_child_zero, exp_change);
        }

        #[test]
        fn viewing_key_of_a_policy_account_is_refused_by_an_import_of_a_viewing_key(
            policy in arb_importable_policy(),
        ) {
            let ufvk = exported_viewing_key(&policy);

            let result = ViewingKey::full(ufvk);

            prop_assert!(result.is_err());
        }

        #[cfg(feature = "zewif")]
        #[test]
        fn policy_account_cannot_become_a_spending_account(
            policy in arb_importable_policy(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let account = try_import_policy(&mut st, &policy, prior_block_hash).unwrap();

            let source = zcash_client_backend::data_api::AccountSource::Imported {
                purpose: AccountPurpose::Spending { derivation: None },
                key_source: None,
            };
            let changed = st
                .wallet_mut()
                .db_mut()
                .transactionally(|wdb| make_account_spending(wdb.conn.0, account, &source))
                .unwrap();
            prop_assert!(!changed);

            let purpose = st.wallet().get_account(account).unwrap().unwrap().purpose();
            prop_assert_eq!(purpose, AccountPurpose::ViewOnly);
        }

        #[test]
        fn policy_that_does_not_extend_the_stored_policy_is_refused(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let account = try_import_policy(&mut st, &stages.second, prior_block_hash).unwrap();
            let exp_policy = Some(stages.second.clone());
            let exp_receivers = stored_receivers(&st, account);
            let exp_policy_rows = policy_row_count(&st);

            // The first stage lacks contributions of the second stage.
            let result = st.wallet_mut().extend_account_threshold_policy(account, &stages.first);

            assert_matches!(
                result,
                Err(SqliteClientError::ThresholdPolicyNotAnExtension(id)) if id == account
            );
            prop_assert_eq!(st.wallet().get_account_threshold_policy(account).unwrap(), exp_policy);
            prop_assert_eq!(stored_receivers(&st, account), exp_receivers);
            prop_assert_eq!(policy_row_count(&st), exp_policy_rows);
        }

        #[test]
        fn extension_of_an_account_without_a_policy_is_refused(policy in arb_wallet_policy()) {
            let mut st = setup();
            let account = st.test_account().unwrap().id();
            let exp_receivers = stored_receivers(&st, account);

            let result = st.wallet_mut().extend_account_threshold_policy(account, &policy);

            assert_matches!(
                result,
                Err(SqliteClientError::NotAThresholdPolicyAccount(id)) if id == account
            );
            prop_assert_eq!(policy_row_count(&st), 0);
            prop_assert_eq!(stored_receivers(&st, account), exp_receivers);
        }

        #[test]
        fn policy_of_another_network_is_refused(
            policy in arb_importable_policy(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let exp_wallet_network = st.network().network_type();
            let exp_policy_network = NetworkType::Main;
            let policy = on_network(&policy, exp_policy_network);
            let exp_accounts = st.wallet().get_account_ids().unwrap();
            let exp_address_rows = pq_address_row_count(&st);

            let result = try_import_policy(&mut st, &policy, prior_block_hash);

            assert_matches!(
                result,
                Err(SqliteClientError::ThresholdPolicyNetworkMismatch { expected, actual })
                    if expected == exp_wallet_network && actual == exp_policy_network
            );
            prop_assert_eq!(st.wallet().get_account_ids().unwrap(), exp_accounts);
            prop_assert_eq!(policy_row_count(&st), 0);
            prop_assert_eq!(pq_address_row_count(&st), exp_address_rows);
        }

        #[test]
        fn policy_without_a_defined_child_is_refused(
            policy in arb_policy_without_a_defined_child(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let exp_accounts = st.wallet().get_account_ids().unwrap();
            let exp_address_rows = pq_address_row_count(&st);

            let result = try_import_policy(&mut st, &policy, prior_block_hash);

            assert_matches!(
                result,
                Err(SqliteClientError::ThresholdPolicyWithoutAddress)
            );
            prop_assert_eq!(st.wallet().get_account_ids().unwrap(), exp_accounts);
            prop_assert_eq!(policy_row_count(&st), 0);
            prop_assert_eq!(pq_address_row_count(&st), exp_address_rows);
        }

        #[test]
        fn policy_of_an_existing_policy_account_is_refused(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let exp_account = try_import_policy(&mut st, &stages.first, prior_block_hash).unwrap();
            let exp_policy = Some(stages.first.clone());
            let exp_accounts = st.wallet().get_account_ids().unwrap();

            // The two stages have the same threshold and the same cosigners.
            let result = try_import_policy(&mut st, &stages.second, prior_block_hash);

            assert_matches!(
                result,
                Err(SqliteClientError::AccountCollision(id)) if id == exp_account
            );
            prop_assert_eq!(st.wallet().get_account_ids().unwrap(), exp_accounts);
            prop_assert_eq!(st.wallet().get_account_threshold_policy(exp_account).unwrap(), exp_policy);
        }

        #[test]
        fn policy_of_an_existing_policy_account_is_refused_in_any_cosigner_order(
            (stages, other_order) in arb_policy_stages_and_other_order(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let exp_account = try_import_policy(&mut st, &stages.first, prior_block_hash).unwrap();
            let exp_policy = Some(stages.first.clone());
            let exp_accounts = st.wallet().get_account_ids().unwrap();
            let exp_policy_rows = policy_row_count(&st);
            let network = stages.first.network();
            // The stored policy defines only child 0. The first reordered policy has the same
            // receiver there, and the second has no defined child in common with it.
            let common_child = rebuilt(&stages.first, network, &other_order, |_| true);
            let no_common_child = rebuilt(&stages.second, network, &other_order, |child| {
                child == stages.higher_child
            });
            prop_assert_eq!(defined_receivers(&common_child), defined_receivers(&stages.first));
            prop_assert_eq!(
                no_common_child.address_indices().collect::<Vec<_>>(),
                vec![stages.higher_child]
            );

            for reordered in [common_child, no_common_child] {
                let result = try_import_policy(&mut st, &reordered, prior_block_hash);

                assert_matches!(
                    result,
                    Err(SqliteClientError::AccountCollision(id)) if id == exp_account
                );
                prop_assert_eq!(st.wallet().get_account_ids().unwrap(), exp_accounts.clone());
                prop_assert_eq!(policy_row_count(&st), exp_policy_rows);
                prop_assert_eq!(
                    st.wallet().get_account_threshold_policy(exp_account).unwrap(),
                    exp_policy.clone()
                );
            }
        }

        #[test]
        fn viewing_key_with_the_first_receiver_of_a_policy_account_is_refused(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let account = try_import_policy(&mut st, &stages.first, prior_block_hash).unwrap();
            let exp_uivk = st.wallet().get_account(account).unwrap().unwrap().uivk();
            let exp_receivers = stored_receivers(&st, account);
            let first_receiver = stages.first.receiver(PqKeyIndex::ZERO).unwrap();
            // The receiver of a child that the stored policy does not define yet.
            let new_receiver = stages.second.receiver(stages.higher_child).unwrap();

            for receivers in [&[first_receiver][..], &[first_receiver, new_receiver]] {
                let uivk = pq_only_uivk(&st, receivers);
                let result = try_import_uivk_account(&mut st, uivk);

                assert_matches!(
                    result,
                    Err(SqliteClientError::AccountCollision(id)) if id == account
                );
            }
            let uivk = st.wallet().get_account(account).unwrap().unwrap().uivk();
            let receivers = stored_receivers(&st, account);
            let extension_result =
                st.wallet_mut().extend_account_threshold_policy(account, &stages.second);

            prop_assert_eq!(uivk, exp_uivk);
            prop_assert_eq!(receivers, exp_receivers);
            assert_matches!(extension_result, Ok(()));
        }

        /// Another connection commits an extension after the read has loaded the contributions
        /// of the first cosigner, and before it loads those of the second cosigner.
        #[test]
        fn policy_read_during_an_extension_returns_the_policy_before_the_extension(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::file_backed())
                .build();
            let network = *st.network();
            let birthday = AccountBirthday::from_sapling_activation(&network, prior_block_hash);
            let account = st
                .wallet_mut()
                .import_account_threshold_policy("policy", &stages.first, &birthday, None)
                .unwrap()
                .id();
            let data_file = st.wallet().data_file_path().to_owned();
            let conn = &mut st.wallet_mut().db_mut().conn;
            // In WAL mode, a connection can commit while another connection reads.
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            // Without a statement cache, SQLite calls the authorizer each time that the read
            // prepares the query for the contributions of one cosigner.
            conn.set_prepared_statement_cache_capacity(0);
            let (extended, extension_result) = mpsc::channel();
            let extension = stages.second.clone();
            let mut contribution_queries = 0;
            conn.authorizer(Some(move |context: AuthContext<'_>| {
                if let AuthAction::Read {
                    table_name: "threshold_policy_keys",
                    column_name: "public_key",
                } = context.action
                {
                    contribution_queries += 1;
                    if contribution_queries == SECOND_COSIGNER_QUERY {
                        let result =
                            WalletDb::for_path(&data_file, network, test_clock(), test_rng())
                                .map_err(SqliteClientError::from)
                                .and_then(|mut writer| {
                                    writer.extend_account_threshold_policy(account, &extension)
                                });
                        extended.send(result).unwrap();
                    }
                }
                Authorization::Allow
            }))
            .unwrap();

            let policy_during_extension = st.wallet().get_account_threshold_policy(account).unwrap();
            let extension_result = extension_result.try_recv();
            let policy_after_extension = st.wallet().get_account_threshold_policy(account).unwrap();

            assert_matches!(extension_result, Ok(Ok(())));
            prop_assert_eq!(policy_during_extension, Some(stages.first));
            prop_assert_eq!(policy_after_extension, Some(stages.second));
        }

        #[test]
        fn policy_read_in_a_transaction_returns_the_uncommitted_extension(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let account = try_import_policy(&mut st, &stages.first, prior_block_hash).unwrap();

            let policy = st
                .wallet_mut()
                .db_mut()
                .transactionally::<_, _, SqliteClientError>(|wdb| {
                    wdb.extend_account_threshold_policy(account, &stages.second)?;
                    wdb.get_account_threshold_policy(account)
                })
                .unwrap();

            prop_assert_eq!(policy, Some(stages.second));
        }

        /// The import stores the account, the policy and the receiver of child 0 before it
        /// reaches the receiver of the higher child, which another account stores.
        #[test]
        fn import_that_fails_after_its_first_writes_changes_nothing(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let policy = &stages.second;
            let exp_child = stages.higher_child;
            let conflicting = policy.receiver(exp_child).unwrap();
            let uivk = pq_only_uivk(&st, &[conflicting]);
            try_import_uivk_account(&mut st, uivk).unwrap();
            let exp_accounts = st.wallet().get_account_ids().unwrap();
            let exp_address_rows = pq_address_row_count(&st);

            let result = try_import_policy(&mut st, policy, prior_block_hash);

            assert_matches!(
                result,
                Err(SqliteClientError::PqReceiverConflict(child)) if child == exp_child
            );
            prop_assert_eq!(st.wallet().get_account_ids().unwrap(), exp_accounts);
            prop_assert_eq!(policy_row_count(&st), 0);
            prop_assert_eq!(pq_address_row_count(&st), exp_address_rows);
        }

        /// The extension stores the new contributions and the receiver of the higher child before
        /// it reaches the receiver of the highest child, which another account stores.
        #[test]
        fn extension_that_fails_after_its_first_writes_changes_nothing(
            stages in arb_policy_stages(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = setup();
            let exp_child = stages.highest_child;
            let conflicting = stages.third.receiver(exp_child).unwrap();
            let uivk = pq_only_uivk(&st, &[conflicting]);
            try_import_uivk_account(&mut st, uivk).unwrap();
            let account = try_import_policy(&mut st, &stages.first, prior_block_hash).unwrap();
            let exp_ufvk = exported_viewing_key(&stages.first);
            let exp_policy = Some(stages.first);
            let exp_receivers = stored_receivers(&st, account);
            let exp_policy_rows = policy_row_count(&st);
            let exp_address_rows = pq_address_row_count(&st);

            let result = st.wallet_mut().extend_account_threshold_policy(account, &stages.third);

            assert_matches!(
                result,
                Err(SqliteClientError::PqReceiverConflict(child)) if child == exp_child
            );
            prop_assert_eq!(st.wallet().get_account_threshold_policy(account).unwrap(), exp_policy);
            assert_viewing_keys(&st.wallet().get_account(account).unwrap().unwrap(), &exp_ufvk);
            prop_assert_eq!(stored_receivers(&st, account), exp_receivers);
            prop_assert_eq!(policy_row_count(&st), exp_policy_rows);
            prop_assert_eq!(pq_address_row_count(&st), exp_address_rows);
        }

        #[test]
        fn policy_account_survives_reopening(
            exp_policy in arb_importable_policy(),
            prior_block_hash in arb_block_hash(),
        ) {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::file_backed())
                .build();
            let network = *st.network();
            let birthday = AccountBirthday::from_sapling_activation(&network, prior_block_hash);
            let exp_receivers = defined_receivers(&exp_policy)
                .into_iter()
                .map(|(child, receiver)| (Some(child), TransparentReceiver::from(receiver)))
                .collect::<BTreeMap<_, _>>();
            let account = st
                .wallet_mut()
                .import_account_threshold_policy("policy", &exp_policy, &birthday, None)
                .unwrap()
                .id();
            let data_file = st.wallet().data_file_path();

            let reopened = WalletDb::for_path(data_file, network, test_clock(), test_rng()).unwrap();
            let policy = reopened.get_account_threshold_policy(account).unwrap();
            let receivers = reopened
                .get_transparent_receivers(account, true, true)
                .unwrap()
                .into_iter()
                .map(|(receiver, metadata)| (metadata.pq_key_index(), receiver))
                .collect::<BTreeMap<_, _>>();

            prop_assert_eq!(policy, Some(exp_policy));
            prop_assert_eq!(receivers, exp_receivers);
        }
    }
}
