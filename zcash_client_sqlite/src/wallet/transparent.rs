//! Functions for transparent input support in the wallet.
use core::ops::Range;
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    num::TryFromIntError,
    ops::DerefMut,
    rc::Rc,
    time::{Duration, SystemTime, SystemTimeError},
};

use nonempty::NonEmpty;
use rand::Rng;
use rand_distr::Distribution;
use rusqlite::{Connection, OptionalExtension, Row, ToSql, named_params, types::Value};
use tracing::{debug, warn};

use transparent::{
    address::{Script, TransparentAddress},
    bundle::{OutPoint, TxOut},
};
use zcash_address::unified::{Ivk, Uivk};
use zcash_client_backend::{
    data_api::{
        Account, AccountBalance, Balance, CoinbaseFilter, OutputStatusFilter, TargetValue,
        TransactionDataRequest, TransactionStatusFilter, TransparentBalances,
        scanning::ScanPriority,
        wallet::{ConfirmationsPolicy, TargetHeight, input_selection::LockFilter},
    },
    fees::StandardFeeRule,
    wallet::{Exposure, GapMetadata, TransparentAddressMetadata, WalletTransparentOutput},
};
use zcash_keys::{
    address::Address,
    encoding::AddressCodec,
    keys::{
        AddressGenerationError, UnifiedAddressRequest, UnifiedFullViewingKey,
        UnifiedIncomingViewingKey,
        transparent::{
            IncomingViewingKey, NonHardenedChildIndex, TransparentKeyScope,
            gap_limits::{GapLimits, ReconcileOutcome, generate_address_list},
            zip48::P2shFullViewingKey,
        },
    },
};
use zcash_primitives::transaction::fees::{
    FeeRule,
    transparent::{InputSize, InputView, p2sh_input_serialized_len},
    zip317,
};
use zcash_protocol::{
    TxId,
    consensus::{self, BlockHeight, COINBASE_MATURITY_BLOCKS, NetworkUpgrade},
    value::{ZatBalance, Zatoshis},
};
use zcash_script::script;
use zip32::Scope;

#[cfg(not(feature = "spend-index"))]
use zcash_protocol::consensus::{BranchId, default_tx_expiry_delta};
#[cfg(feature = "transparent-key-import")]
use {
    bip32::{PublicKey, PublicKeyBytes},
    zcash_script::script::Code,
};

use super::{
    KeyScope, account_birthday_internal, chain_tip_height,
    encoding::{
        ReceiverFlags, decode_diversifier_index_be, decode_epoch_seconds,
        encode_diversifier_index_be, epoch_seconds,
    },
    get_account_ids, get_account_internal,
};
use crate::{
    AccountRef, AccountUuid, AddressRef, TxRef, UtxoId,
    error::{SqliteClientError, Zip48AddressError},
    util::Clock,
    wallet::{
        common::tx_unexpired_condition,
        get_account,
        locking::{
            is_locked_at, output_eligible_condition, overridable_owners_rarray, push_lock_params,
        },
        mempool_height,
        scanning::{mark_anchor_priority_window, priority_code, queue_rescan},
    },
};
#[cfg(feature = "transparent-inputs")]
use {
    crate::wallet::locking::locked_tier_expr,
    zcash_address::unified::{Container as _, Encoding as _},
    zcash_keys::keys::{ReceiverRequirement::*, transparent::ExternalIvk},
};

pub(crate) mod ephemeral;
#[cfg(feature = "transparent-inputs")]
pub(crate) mod observations;

pub(crate) fn detect_spending_accounts<'a>(
    conn: &Connection,
    spent: impl Iterator<Item = &'a OutPoint>,
) -> Result<HashSet<AccountUuid>, rusqlite::Error> {
    let mut account_q = conn.prepare_cached(
        "SELECT accounts.uuid
        FROM transparent_received_outputs o
        JOIN accounts ON accounts.id = o.account_id
        JOIN transactions t ON t.id_tx = o.transaction_id
        WHERE t.txid = :prevout_txid
        AND o.output_index = :prevout_idx",
    )?;

    let mut acc = HashSet::new();
    for prevout in spent {
        for account in account_q.query_and_then(
            named_params![
                ":prevout_txid": prevout.hash(),
                ":prevout_idx": prevout.n()
            ],
            |row| row.get(0).map(AccountUuid),
        )? {
            acc.insert(account?);
        }
    }

    Ok(acc)
}

/// Returns the outpoints of the wallet's transparent outputs that are not known to have been
/// spent in a mined transaction, each mapped to the account that received it.
///
/// An output whose only recorded spend is by a transaction that has not been mined is included:
/// such a transaction may yet be replaced or expire, so the wallet must keep watching the
/// outpoint for a spend that does reach the chain.
pub(crate) fn get_unspent_outpoints(
    conn: &Connection,
) -> Result<HashMap<OutPoint, AccountUuid>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT t.txid, tro.output_index, accounts.uuid
         FROM transparent_received_outputs tro
         JOIN transactions t ON t.id_tx = tro.transaction_id
         JOIN accounts ON accounts.id = tro.account_id
         WHERE tro.id NOT IN (
             SELECT tros.transparent_received_output_id
             FROM transparent_received_output_spends tros
             JOIN transactions stx ON stx.id_tx = tros.transaction_id
             WHERE stx.mined_height IS NOT NULL
         )",
    )?;

    let rows = stmt.query_and_then([], |row| {
        let txid: [u8; 32] = row.get("txid")?;
        Ok::<_, SqliteClientError>((
            OutPoint::new(txid, row.get("output_index")?),
            AccountUuid(row.get("uuid")?),
        ))
    })?;

    rows.collect()
}

/// Returns the `NonHardenedChildIndex` corresponding to a diversifier index
/// given as bytes in big-endian order (the reverse of the usual order).
fn address_index_from_diversifier_index_be(
    diversifier_index_be: Option<Vec<u8>>,
) -> Result<Option<NonHardenedChildIndex>, SqliteClientError> {
    decode_diversifier_index_be(diversifier_index_be)?
        .map(|di| {
            NonHardenedChildIndex::try_from(di).map_err(|_| {
                SqliteClientError::CorruptedData(
                    "Unexpected hardened index for transparent address.".to_string(),
                )
            })
        })
        .transpose()
}

/// The derivation of an account's transparent addresses, other than standalone ones, as
/// determined by the transparent item of the account's viewing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddressDerivation {
    /// [BIP 44] P2PKH addresses.
    ///
    /// [BIP 44]: https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki
    Bip44,
    /// [ZIP 48] P2SH multisig addresses, derived from a P2SH viewing key item.
    ///
    /// [ZIP 48]: https://zips.z.cash/zip-0048
    Zip48,
}

impl AddressDerivation {
    /// Returns the derivation of an account from whether its UIVK has a P2SH viewing key item,
    /// as recorded by `accounts.p2sh_ivk_item_cache IS NOT NULL`.
    fn from_p2sh_item_presence(has_p2sh_item: bool) -> Self {
        if has_p2sh_item {
            AddressDerivation::Zip48
        } else {
            AddressDerivation::Bip44
        }
    }

    /// Returns the derivation of the given account.
    fn of_account(conn: &Connection, account_id: AccountRef) -> Result<Self, SqliteClientError> {
        conn.query_row(
            "SELECT p2sh_ivk_item_cache IS NOT NULL FROM accounts WHERE id = :account_id",
            named_params![":account_id": account_id.0],
            |row| row.get(0).map(Self::from_p2sh_item_presence),
        )
        .optional()?
        .ok_or(SqliteClientError::AccountUnknown)
    }

    /// Returns an error if this derivation defines no addresses in `key_scope`.
    fn check_scope(self, key_scope: TransparentKeyScope) -> Result<(), AddressGenerationError> {
        self.zip32_scope(key_scope).map(|_| ())
    }

    /// Returns the ZIP 32 scope corresponding to `key_scope` for a ZIP 48 derivation, or `None`
    /// for a BIP 44 derivation, which is not restricted to ZIP 32 scopes.
    fn zip32_scope(
        self,
        key_scope: TransparentKeyScope,
    ) -> Result<Option<Scope>, AddressGenerationError> {
        match (self, key_scope) {
            (AddressDerivation::Bip44, _) => Ok(None),
            (AddressDerivation::Zip48, TransparentKeyScope::EXTERNAL) => Ok(Some(Scope::External)),
            (AddressDerivation::Zip48, TransparentKeyScope::INTERNAL) => Ok(Some(Scope::Internal)),
            (AddressDerivation::Zip48, _) => Err(
                AddressGenerationError::UnsupportedTransparentKeyScope(key_scope),
            ),
        }
    }

    /// Returns the metadata of the stored address derived at `address_index` in `key_scope`.
    ///
    /// Returns [`SqliteClientError::UnsupportedStoredAddressScope`] if this derivation defines
    /// no addresses in `key_scope`.
    fn metadata(
        self,
        key_scope: TransparentKeyScope,
        address_index: NonHardenedChildIndex,
        exposure: Exposure,
        next_check_time: Option<SystemTime>,
    ) -> Result<TransparentAddressMetadata, SqliteClientError> {
        let scope = self
            .zip32_scope(key_scope)
            .map_err(|_| SqliteClientError::UnsupportedStoredAddressScope(key_scope))?;
        Ok(match scope {
            None => TransparentAddressMetadata::derived(
                key_scope,
                address_index,
                exposure,
                next_check_time,
            ),
            Some(scope) => {
                TransparentAddressMetadata::zip48(scope, address_index, exposure, next_check_time)
            }
        })
    }
}

/// Returns whether the wallet derives and stores the transparent addresses of `account_uivk`
/// for the account `account_id`.
///
/// The wallet stores each transparent address once. When two accounts carry the same P2SH
/// viewing key item, only the account that holds the item's cache entry, the one added first,
/// derives its addresses.
fn derives_addresses(
    conn: &Connection,
    account_id: AccountRef,
    account_uivk: &UnifiedIncomingViewingKey,
) -> Result<bool, SqliteClientError> {
    Ok(account_uivk.p2sh().is_none()
        || AddressDerivation::of_account(conn, account_id)? == AddressDerivation::Zip48)
}

pub(crate) fn get_transparent_receivers<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    gap_limits: &GapLimits,
    account_uuid: AccountUuid,
    scopes: &[KeyScope],
    exposure_depth: Option<u32>,
    exclude_used: bool,
) -> Result<HashMap<TransparentAddress, TransparentAddressMetadata>, SqliteClientError> {
    let mut ret: HashMap<TransparentAddress, TransparentAddressMetadata> = HashMap::new();

    let min_exposure_height = exposure_depth
        .map(|d| {
            Ok::<_, SqliteClientError>(
                mempool_height(conn)?
                    .ok_or(SqliteClientError::ChainHeightUnknown)?
                    .saturating_sub(d),
            )
        })
        .transpose()?;

    let account_id = get_account(conn, params, account_uuid)?
        .ok_or(SqliteClientError::AccountUnknown)?
        .id;

    // A map from key scope to gap limit size for that scope and start index of the existing gap
    let gap_limit_starts = scopes
        .iter()
        .filter_map(|key_scope| {
            key_scope.as_transparent().and_then(|t_key_scope| {
                gap_limits.limit_for(t_key_scope).and_then(|limit| {
                    find_gap_start(conn, account_id, t_key_scope, limit)
                        .transpose()
                        .map(|res| res.map(|child_idx| (t_key_scope, (limit, child_idx))))
                })
            })
        })
        .collect::<Result<HashMap<TransparentKeyScope, (u32, NonHardenedChildIndex)>, SqliteClientError>>()?;

    // Get all addresses with the provided scopes.
    let mut addr_query = conn.prepare(
        "SELECT
            cached_transparent_receiver_address,
            key_scope,
            transparent_child_index,
            imported_transparent_receiver_pubkey,
            exposed_at_height,
            transparent_receiver_next_check_time,
            imported_transparent_receiver_script,
            accounts.p2sh_ivk_item_cache IS NOT NULL AS has_p2sh_item
         FROM addresses
         JOIN accounts ON accounts.id = addresses.account_id
         WHERE addresses.account_id = :account_id
         AND cached_transparent_receiver_address IS NOT NULL
         AND key_scope IN rarray(:scopes_ptr)
         AND (
             :min_exposure_height IS NULL
             OR exposed_at_height >= :min_exposure_height
         )
         AND (
             NOT(:exclude_used)
             -- if we're only retrieving unused addresses, do not return those for which we have
             -- observed an output.
             OR NOT EXISTS(
                 SELECT 1 FROM transparent_received_outputs tro
                 WHERE tro.address_id = addresses.id
             )
         )",
    )?;

    let scope_values: Vec<Value> = scopes.iter().map(|s| Value::Integer(s.encode())).collect();
    let scopes_ptr = Rc::new(scope_values);
    let mut rows = addr_query.query(named_params![
        ":account_id": account_id.0,
        ":scopes_ptr": &scopes_ptr,
        ":min_exposure_height": min_exposure_height.map(u32::from),
        ":exclude_used": exclude_used
    ])?;

    while let Some(row) = rows.next()? {
        let addr_str: String = row.get(0)?;
        let key_scope = KeyScope::decode(row.get(1)?)?;

        let taddr = Address::decode(params, &addr_str)
            .ok_or_else(|| {
                SqliteClientError::CorruptedData("Not a valid Zcash recipient address".to_owned())
            })?
            .to_transparent_address();

        let address_index_opt = row
            .get::<_, Option<u32>>("transparent_child_index")?
            .map(|address_index| {
                NonHardenedChildIndex::from_index(address_index).ok_or(
                    SqliteClientError::CorruptedData(format!(
                        "{address_index} is not a valid transparent child index"
                    )),
                )
            })
            .transpose()?;

        let exposure =
            row.get::<_, Option<u32>>("exposed_at_height")?
                .map_or(Exposure::Unknown, |h| Exposure::Exposed {
                    at_height: BlockHeight::from(h),
                    gap_metadata: key_scope
                        .as_transparent()
                        .and_then(|t_key_scope| {
                            gap_limit_starts.get(&t_key_scope).zip(address_index_opt)
                        })
                        .map_or(
                            GapMetadata::DerivationUnknown,
                            |((gap_limit, start), idx)| {
                                if let Some(gap_position) = idx.index().checked_sub(start.index()) {
                                    GapMetadata::InGap {
                                        gap_position,
                                        gap_limit: *gap_limit,
                                    }
                                } else {
                                    GapMetadata::GapRecoverable {
                                        gap_limit: *gap_limit,
                                    }
                                }
                            },
                        ),
                });

        let next_check_time = row
            .get::<_, Option<i64>>("transparent_receiver_next_check_time")?
            .map(decode_epoch_seconds)
            .transpose()?;

        let derivation = AddressDerivation::from_p2sh_item_presence(row.get("has_p2sh_item")?);

        #[cfg(feature = "transparent-key-import")]
        let imported_transparent_receiver_script_bytes: Option<Vec<u8>> =
            row.get("imported_transparent_receiver_script")?;

        if let Some(taddr) = taddr {
            let p2pkh_metadata = || -> Result<TransparentAddressMetadata, SqliteClientError> {
                match key_scope {
                    #[cfg(feature = "transparent-key-import")]
                    KeyScope::Foreign => match row.get::<_, Option<Vec<u8>>>(3)? {
                        // A Foreign row with neither imported-material column set is an
                        // address imported without key material.
                        None => Ok(TransparentAddressMetadata::standalone_address(
                            exposure,
                            next_check_time,
                        )),
                        Some(b) => {
                            let pubkey_bytes = <[u8; 33]>::try_from(&b[..]).map_err(|_| {
                                SqliteClientError::CorruptedData(format!(
                                    "Invalid public key byte length; must be 33 bytes, got {}.",
                                    b.len()
                                ))
                            })?;
                            let pubkey = PublicKey::from_bytes(pubkey_bytes).map_err(|e| {
                                SqliteClientError::CorruptedData(format!("Invalid public key: {e}"))
                            })?;
                            Ok(TransparentAddressMetadata::standalone_p2pkh(
                                pubkey,
                                exposure,
                                next_check_time,
                            ))
                        }
                    },
                    derived => {
                        let (scope, address_index) = derived
                            .as_transparent()
                            .zip(address_index_opt)
                            .ok_or_else(|| {
                                SqliteClientError::CorruptedData(
                                    "Derived addresses must have derivation metadata present."
                                        .to_owned(),
                                )
                            })?;

                        derivation.metadata(scope, address_index, exposure, next_check_time)
                    }
                }
            };

            #[cfg(feature = "transparent-key-import")]
            let p2sh_metadata =
                |rs_bytes: &Vec<u8>| -> Result<TransparentAddressMetadata, SqliteClientError> {
                    let imported_transparent_receiver_script =
                        script::Redeem::parse(&Code(rs_bytes.clone())).map_err(|e| {
                            SqliteClientError::CorruptedData(format!(
                                "Invalid redeem script: {e:?}"
                            ))
                        })?;

                    if matches!(key_scope, KeyScope::Foreign) {
                        // Standalone P2SH import
                        Ok(TransparentAddressMetadata::standalone_script(
                            imported_transparent_receiver_script,
                            exposure,
                            next_check_time,
                        ))
                    } else {
                        Err(SqliteClientError::CorruptedData(
                            "non-foreign-scoped address is not supported.".to_owned(),
                        ))
                    }
                };

            #[cfg(feature = "transparent-key-import")]
            let metadata = if let Some(ref rs_bytes) = imported_transparent_receiver_script_bytes {
                p2sh_metadata(rs_bytes)?
            } else {
                p2pkh_metadata()?
            };

            #[cfg(not(feature = "transparent-key-import"))]
            let metadata = p2pkh_metadata()?;

            #[cfg(not(feature = "transparent-key-import"))]
            {
                if matches!(key_scope, KeyScope::Foreign) {
                    // Foreign-scoped addresses (standalone imports) require
                    // transparent-key-import. Skip gracefully for DB compatibility.
                    warn!(
                        "Skipping foreign-scoped address {}: \
                         transparent-key-import feature is not enabled",
                        taddr.encode(params),
                    );
                    continue;
                }
            }

            ret.insert(taddr, metadata);
        }
    }

    Ok(ret)
}

pub(crate) fn uivk_legacy_transparent_address<P: consensus::Parameters>(
    params: &P,
    uivk_str: &str,
) -> Result<Option<(TransparentAddress, NonHardenedChildIndex)>, SqliteClientError> {
    let (network, _revision, uivk) = Uivk::decode(uivk_str)
        .map_err(|e| SqliteClientError::CorruptedData(format!("Unable to parse UIVK: {e}")))?;

    if params.network_type() != network {
        let network_name = |n| match n {
            consensus::NetworkType::Main => "mainnet",
            consensus::NetworkType::Test => "testnet",
            consensus::NetworkType::Regtest => "regtest",
        };
        return Err(SqliteClientError::CorruptedData(format!(
            "Network type mismatch: account UIVK is for {} but a {} address was requested.",
            network_name(network),
            network_name(params.network_type())
        )));
    }

    // Derive the default transparent address (if it wasn't already part of a derived UA).
    for item in uivk.items() {
        if let Ivk::P2pkh(tivk_bytes) = item {
            let tivk = ExternalIvk::deserialize(&tivk_bytes)?;
            return Ok(Some(tivk.default_address()));
        }
    }

    Ok(None)
}

pub(crate) fn get_legacy_transparent_address<P: consensus::Parameters>(
    params: &P,
    conn: &rusqlite::Connection,
    account_uuid: AccountUuid,
) -> Result<Option<(TransparentAddress, NonHardenedChildIndex)>, SqliteClientError> {
    // Get the UIVK for the account.
    let uivk_str: Option<String> = conn
        .query_row(
            "SELECT uivk FROM accounts WHERE uuid = :account_uuid",
            named_params![":account_uuid": account_uuid.0],
            |row| row.get(0),
        )
        .optional()?;

    if let Some(uivk_str) = uivk_str {
        return uivk_legacy_transparent_address(params, &uivk_str);
    }

    Ok(None)
}

/// Returns the transparent address index at the start of the first gap of at least `gap_limit`
/// indices in the given account, considering only addresses derived for the specified key scope.
///
/// Returns `Ok(None)` if the gap would start at an index greater than the maximum valid
/// non-hardened transparent child index.
pub(crate) fn find_gap_start(
    conn: &rusqlite::Connection,
    account_id: AccountRef,
    key_scope: TransparentKeyScope,
    gap_limit: u32,
) -> Result<Option<NonHardenedChildIndex>, SqliteClientError> {
    match conn
        .query_row(
            r#"
            WITH offsets AS (
                SELECT
                    a.transparent_child_index,
                    LEAD(a.transparent_child_index)
                        OVER (ORDER BY a.transparent_child_index)
                        AS next_child_index
                FROM v_address_first_use a
                WHERE a.account_id = :account_id
                AND a.key_scope = :key_scope
                AND a.transparent_child_index IS NOT NULL
                AND a.first_use_height IS NOT NULL
            )
            SELECT
                transparent_child_index + 1,
                -- both next_child_index and transparent_child_index are used indices,
                -- so the gap between them is one less than their difference
                next_child_index - transparent_child_index - 1 AS gap_len
            FROM offsets
            -- if gap_len is at least the gap limit, then we have found a gap.
            -- if next_child_index is NULL, then we have reached the end of
            -- the allocated indices (the remainder of the index space is a gap).
            WHERE gap_len >= :gap_limit OR next_child_index IS NULL
            ORDER BY transparent_child_index
            LIMIT 1
            "#,
            named_params![
                ":account_id": account_id.0,
                ":key_scope": KeyScope::try_from(key_scope)?.encode(),
                ":gap_limit": gap_limit
            ],
            |row| row.get::<_, u32>(0),
        )
        .optional()?
    {
        Some(i) => Ok(NonHardenedChildIndex::from_index(i)),
        None => Ok(Some(NonHardenedChildIndex::ZERO)),
    }
}

pub(crate) fn decode_transparent_child_index(
    value: i64,
) -> Result<NonHardenedChildIndex, SqliteClientError> {
    u32::try_from(value)
        .ok()
        .and_then(NonHardenedChildIndex::from_index)
        .ok_or_else(|| {
            SqliteClientError::CorruptedData(format!("Illegal transparent child index {value}"))
        })
}

/// Returns the current gap start, along with a vector with at most the next `n` previously
/// unreserved transparent addresses for the given account. These addresses must have been
/// previously generated using [`generate_gap_addresses`].
///
/// WARNING: the addresses returned by this method have not been marked as exposed; it is the
/// responsibility of the caller to correctly update the `exposed_at_height` value for each
/// returned address before such an address is exposed to a user.
///
/// # Errors
///
/// * `SqliteClientError::AccountUnknown`, if there is no account with the given id.
/// * `SqliteClientError::AddressGeneration(AddressGenerationError::DiversifierSpaceExhausted)`,
///   if the limit on transparent address indices has been reached.
#[allow(clippy::type_complexity)]
pub(crate) fn select_addrs_to_reserve<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_id: AccountRef,
    key_scope: TransparentKeyScope,
    gap_limit: u32,
    n: usize,
) -> Result<
    (
        NonHardenedChildIndex,
        Vec<(AddressRef, TransparentAddress, TransparentAddressMetadata)>,
    ),
    SqliteClientError,
> {
    let derivation = AddressDerivation::of_account(conn, account_id)?;
    derivation.check_scope(key_scope)?;

    let gap_start = find_gap_start(conn, account_id, key_scope, gap_limit)?.ok_or(
        SqliteClientError::AddressGeneration(AddressGenerationError::DiversifierSpaceExhausted),
    )?;

    let mut stmt_addrs_to_reserve = conn.prepare(
        "SELECT id, transparent_child_index, cached_transparent_receiver_address
         FROM addresses
         WHERE account_id = :account_id
         AND key_scope = :key_scope
         AND transparent_child_index >= :gap_start
         AND transparent_child_index < :gap_end
         AND exposed_at_height IS NULL
         ORDER BY transparent_child_index
         LIMIT :n",
    )?;

    let addresses_to_reserve = stmt_addrs_to_reserve
        .query_and_then(
            named_params! {
                ":account_id": account_id.0,
                ":key_scope": KeyScope::try_from(key_scope)?.encode(),
                ":gap_start": gap_start.index(),
                // NOTE: this approach means that the address at index 2^31 - 1 will never be
                // allocated. I think that's fine.
                ":gap_end": gap_start.saturating_add(gap_limit).index(),
                ":n": n
            },
            |row| {
                let address_id = row.get("id").map(AddressRef)?;
                let transparent_child_index = row
                    .get::<_, Option<i64>>("transparent_child_index")?
                    .map(decode_transparent_child_index)
                    .transpose()?;
                let address = row
                    .get::<_, Option<String>>("cached_transparent_receiver_address")?
                    .map(|addr_str| TransparentAddress::decode(params, &addr_str))
                    .transpose()?;

                transparent_child_index
                    .zip(address)
                    .map(|(i, a)| {
                        Ok::<_, SqliteClientError>((
                            address_id,
                            a,
                            derivation.metadata(key_scope, i, Exposure::Unknown, None)?,
                        ))
                    })
                    .transpose()
            },
        )?
        .filter_map(|r| r.transpose())
        .collect::<Result<Vec<_>, _>>()?;

    Ok((gap_start, addresses_to_reserve))
}

/// The internal-scope addresses of an account that [`recognize_internal_addresses`] finds.
#[cfg(feature = "zip-48")]
pub(crate) struct RecognizedInternalAddresses {
    /// For each address in order, its address index if it was recognized.
    indices: Vec<Option<NonHardenedChildIndex>>,
    /// The derived addresses that the wallet does not track, up to the last one recognized.
    untracked: Vec<(Address, TransparentAddress, NonHardenedChildIndex)>,
}

#[cfg(feature = "zip-48")]
impl RecognizedInternalAddresses {
    /// Returns, for each address in order, its address index if it was recognized.
    pub(crate) fn into_indices(self) -> Vec<Option<NonHardenedChildIndex>> {
        self.indices
    }
}

/// Recognizes each of `addresses` as an internal-scope address of the given account, without
/// writing to the wallet.
///
/// An address is recognized if the wallet tracks it, or if the account derives it within the
/// internal gap limit of `gap_limits` after the last internal address that the wallet tracks.
/// An address further away is not recognized. Returns, for each address in order, its address
/// index if it was recognized, and the untracked addresses up to the last one recognized.
///
/// # Errors
///
/// * [`SqliteClientError::MultipleChangeAddresses`], if more than one of `addresses` is
///   recognized.
/// * [`SqliteClientError::AccountUnknown`], if there is no account with the given id.
#[cfg(feature = "zip-48")]
pub(crate) fn recognize_internal_addresses<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    gap_limits: &GapLimits,
    account_id: AccountRef,
    addresses: &[TransparentAddress],
) -> Result<RecognizedInternalAddresses, SqliteClientError> {
    let key_scope = TransparentKeyScope::INTERNAL;
    let encoded_scope = KeyScope::try_from(key_scope)?.encode();

    let encoded_addresses = addresses
        .iter()
        .map(|address| address.encode(params))
        .collect::<Vec<_>>();
    let mut stmt_tracked = conn.prepare_cached(
        "SELECT cached_transparent_receiver_address, transparent_child_index
         FROM addresses
         WHERE account_id = :account_id
         AND key_scope = :key_scope
         AND cached_transparent_receiver_address IN rarray(:addresses)",
    )?;
    let addresses_ptr = Rc::new(
        encoded_addresses
            .iter()
            .cloned()
            .map(Value::Text)
            .collect::<Vec<_>>(),
    );
    let tracked = stmt_tracked
        .query_and_then(
            named_params![
                ":account_id": account_id.0,
                ":key_scope": encoded_scope,
                ":addresses": &addresses_ptr,
            ],
            |row| {
                Ok::<_, SqliteClientError>((
                    row.get::<_, String>(0)?,
                    decode_transparent_child_index(row.get(1)?)?,
                ))
            },
        )?
        .collect::<Result<HashMap<_, _>, _>>()?;
    let mut indices = encoded_addresses
        .iter()
        .map(|address| tracked.get(address).copied())
        .collect::<Vec<_>>();

    // The untracked addresses are looked up among the internal addresses that the account
    // derives within the gap limit after the ones that the wallet tracks.
    let mut untracked = vec![];
    if indices.contains(&None) {
        let account = get_account_internal(conn, params, account_id)?
            .ok_or(SqliteClientError::AccountUnknown)?;
        if derives_addresses(conn, account_id, &account.uivk())? {
            let last_tracked = conn
                .query_row(
                    "SELECT MAX(transparent_child_index)
                     FROM addresses
                     WHERE account_id = :account_id AND key_scope = :key_scope",
                    named_params![":account_id": account_id.0, ":key_scope": encoded_scope],
                    |row| row.get::<_, Option<i64>>(0),
                )?
                .map(decode_transparent_child_index)
                .transpose()?;
            let next_index = match last_tracked {
                None => NonHardenedChildIndex::ZERO,
                Some(index) => index.next().ok_or(SqliteClientError::AddressGeneration(
                    AddressGenerationError::DiversifierSpaceExhausted,
                ))?,
            };
            let derived = generate_address_list(
                &account.uivk(),
                account.ufvk(),
                key_scope,
                UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
                next_index..next_index.saturating_add(gap_limits.internal()),
                false,
            )?;
            // The untracked addresses up to the last one recognized are to be tracked.
            let mut store_through = None;
            for (address, index) in addresses.iter().zip(indices.iter_mut()) {
                if index.is_none()
                    && let Some((position, (_, _, derived_index))) = derived
                        .iter()
                        .enumerate()
                        .find(|(_, (_, a, _))| a == address)
                {
                    *index = Some(*derived_index);
                    store_through = store_through.max(Some(position));
                }
            }
            if let Some(position) = store_through {
                untracked = derived.into_iter().take(position + 1).collect();
            }
        }
    }

    if indices.iter().flatten().count() > 1 {
        return Err(SqliteClientError::MultipleChangeAddresses);
    }

    Ok(RecognizedInternalAddresses { indices, untracked })
}

/// Recognizes each of `addresses` as an internal-scope address of the given account, and marks
/// the recognized address as exposed at the current chain tip height.
///
/// An address is recognized if the wallet tracks it, or if the account derives it within the
/// internal gap limit of `gap_limits` after the last internal address that the wallet tracks.
/// In the second case the wallet starts to track it and the addresses before it, and checks
/// them against the observed transaction involvement as [`generate_gap_addresses`] does. An
/// address further away is not recognized. Returns, for each address in order, its address
/// index if it was recognized.
///
/// # Errors
///
/// * [`SqliteClientError::MultipleChangeAddresses`], before any write, if more than one of
///   `addresses` is recognized.
/// * [`SqliteClientError::ChainHeightUnknown`], if the chain tip height is not known.
/// * [`SqliteClientError::AccountUnknown`], if there is no account with the given id.
#[cfg(feature = "zip-48")]
pub(crate) fn expose_internal_addresses<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account_id: AccountRef,
    addresses: &[TransparentAddress],
) -> Result<Vec<Option<NonHardenedChildIndex>>, SqliteClientError> {
    let key_scope = TransparentKeyScope::INTERNAL;
    let encoded_scope = KeyScope::try_from(key_scope)?.encode();
    let chain_tip = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    let RecognizedInternalAddresses { indices, untracked } =
        recognize_internal_addresses(conn, params, gap_limits, account_id, addresses)?;

    if !untracked.is_empty() {
        store_address_range(conn, params, account_id, key_scope, untracked.clone())?;
        // An address newly tracked here may have been used in a transaction that the wallet
        // observed before; if so, the gap of the account moves and is filled again.
        if let ReconcileOutcome::AddressesUsed(_) =
            observations::reconcile_address_range(conn, params, gap_limits, &untracked)?
        {
            generate_gap_addresses(
                conn,
                params,
                gap_limits,
                account_id,
                key_scope,
                UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
                false,
            )?;
        }
    }

    let exposed_ptr = Rc::new(
        indices
            .iter()
            .flatten()
            .map(|index| Value::Integer(i64::from(index.index())))
            .collect::<Vec<_>>(),
    );
    conn.execute(
        "UPDATE addresses
         SET exposed_at_height = MIN(IFNULL(exposed_at_height, :height), :height)
         WHERE account_id = :account_id
         AND key_scope = :key_scope
         AND transparent_child_index IN rarray(:indices)",
        named_params![
            ":height": u32::from(chain_tip),
            ":account_id": account_id.0,
            ":key_scope": encoded_scope,
            ":indices": &exposed_ptr,
        ],
    )?;

    Ok(indices)
}

/// Returns a vector with the next `n` previously unreserved transparent addresses for the given
/// account, having marked each address as having been exposed at the current chain-tip height.
/// These addresses must have been previously generated using [`generate_gap_addresses`].
///
/// # Errors
///
/// * [`SqliteClientError::AccountUnknown`], if there is no account with the given id.
/// * [`SqliteClientError::ReachedGapLimit`], if it is not possible to reserve `n` addresses
///   within the gap limit after the last address in this account that is known to have an
///   output in a mined transaction.
/// * [`SqliteClientError::AddressGeneration(AddressGenerationError::DiversifierSpaceExhausted)`]
///   if the limit on transparent address indices has been reached.
///
/// [`SqliteClientError::AddressGeneration(AddressGenerationError::DiversifierSpaceExhausted)`]:
/// SqliteClientError::AddressGeneration
pub(crate) fn reserve_next_n_addresses<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_id: AccountRef,
    key_scope: TransparentKeyScope,
    gap_limit: u32,
    n: usize,
) -> Result<Vec<(AddressRef, TransparentAddress, TransparentAddressMetadata)>, SqliteClientError> {
    if n == 0 {
        return Ok(vec![]);
    }

    let (gap_start, addresses_to_reserve) =
        select_addrs_to_reserve(conn, params, account_id, key_scope, gap_limit, n)?;

    let gap_end = gap_start.index() + gap_limit;
    if addresses_to_reserve.len() < n {
        return Err(SqliteClientError::ReachedGapLimit(
            <Option<TransparentKeyScope>>::from(key_scope)
                .expect("reservation relies on key derivation"),
            gap_end,
        ));
    }

    let current_chain_tip = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;

    let reserve_id_values: Vec<Value> = addresses_to_reserve
        .iter()
        .map(|(id, _, _)| Value::Integer(id.0))
        .collect();
    let reserved_ptr = Rc::new(reserve_id_values);
    conn.execute(
        "UPDATE addresses
         SET exposed_at_height = :chain_tip_height
         WHERE id IN rarray(:reserved_ptr)",
        named_params! {
            ":chain_tip_height": u32::from(current_chain_tip),
            ":reserved_ptr": &reserved_ptr
        },
    )?;

    Ok(addresses_to_reserve
        .into_iter()
        .map(|(id, addr, meta)| {
            let address_index = meta
                .address_index()
                .expect("gap addresses are always produced by derivation");
            (
                id,
                addr,
                meta.with_exposure_at(
                    current_chain_tip,
                    GapMetadata::InGap {
                        gap_position: address_index.index().saturating_sub(gap_start.index()),
                        gap_limit,
                    },
                ),
            )
        })
        .collect())
}

/// Generates addresses to fill the specified non-hardened child index range.
///
/// The provided [`UnifiedAddressRequest`] is used to pre-generate unified addresses that correspond
/// to each transparent address index in question; such unified addresses need not internally
/// contain a transparent receiver, and may be overwritten when these addresses are exposed via the
/// [`WalletWrite::get_next_available_address`] or [`WalletWrite::get_address_for_index`] methods.
/// If no request is provided, each address so generated will contain a receiver for each possible
/// pool: i.e., a recevier for each data item in the account's UFVK or UIVK where the transparent
/// child index is valid.
///
/// [`WalletWrite::get_next_available_address`]: zcash_client_backend::data_api::WalletWrite::get_next_available_address
/// [`WalletWrite::get_address_for_index`]: zcash_client_backend::data_api::WalletWrite::get_address_for_index
pub(crate) fn generate_address_range<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_id: AccountRef,
    key_scope: TransparentKeyScope,
    request: UnifiedAddressRequest,
    range_to_store: Range<NonHardenedChildIndex>,
    require_key: bool,
) -> Result<(), SqliteClientError> {
    let account = get_account_internal(conn, params, account_id)?
        .ok_or_else(|| SqliteClientError::AccountUnknown)?;
    generate_address_range_internal(
        conn,
        params,
        account_id,
        &account.uivk(),
        account.ufvk(),
        key_scope,
        request,
        range_to_store,
        require_key,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn generate_address_range_internal<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_id: AccountRef,
    account_uivk: &UnifiedIncomingViewingKey,
    account_ufvk: Option<&UnifiedFullViewingKey>,
    key_scope: TransparentKeyScope,
    request: UnifiedAddressRequest,
    range_to_store: Range<NonHardenedChildIndex>,
    require_key: bool,
) -> Result<(), SqliteClientError> {
    if !derives_addresses(conn, account_id, account_uivk)? {
        return Ok(());
    }
    let address_list = generate_address_list(
        account_uivk,
        account_ufvk,
        key_scope,
        request,
        range_to_store,
        require_key,
    )?;
    store_address_range(conn, params, account_id, key_scope, address_list)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn store_address_range<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_id: AccountRef,
    key_scope: TransparentKeyScope,
    address_list: Vec<(Address, TransparentAddress, NonHardenedChildIndex)>,
) -> Result<(), SqliteClientError> {
    // If the address being derived was previously imported as a standalone (`Foreign`)
    // receiver, upgrade that row in place to its derived form rather than inserting a second row
    // for the same transparent receiver (which the UNIQUE index on
    // `cached_transparent_receiver_address` forbids). The row `id` is preserved, so any UTXOs,
    // exposure, and spend-search state already attached to the imported receiver carry over and
    // become spendable (except that an unused internal or ephemeral receiver's import-time
    // exposure is released; see below).
    //
    // The import may have been made under a *different* account: deriving the address is itself
    // proof that the deriving account owns it, so in that case the row's account attribution
    // (and that of any outputs received at the address) moves to the deriving account. The
    // receiver-uniqueness index guarantees at most one row per receiver, and the deriving
    // account cannot already hold a row at this (key scope, child index) — such a row would be
    // this same receiver — so retargeting the row cannot violate the address-tuple constraint.
    //
    // The lookup below reads only columns present at every schema version at which
    // `store_address_range` runs, so it is safe when this function is called from a migration.
    // The upgrade `UPDATE` clears the `imported_transparent_receiver_*` columns, so it is only
    // ever prepared and executed when a `Foreign` row exists — which cannot occur before those
    // columns have been added.
    let mut stmt_lookup_foreign = conn.prepare_cached(
        "SELECT id, account_id FROM addresses
         WHERE cached_transparent_receiver_address = :transparent_address
           AND key_scope = :foreign_scope",
    )?;

    // exposed_at_height is initially NULL
    let mut stmt_insert_address = conn.prepare_cached(
        "INSERT INTO addresses (
            account_id, diversifier_index_be, key_scope, address,
            transparent_child_index, cached_transparent_receiver_address,
            receiver_flags
         )
         VALUES (
            :account_id, :diversifier_index_be, :key_scope, :address,
            :transparent_child_index, :transparent_address,
            :receiver_flags
         )
         ON CONFLICT (account_id, diversifier_index_be, key_scope) DO NOTHING",
    )?;

    for (address, transparent_address, transparent_child_index) in address_list {
        let zcash_address = address.to_zcash_address(params);
        let receiver_flags: ReceiverFlags = zcash_address
            .clone()
            .convert::<ReceiverFlags>()
            .expect("address is valid");

        let derived_scope = KeyScope::try_from(key_scope)?.encode();
        let diversifier_index_be = encode_diversifier_index_be(transparent_child_index.into());
        let transparent_address_enc = transparent_address.encode(params);
        let address_enc = zcash_address.encode();
        let child_index = transparent_child_index.index();
        let flags = receiver_flags.bits();

        let foreign_row: Option<(i64, i64)> = stmt_lookup_foreign
            .query_row(
                named_params![
                    ":transparent_address": transparent_address_enc,
                    ":foreign_scope": KeyScope::Foreign.encode(),
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if let Some((foreign_id, foreign_account)) = foreign_row {
            // An exposure recorded against the standalone import was asserted by whoever
            // imported it, without knowing that the receiver is one of this account's internal
            // (change) or ephemeral addresses. For those scopes, an exposure of a derived row
            // means that this wallet reserved the address for a transaction it built; it is what
            // excludes the row from further reservation, and an exposed row that never receives
            // an output occupies its gap window permanently. A receiver that has never received
            // an output has not appeared as change (or as a ZIP 320 ephemeral output) in any
            // transaction this wallet has observed, so its import-time exposure is released and
            // the row becomes reservable like any other derived address in the window. A
            // receiver that has received an output keeps its exposure. External receivers always
            // keep it, because an external address may have been given to a payer who has not
            // yet paid it.
            let release_import_exposure = matches!(
                key_scope,
                TransparentKeyScope::INTERNAL | TransparentKeyScope::EPHEMERAL
            );
            conn.execute(
                "UPDATE addresses
                 SET account_id = :account_id,
                     key_scope = :key_scope,
                     diversifier_index_be = :diversifier_index_be,
                     address = :address,
                     transparent_child_index = :transparent_child_index,
                     receiver_flags = :receiver_flags,
                     imported_transparent_receiver_pubkey = NULL,
                     imported_transparent_receiver_script = NULL,
                     exposed_at_height = CASE
                         WHEN :release_import_exposure AND NOT EXISTS (
                             SELECT 1 FROM transparent_received_outputs tro
                             WHERE tro.address_id = :id
                         )
                         THEN NULL
                         ELSE exposed_at_height
                     END
                 WHERE id = :id",
                named_params![
                    ":account_id": account_id.0,
                    ":key_scope": derived_scope,
                    ":diversifier_index_be": diversifier_index_be,
                    ":address": address_enc,
                    ":transparent_child_index": child_index,
                    ":receiver_flags": flags,
                    ":release_import_exposure": release_import_exposure,
                    ":id": foreign_id,
                ],
            )?;

            // If the import was recorded under a different account, the outputs received at
            // the address follow the (derivation-proven) attribution to this account.
            //
            // Only the transparent update can match today: a `Foreign` row is a transparent-only
            // import, so no shielded note can be attached to it. A shielded note's `address_id`
            // is only ever produced by `upsert_address`, which always writes the external key
            // scope and a non-null diversifier index, whereas the `addresses` check constraint
            // requires a `Foreign` row to have a null diversifier index; and no code path demotes
            // an existing row to the `Foreign` scope. The shielded pools are nonetheless updated
            // here so that this reattribution stays complete if that invariant is ever relaxed:
            // mis-attributing a shielded note to the wrong account is silent and permanent,
            // whereas these statements cost nothing on a path that only runs when an import is
            // upgraded across accounts.
            if foreign_account != account_id.0 {
                for table in [
                    "transparent_received_outputs",
                    "sapling_received_notes",
                    "orchard_received_notes",
                    "ironwood_received_notes",
                ] {
                    conn.execute(
                        &format!(
                            "UPDATE {table} SET account_id = :account_id
                             WHERE address_id = :address_id"
                        ),
                        named_params![
                            ":account_id": account_id.0,
                            ":address_id": foreign_id,
                        ],
                    )?;
                }
            }
        } else {
            stmt_insert_address.execute(named_params![
                ":account_id": account_id.0,
                ":diversifier_index_be": diversifier_index_be,
                ":key_scope": derived_scope,
                ":address": address_enc,
                ":transparent_child_index": child_index,
                ":transparent_address": transparent_address_enc,
                ":receiver_flags": flags,
            ])?;
        }
    }
    Ok(())
}

/// Extend the range of preallocated addresses in an account to ensure that a full `gap_limit` of
/// transparent addresses is available from the first gap in existing indices of addresses at which
/// a received transaction has been observed on the chain, for each key scope.
///
/// The provided [`UnifiedAddressRequest`] is used to pre-generate unified addresses that correspond
/// to the transparent address index in question; such unified addresses need not internally
/// contain a transparent receiver, and may be overwritten when these addresses are exposed via the
/// [`WalletWrite::get_next_available_address`] or [`WalletWrite::get_address_for_index`] methods.
/// If no request is provided, each address so generated will contain a receiver for each possible
/// pool: i.e., a recevier for each data item in the account's UFVK or UIVK where the transparent
/// child index is valid.
///
/// Each window of addresses is checked against previously observed transaction involvement, and a
/// window in which that check finds an address used moves the gap, so a further window is derived
/// and checked in turn. This mirrors [`generate_gap_addresses`], which imposes the same obligation
/// on every storage backend; the gap start is read afresh each round and must strictly increase
/// for the next round to run, so the number of rounds is bounded by the finite non-hardened child
/// index space.
///
/// [`WalletWrite::get_next_available_address`]: zcash_client_backend::data_api::WalletWrite::get_next_available_address
/// [`WalletWrite::get_address_for_index`]: zcash_client_backend::data_api::WalletWrite::get_address_for_index
/// [`generate_gap_addresses`]: zcash_keys::keys::transparent::gap_limits::generate_gap_addresses
pub(crate) fn generate_gap_addresses<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account_id: AccountRef,
    key_scope: TransparentKeyScope,
    request: UnifiedAddressRequest,
    require_key: bool,
) -> Result<(), SqliteClientError> {
    let gap_limit = gap_limits.limit_for(key_scope).ok_or(
        AddressGenerationError::UnsupportedTransparentKeyScope(key_scope),
    )?;

    let account =
        get_account_internal(conn, params, account_id)?.ok_or(SqliteClientError::AccountUnknown)?;
    if !derives_addresses(conn, account_id, &account.uivk())? {
        return Ok(());
    }

    let mut highest_used: Option<NonHardenedChildIndex> = None;
    while let Some(gap_start) = find_gap_start(conn, account_id, key_scope, gap_limit)? {
        // Reconciliation reported an address used at or beyond this gap start, so the stored
        // addresses disagree with it. Deriving a window that overlaps the previous one could
        // repeat forever, so stop here; that window has already been stored and checked.
        if highest_used.is_some_and(|used| gap_start <= used) {
            break;
        }

        let address_list = generate_address_list(
            &account.uivk(),
            account.ufvk(),
            key_scope,
            request,
            gap_start..gap_start.saturating_add(gap_limit),
            require_key,
        )?;
        store_address_range(conn, params, account_id, key_scope, address_list.clone())?;

        match observations::reconcile_address_range(conn, params, gap_limits, &address_list)? {
            ReconcileOutcome::AddressesUsed(highest) => highest_used = Some(highest),
            // Storing the window upgrades standalone imports in place, and an upgraded import
            // that already has outputs moves the gap start without being reported here.
            ReconcileOutcome::Unchanged => {
                if find_gap_start(conn, account_id, key_scope, gap_limit)? == Some(gap_start) {
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Checks the involvement index against the wallet's address book over the given scope, and
/// extends each account's transparent address gap if that check found an address used.
///
/// This is the entry point for account creation, standalone receiver import, explicit address
/// generation, shielded address discovery, and the index's backfill. [`generate_gap_addresses`]
/// reconciles the windows it derives itself and reaches a fixpoint, so extending every account's
/// gap here lets a discovery cascade as far as it should.
pub(crate) fn reconcile_and_extend_gaps<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    scope: observations::ReconcileScope<'_>,
) -> Result<(), SqliteClientError> {
    if observations::reconcile_observations(conn, params, gap_limits, scope)?.is_empty() {
        return Ok(());
    }

    let mut stmt = conn.prepare("SELECT id FROM accounts")?;
    let account_ids = stmt
        .query_map([], |row| row.get::<_, i64>(0).map(AccountRef))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    for account_id in account_ids {
        for key_scope in [
            TransparentKeyScope::EXTERNAL,
            TransparentKeyScope::INTERNAL,
            TransparentKeyScope::EPHEMERAL,
        ] {
            generate_gap_addresses(
                conn,
                params,
                gap_limits,
                account_id,
                key_scope,
                UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
                false,
            )?;
        }
    }

    Ok(())
}

/// Records that each wallet address involved with the given transaction was exposed no later than
/// `observation_height`, returning the account and key scope of each.
///
/// The exposure height is lowered, never raised, so that a transaction re-mined at a lower height
/// by a reorg moves it back.
fn mark_addresses_involved(
    conn: &rusqlite::Transaction,
    txid: TxId,
    observation_height: BlockHeight,
) -> Result<Vec<(AccountRef, KeyScope)>, SqliteClientError> {
    let mut scopes_query = conn.prepare_cached(
        "SELECT tro.address_id, a.account_id, a.key_scope
         FROM transparent_received_outputs tro
         JOIN addresses a ON a.id = tro.address_id
         JOIN transactions t ON t.id_tx = tro.transaction_id
         WHERE t.txid = :txid
         UNION
         SELECT tro.address_id, a.account_id, a.key_scope
         FROM transparent_received_output_spends tros
         JOIN transparent_received_outputs tro ON tro.id = tros.transparent_received_output_id
         JOIN addresses a ON a.id = tro.address_id
         JOIN transactions t ON t.id_tx = tros.transaction_id
         WHERE t.txid = :txid",
    )?;

    let mut involved = vec![];
    let mut rows = scopes_query.query(named_params! {":txid": txid.as_ref() })?;
    while let Some(row) = rows.next()? {
        let addr_id: i64 = row.get("address_id")?;
        let account_id = AccountRef(row.get("account_id")?);
        let key_scope = KeyScope::decode(row.get("key_scope")?)?;

        conn.execute(
            "UPDATE addresses
             SET exposed_at_height = MIN(
                IFNULL(exposed_at_height, :height),
                :height
             )
             WHERE id = :addr_id",
            named_params![
               ":height": u32::from(observation_height),
               ":addr_id": addr_id
            ],
        )?;

        involved.push((account_id, key_scope));
    }

    Ok(involved)
}

/// Finds the wallet addresses that are involved with the given transaction, and regenerates the gap
/// limit worth of addresses as appropriate for each key scope.
pub(crate) fn update_gap_limits<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    txid: TxId,
    observation_height: BlockHeight,
) -> Result<(), SqliteClientError> {
    for (account_id, key_scope) in mark_addresses_involved(conn, txid, observation_height)? {
        if let Some(t_key_scope) = <Option<TransparentKeyScope>>::from(key_scope) {
            generate_gap_addresses(
                conn,
                params,
                gap_limits,
                account_id,
                t_key_scope,
                UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
                false,
            )?;
        }
    }

    Ok(())
}

/// Check whether `address` has previously been used as the recipient address for any previously
/// received output. This is intended primarily for use in ensuring that the wallet does not create
/// ZIP 320 transactions that reuse the same ephemeral address, although it is written in such a
/// way that it may be used for detection of transparent address reuse more generally.
///
/// If the address was already used in an output we received, this method will return
/// the [`SqliteClientError::AddressReuse`] error variant.
pub(crate) fn check_ephemeral_address_reuse<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    address: &TransparentAddress,
) -> Result<(), SqliteClientError> {
    let taddr_str = address.encode(params);
    let mut stmt = conn.prepare_cached(
        "SELECT t.txid
         FROM transactions t
         JOIN v_received_outputs vro ON vro.transaction_id = t.id_tx
         JOIN addresses a ON a.id = vro.address_id
         WHERE a.cached_transparent_receiver_address = :transparent_address",
    )?;

    let txids = stmt
        .query_and_then(
            named_params![
                ":transparent_address": taddr_str,
            ],
            |row| Ok(TxId::from_bytes(row.get::<_, [u8; 32]>(0)?)),
        )?
        .collect::<Result<Vec<_>, SqliteClientError>>()?;

    if let Some(txids) = NonEmpty::from_vec(txids) {
        return Err(SqliteClientError::AddressReuse(taddr_str, txids));
    }

    Ok(())
}

/// Returns the block height at which we should start scanning for UTXOs.
///
/// We must start looking for UTXOs for addresses within the current gap limit as of the block
/// height at which they might have first been revealed. This would have occurred when the gap
/// advanced as a consequence of a transaction being mined. The address at the start of the current
/// gap was potentially first revealed after the address at index `gap_start - (gap_limit + 1)`
/// received an output in a mined transaction; therefore, we take that height to be where we should
/// start searching for UTXOs.
pub(crate) fn utxo_query_height(
    conn: &rusqlite::Connection,
    account_ref: AccountRef,
    gap_limits: &GapLimits,
) -> Result<BlockHeight, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT MIN(au.mined_height)
         FROM v_address_uses au
         JOIN addresses a ON a.id = au.address_id
         WHERE a.account_id = :account_id
         AND au.key_scope = :key_scope
         AND au.transparent_child_index >= :transparent_child_index",
    )?;

    let mut get_height = |key_scope: TransparentKeyScope, gap_limit: u32| {
        if let Some(gap_start) = find_gap_start(conn, account_ref, key_scope, gap_limit)? {
            stmt.query_row(
                named_params! {
                    ":account_id": account_ref.0,
                    ":key_scope": KeyScope::try_from(key_scope)?.encode(),
                    ":transparent_child_index": gap_start.index().saturating_sub(gap_limit + 1)
                },
                |row| {
                    row.get::<_, Option<u32>>(0)
                        .map(|opt| opt.map(BlockHeight::from))
                },
            )
            .optional()
            .map(|opt| opt.flatten())
            .map_err(SqliteClientError::from)
        } else {
            Ok(None)
        }
    };

    let h_external = get_height(TransparentKeyScope::EXTERNAL, gap_limits.external())?;
    let h_internal = get_height(TransparentKeyScope::INTERNAL, gap_limits.internal())?;

    match (h_external, h_internal) {
        (Some(ext), Some(int)) => Ok(std::cmp::min(ext, int)),
        (Some(h), None) | (None, Some(h)) => Ok(h),
        (None, None) => account_birthday_internal(conn, account_ref),
    }
}

fn to_unspent_transparent_output(
    conn: &rusqlite::Connection,
    row: &Row,
) -> Result<WalletTransparentOutput<AccountUuid>, SqliteClientError> {
    let txid: Vec<u8> = row.get("txid")?;
    let mut txid_bytes = [0u8; 32];
    txid_bytes.copy_from_slice(&txid);

    let index: u32 = row.get("output_index")?;
    let script_pubkey = Script(script::Code(row.get("script")?));
    let raw_value: i64 = row.get("value_zat")?;
    let value = Zatoshis::from_nonnegative_i64(raw_value).map_err(|_| {
        SqliteClientError::CorruptedData(format!("Invalid UTXO value: {raw_value}"))
    })?;
    let height: Option<u32> = row.get("received_height")?;
    let account_id = AccountUuid(row.get("account_uuid")?);
    let key_scope = KeyScope::decode(row.get("key_scope")?)?.as_transparent();
    let creating_tx_id: i64 = row.get("creating_tx_id")?;

    // `WalletTransparentOutput` records at most a single funding account; when
    // multiple wallet accounts contributed inputs to the creating transaction we
    // pick the largest contributor.
    let funding_account = crate::wallet::attribution::list_funding_accounts(conn, creating_tx_id)?
        .into_iter()
        .next()
        .map(|(account, _)| account);

    let outpoint = OutPoint::new(txid_bytes, index);
    WalletTransparentOutput::from_parts(
        outpoint,
        TxOut::new(value, script_pubkey),
        height.map(BlockHeight::from),
        Some(account_id),
        key_scope,
        funding_account,
    )
    .ok_or_else(|| {
        SqliteClientError::CorruptedData(
            "Txout script_pubkey value did not correspond to a P2PKH or P2SH address".to_string(),
        )
    })
}

// Generates a SQL expression that returns the identifiers of all spent UTXOS in the wallet.
///
/// # Usage requirements
/// - The parent must provide `:target_height` as a named argument.
/// - The parent is responsible for enclosing this condition in parentheses as appropriate.
pub(crate) fn spent_utxos_clause<P: consensus::Parameters>(params: &P) -> String {
    format!(
        r#"
        SELECT txo_spends.transparent_received_output_id
        FROM transparent_received_output_spends txo_spends
        JOIN transactions stx ON stx.id_tx = txo_spends.transaction_id
        WHERE {}
        "#,
        super::common::tx_unexpired_condition(params, "stx")
    )
}

/// Generates an SQL condition that a transaction is mined with at least a required number of
/// confirmations, or is unexpired if UTXOS are spendable with zero confirmations.
///
/// # Usage requirements
/// - `tx` must be set to the SQL variable name for the transaction in the parent.
/// - The parent must provide `:target_height` as a named argument.
/// - The parent must provide `:min_confirmations` as a named argument.
/// - The parent is responsible for enclosing this condition in parentheses as appropriate.
pub(crate) fn tx_unexpired_condition_minconf_0(tx: &str) -> String {
    format!(
        r#"
        -- tx is mined and has at least min_confirmations
        (
            {tx}.mined_height < :target_height -- tx is mined
            AND :target_height - {tx}.mined_height >= :min_confirmations
        )
        -- or outputs may be spent with zero confirmations and the transaction is unexpired
        OR (
            :min_confirmations = 0
            AND ({tx}.expiry_height = 0 OR {tx}.expiry_height >= :target_height)
        )
        "#
    )
}

/// Generates a SQL condition that checks that if a TXO was received at an ephemeral
/// address, it either had no inputs belonging to the wallet, or has been confirmed
/// to be unspent after the transaction that created it would have expired.
///
/// TODO: This fragment is very unwieldy; it really doesn't work well as a fragment. It would be
/// much better if it could be expressed as a view somehow; the problem is that views can't be
/// parameterized, and there are numerous interacting checks that need to be made against the
/// target height in the context where this fragment is being used.
///
/// # Usage requirements
/// - `transparent_received_outputs` must be set to the alias to the `transparent_received_outputs`
///   table in the enclosing scope.
/// - `addresses` must be set to alias for the `addresses` table in the enclosing scope such that
///   `addresses.id = transparent_received_outputs.address_id`.
/// - `tx` must be set to the alias for the `transactions` table in the enclosing scope such that
///   `tx.id_tx = transparent_received_outputs.transaction_id`.
/// - `accounts` must be set to the alias for the `accounts` table in the enclosing scope such that
///   `accounts.id = transparent_received_outputs.account_id`
/// - The parent is responsible for enclosing this condition in parentheses as appropriate.
/// - The parent is responsible for ensuring that this condition will only be checked for
///   outputs that have already otherwise been verified to be spendable, i.e. it must be
///   used as a strictly constricting clause on the set of outputs.
pub(crate) fn excluding_wallet_internal_ephemeral_outputs(
    transparent_received_outputs: &str,
    addresses: &str,
    tx: &str,
    accounts: &str,
) -> String {
    let ephemeral_key_scope = KeyScope::Ephemeral.encode();
    format!(
        r#"
        -- the receiving address is not an ephemeral address
        {addresses}.key_scope != {ephemeral_key_scope}
        -- or the transaction that generated the TXO has no inputs belonging to the wallet
        OR {tx}.id_tx NOT IN (
            SELECT transaction_id
            FROM v_received_output_spends
            WHERE v_received_output_spends.account_id = {accounts}.id
        )
        -- or the transaction that generated the TXO would be considered expired as of the TXOs
        -- max_observed_unspent_height; this operates under the assumption that the second
        -- transaction in a TEX chain has the same expiry as the transaction that generated the
        -- ephemeral output, and the output having been observed to be unspent above this height
        -- indicates that the subsequent spend failed and the spending transaction will have
        -- expired.
        OR {transparent_received_outputs}.max_observed_unspent_height > {tx}.expiry_height
        "#
    )
}

/// Generates a SQL condition that checks the coinbase maturity rule.
///
/// # Usage requirements
/// - `tx` must be set to the SQL variable name for the transaction in the parent.
/// - The parent is responsible for enclosing this condition in parentheses as appropriate.
/// - The parent is responsible for ensuring that this condition will only be checked for
///   outputs that have already otherwise been verified to be spendable, i.e. it must be
///   used as a strictly constricting clause on the set of outputs.
pub(crate) fn excluding_immature_coinbase_outputs(tx: &str) -> String {
    // FIXME: If a coinbase transaction is discovered via the get_compact_utxos RPC call
    // we won't have sufficient info to identify it as coinbase, so it may not be excluded
    // unless decrypt_and_store_transaction has been called on the transaction that produced it.
    //
    // To fix this we'll need to add the `tx_index` field to the GetAddressUtxosReply proto type.
    //
    // See the tracking ticket https://github.com/zcash/lightwallet-protocol/issues/17.
    format!(
        r#"
        NOT (
            -- the output is a coinbase output
            IFNULL({tx}.tx_index, 1) == 0
            -- the coinbase output is immature (< 100 confirmations)
            AND :target_height - {tx}.mined_height < {COINBASE_MATURITY_BLOCKS}
        )
        "#
    )
}
/// Get information about a transparent output controlled by the wallet.
///
/// This is a direct lookup by `outpoint`, not a selection query, so it does not filter on lock
/// state: a locked output that is otherwise unspent and unexpired is still returned.
///
/// # Parameters
/// - `outpoint`: The identifier for the output to be retrieved.
/// - `target_height`: The target height of a transaction under construction that will spend the
///   returned output. If this is `None`, no spendability checks are performed.
pub(crate) fn get_wallet_transparent_output<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    outpoint: &OutPoint,
    target_height: Option<TargetHeight>,
) -> Result<Option<WalletTransparentOutput<AccountUuid>>, SqliteClientError> {
    // This could return as unspent outputs that are actually not spendable, if they are the
    // outputs of deshielding transactions where the spend anchors have been invalidated by a
    // rewind or spent in a transaction that has not been observed by this wallet. There isn't a
    // way to detect the circumstance related to anchor invalidation at present, but it should be
    // vanishingly rare as the vast majority of rewinds are of a single block.
    let mut stmt_select_utxo = conn.prepare_cached(&format!(
        "SELECT t.txid, u.output_index, u.script,
                u.value_zat, addresses.key_scope,
                accounts.uuid AS account_uuid,
                u.transaction_id AS creating_tx_id,
                t.mined_height AS received_height
         FROM transparent_received_outputs u
         JOIN transactions t ON t.id_tx = u.transaction_id
         JOIN accounts ON accounts.id = u.account_id
         JOIN addresses ON addresses.id = u.address_id
         WHERE t.txid = :txid
         AND u.output_index = :output_index
         AND (
             :allow_unspendable
             OR (
                 -- the transaction that created the output is mined or is definitely unexpired
                 ({}) -- the transaction is unexpired
                 AND u.id NOT IN ({}) -- and the output is unspent
                 AND ({}) -- exclude likely-spent wallet-internal ephemeral outputs
             )
         )",
        tx_unexpired_condition(params, "t"),
        spent_utxos_clause(params),
        excluding_wallet_internal_ephemeral_outputs("u", "addresses", "t", "accounts"),
    ))?;

    let txid_bytes = outpoint.hash();
    let output_index = outpoint.n();
    let target_height_arg = target_height.map(u32::from);
    let allow_unspendable = target_height.is_none();
    let sql_params: Vec<(&str, &dyn ToSql)> = vec![
        (":txid", &txid_bytes),
        (":output_index", &output_index),
        (":target_height", &target_height_arg),
        (":allow_unspendable", &allow_unspendable),
    ];

    let result: Result<Option<WalletTransparentOutput<_>>, SqliteClientError> = stmt_select_utxo
        .query_and_then(&sql_params[..], |row| {
            to_unspent_transparent_output(conn, row)
        })?
        .next()
        .transpose();

    result
}

/// Builds the SQL query body shared by `get_spendable_transparent_outputs[_for_addresses]`
/// and `select_spendable_transparent_outputs`.
///
/// The query body is parameterized over the address-predicate SQL fragment, the lock-eligibility
/// fragment (see [`output_eligible_condition`]), and the `ORDER BY` fragment, so callers can match
/// on a single address, a set of addresses, or an account; and can order by address+index
/// (per-address determinism) or by value descending (value-bounded selection), optionally prefixed
/// with a lock-tier preference key.
fn spendable_transparent_outputs_query<P: consensus::Parameters>(
    params: &P,
    address_predicate_sql: &str,
    lock_eligible_sql: &str,
    coinbase_maturity_sql: &str,
    order_by_sql: &str,
) -> String {
    format!(
        "SELECT t.txid, u.output_index, u.script,
                u.value_zat, addresses.key_scope,
                accounts.uuid AS account_uuid,
                u.transaction_id AS creating_tx_id,
                addresses.imported_transparent_receiver_script,
                addresses.transparent_child_index,
                CASE WHEN accounts.p2sh_ivk_item_cache IS NOT NULL THEN accounts.ufvk END
                    AS account_ufvk,
                accounts.p2sh_ivk_item_cache IS NOT NULL AS has_p2sh_item,
                t.mined_height AS received_height
         FROM transparent_received_outputs u
         JOIN transactions t ON t.id_tx = u.transaction_id
         JOIN accounts ON accounts.id = u.account_id
         JOIN addresses ON addresses.id = u.address_id
         WHERE {address_predicate_sql}
         AND u.value_zat > :min_value
         AND ({}) -- the transaction is mined or unexpired with minconf 0
         AND u.id NOT IN ({}) -- and the output is unspent
         AND ({}) -- exclude likely-spent wallet-internal ephemeral outputs
         AND ({coinbase_maturity_sql}) -- the output is as mature as required
         AND (
             :coinbase_filter == 0
             OR (:coinbase_filter == 1 AND IFNULL(t.tx_index, 1) == 0)
             OR (:coinbase_filter == 2 AND IFNULL(t.tx_index, 1) != 0)
         ) -- coinbase filter: 0 = all, 1 = coinbase-only, 2 = non-coinbase-only;
           -- unknown tx_index defaults to 1 (non-coinbase) to avoid false positives,
           -- so such outputs are excluded by CoinbaseOnly and included by NonCoinbaseOnly
         AND ({lock_eligible_sql}) -- the output is eligible under the lock filter
         AND NOT (
             addresses.key_scope = {foreign_scope}
             AND addresses.imported_transparent_receiver_pubkey IS NULL
             AND addresses.imported_transparent_receiver_script IS NULL
         ) -- exclude outputs of addresses imported without key material: no
           -- key material exists with which a spend could be constructed
         ORDER BY {order_by_sql}",
        tx_unexpired_condition_minconf_0("t"),
        spent_utxos_clause(params),
        excluding_wallet_internal_ephemeral_outputs("u", "addresses", "t", "accounts"),
        foreign_scope = KeyScope::Foreign.encode(),
    )
}

/// Encodes the common `CoinbaseFilter` encoding used by the transparent-output SQL queries:
/// 0 = all transparent outputs, 1 = coinbase outputs only, 2 = non-coinbase outputs only.
fn coinbase_filter_encoding(output_filter: CoinbaseFilter) -> i32 {
    match output_filter {
        CoinbaseFilter::AllTransparentOutputs => 0i32,
        CoinbaseFilter::CoinbaseOnly => 1i32,
        CoinbaseFilter::NonCoinbaseOnly => 2i32,
    }
}

/// Returns the list of spendable transparent outputs received by this wallet at `address`
/// such that, at height `target_height`:
/// * the transaction that produced the output had or will have at least the number of
///   confirmations required by the specified confirmations policy; and
/// * the output is unspent as of the current chain tip; and
/// * the output adheres to the coinbase maturity requirement, if it is a coinbase output.
///
/// An output that is potentially spent by an unmined transaction in the mempool is excluded
/// iff the spending transaction will not be expired at `target_height`.
///
/// This could, in very rare circumstances, return unspent outputs that are actually not
/// spendable, if they are the outputs of deshielding transactions where the spend anchors have
/// been invalidated by a rewind. There isn't a way to detect this circumstance at present, but
/// it should be vanishingly rare as the vast majority of rewinds are of a single block.
pub(crate) fn get_spendable_transparent_outputs<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    address: &TransparentAddress,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    output_filter: CoinbaseFilter,
    lock_filter: LockFilter<'_>,
) -> Result<Vec<WalletTransparentOutput<AccountUuid>>, SqliteClientError> {
    // Defer to the batched query with a singleton address set, so that there is a single query
    // body to maintain. `transparent_received_outputs.address` is always equal to the
    // `cached_transparent_receiver_address` of the joined `addresses` row (both are written from
    // the same recipient address on insert, and the gap-limit migration backfilled this invariant
    // for pre-existing rows), so matching on the latter for a single address selects the same
    // outputs as the former.
    get_spendable_transparent_outputs_for_addresses(
        conn,
        params,
        core::slice::from_ref(address),
        target_height,
        confirmations_policy,
        output_filter,
        lock_filter,
    )
}

/// Returns the list of spendable transparent outputs received by this wallet at any of the
/// given `addresses`, under the same spendability conditions as
/// [`get_spendable_transparent_outputs`].
///
/// This is the batched equivalent of [`get_spendable_transparent_outputs`]: it issues a single
/// query over the entire set of provided addresses rather than one query per address, which avoids
/// a per-address database round-trip (and, for each empty address, a wasted query) when shielding
/// from a wallet that holds large numbers of transparent addresses. Each returned output
/// identifies its receiving address, so a caller that needs to group results by address can do so
/// from the returned values.
///
/// The query body mirrors that of [`get_spendable_transparent_outputs`], differing only in that
/// the receiving address is matched against a set via `rarray` rather than a single value.
pub(crate) fn get_spendable_transparent_outputs_for_addresses<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    addresses: &[TransparentAddress],
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    output_filter: CoinbaseFilter,
    lock_filter: LockFilter<'_>,
) -> Result<Vec<WalletTransparentOutput<AccountUuid>>, SqliteClientError> {
    // We treat all transparent UTXOs as untrusted; however, if zero-conf shielding
    // is enabled, we set the minimum number of confirmations to zero.
    let min_confirmations = if confirmations_policy.allow_zero_conf_shielding() {
        0u32
    } else {
        u32::from(confirmations_policy.untrusted())
    };

    transparent_outputs_for_addresses(
        conn,
        params,
        addresses,
        target_height,
        min_confirmations,
        output_filter,
        lock_filter,
        &excluding_immature_coinbase_outputs("t"),
    )
}

/// Returns the coinbase outputs received by this wallet at any of the given `addresses` that
/// are unspent and admitted by `output_filter`, but have not reached coinbase maturity as of
/// `target_height`, whatever their lock state. Outputs worth no more than the ZIP 317 marginal
/// fee at `target_height` are not returned.
pub(crate) fn get_immature_coinbase_outputs_for_addresses<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    addresses: &[TransparentAddress],
    target_height: TargetHeight,
    output_filter: CoinbaseFilter,
) -> Result<Vec<WalletTransparentOutput<AccountUuid>>, SqliteClientError> {
    transparent_outputs_for_addresses(
        conn,
        params,
        addresses,
        target_height,
        0,
        output_filter,
        LockFilter::Unfiltered,
        &format!("NOT ({})", excluding_immature_coinbase_outputs("t")),
    )
}

/// Returns the unspent transparent outputs received by this wallet at any of the given
/// `addresses` that have at least `min_confirmations` confirmations as of `target_height`, are
/// admitted by `output_filter` and `lock_filter`, satisfy `coinbase_maturity_sql`, and are worth
/// more than the ZIP 317 marginal fee at `target_height`.
#[allow(clippy::too_many_arguments)]
fn transparent_outputs_for_addresses<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    addresses: &[TransparentAddress],
    target_height: TargetHeight,
    min_confirmations: u32,
    output_filter: CoinbaseFilter,
    lock_filter: LockFilter<'_>,
    coinbase_maturity_sql: &str,
) -> Result<Vec<WalletTransparentOutput<AccountUuid>>, SqliteClientError> {
    if addresses.is_empty() {
        return Ok(vec![]);
    }

    let coinbase_filter = coinbase_filter_encoding(output_filter);

    // This returns all matching outputs (no value target), so only the eligibility filter
    // (Part A) applies; no lock-tier ordering is imposed.
    let mut stmt_utxos = conn.prepare_cached(&spendable_transparent_outputs_query(
        params,
        "addresses.cached_transparent_receiver_address IN rarray(:addresses)",
        &output_eligible_condition(lock_filter, "u"),
        coinbase_maturity_sql,
        "addresses.cached_transparent_receiver_address, u.output_index",
    ))?;

    let address_values: Vec<Value> = addresses
        .iter()
        .map(|addr| Value::Text(addr.encode(params)))
        .collect();
    let addresses_ptr = Rc::new(address_values);

    let target_height_arg = u32::from(target_height);
    let min_value = u64::from(zip317::marginal_fee(params, target_height.into()));
    let overridable_owners = overridable_owners_rarray(lock_filter);
    let mut sql_params: Vec<(&str, &dyn ToSql)> = vec![
        (":addresses", &addresses_ptr),
        (":target_height", &target_height_arg),
        (":min_confirmations", &min_confirmations),
        (":min_value", &min_value),
        (":coinbase_filter", &coinbase_filter),
    ];
    push_lock_params(&mut sql_params, lock_filter, &overridable_owners);

    let mut rows = stmt_utxos.query(&sql_params[..])?;

    let mut p2sh_items = P2shItemCache::new();
    let mut utxos = Vec::<WalletTransparentOutput<_>>::new();
    while let Some(row) = rows.next()? {
        let output = to_unspent_transparent_output(conn, row)?;
        utxos.push(with_p2sh_input_size(params, row, output, &mut p2sh_items)?);
    }

    Ok(utxos)
}

/// The P2SH viewing key items of the accounts whose outputs a query returns, each decoded
/// from the account's UFVK at most once.
type P2shItemCache = HashMap<AccountUuid, P2shFullViewingKey>;

/// Returns `output`, read from `row` of a [`spendable_transparent_outputs_query`], with the
/// serialized size of an input that spends it, if the output was received at a P2SH address
/// whose redeem script the wallet knows: an imported standalone script, or the script that the
/// P2SH viewing key item of a ZIP 48 account derives for the address.
///
/// The size stays unknown for a redeem script that has no known input size.
///
/// Returns:
/// - [`SqliteClientError::UnparsableRedeemScript`] if the stored redeem script cannot be
///   parsed.
/// - [`SqliteClientError::Zip48Address`] if the redeem script of a ZIP 48 address cannot be
///   derived.
fn with_p2sh_input_size<P: consensus::Parameters>(
    params: &P,
    row: &Row,
    output: WalletTransparentOutput<AccountUuid>,
    p2sh_items: &mut P2shItemCache,
) -> Result<WalletTransparentOutput<AccountUuid>, SqliteClientError> {
    let redeem_script =
        match row.get::<_, Option<Vec<u8>>>("imported_transparent_receiver_script")? {
            Some(rs_bytes) => Some(
                script::FromChain::parse(&script::Code(rs_bytes))
                    .map_err(SqliteClientError::UnparsableRedeemScript)?,
            ),
            None => zip48_redeem_script(params, row, output.recipient_address(), p2sh_items)?,
        };

    Ok(
        match redeem_script.as_ref().and_then(p2sh_input_serialized_len) {
            Some(input_size) => output.with_known_input_size(input_size),
            None => output,
        },
    )
}

/// Returns the redeem script of the ZIP 48 address at which the output of `row` was received,
/// or `None` if the receiving account has no P2SH viewing key item or the address is
/// standalone.
///
/// Returns [`SqliteClientError::Zip48Address`] if the account's P2SH viewing key item cannot be
/// read, or if the script derived for the address's scope and index does not commit to
/// `address`.
fn zip48_redeem_script<P: consensus::Parameters>(
    params: &P,
    row: &Row,
    address: &TransparentAddress,
    p2sh_items: &mut P2shItemCache,
) -> Result<Option<script::FromChain>, SqliteClientError> {
    let Some(key_scope) = KeyScope::decode(row.get("key_scope")?)?.as_transparent() else {
        return Ok(None);
    };
    let derivation = AddressDerivation::from_p2sh_item_presence(row.get("has_p2sh_item")?);
    let Some(scope) = derivation
        .zip32_scope(key_scope)
        .map_err(|_| SqliteClientError::UnsupportedStoredAddressScope(key_scope))?
    else {
        return Ok(None);
    };

    let address_index = row
        .get::<_, Option<u32>>("transparent_child_index")?
        .and_then(NonHardenedChildIndex::from_index)
        .ok_or(SqliteClientError::Zip48Address(
            Zip48AddressError::InvalidChildIndex(*address),
        ))?;

    let account_uuid = AccountUuid(row.get("account_uuid")?);
    let p2sh_item = match p2sh_items.entry(account_uuid) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(entry) => entry.insert(decode_p2sh_item(
            params,
            account_uuid,
            row.get("account_ufvk")?,
        )?),
    };

    let (derived_address, redeem_script) = p2sh_item.derive_address(scope, address_index);
    if &derived_address != address {
        return Err(SqliteClientError::Zip48Address(
            Zip48AddressError::DerivationMismatch(*address),
        ));
    }
    Ok(Some(redeem_script.weaken()))
}

/// Returns the P2SH viewing key item of the account `account_uuid`, decoded from its stored
/// UFVK encoding `ufvk`.
///
/// Returns [`SqliteClientError::Zip48Address`] if the UFVK is absent or cannot be decoded, or
/// if it has no P2SH viewing key item.
fn decode_p2sh_item<P: consensus::Parameters>(
    params: &P,
    account_uuid: AccountUuid,
    ufvk: Option<String>,
) -> Result<P2shFullViewingKey, SqliteClientError> {
    let ufvk = ufvk.ok_or(SqliteClientError::Zip48Address(
        Zip48AddressError::MissingViewingKey(account_uuid),
    ))?;
    UnifiedFullViewingKey::decode(params, &ufvk)
        .map_err(|e| {
            SqliteClientError::Zip48Address(Zip48AddressError::UnparsableViewingKey(
                account_uuid,
                e,
            ))
        })?
        .p2sh()
        .cloned()
        .ok_or(SqliteClientError::Zip48Address(
            Zip48AddressError::MissingP2shItem(account_uuid),
        ))
}

/// Returns the spendable transparent outputs received by the given `account` whose total
/// post-fee value (sum of values minus the cumulative marginal fee cost of the gathered
/// inputs themselves, per `fee_rule`) is at least `target_value`, or `max_inputs` outputs
/// (whichever is reached first).
///
/// The query is a single SQL statement that orders eligible UTXOs by descending value (using
/// the `idx_transparent_received_outputs_value_zat` index) and lets the Rust side accumulate
/// values until the post-fee bound (or the `max_inputs` cap) is met. This bounds the work
/// done in SQLite to the prefix of the table that can possibly satisfy the request, which is
/// important for wallets that hold large numbers of transparent UTXOs (e.g. a recovered
/// `zcashd` import).
///
/// The cumulative fee is recomputed via `fee_rule` at each step. To keep this loop linear in
/// the number of UTXOs examined (rather than quadratic), we maintain a running total of the
/// serialized transparent input sizes seen so far and pass that single collapsed total to
/// `FeeRule::fee_required` on each iteration, rather than re-summing the whole prefix each
/// time. This is valid for ZIP 317, whose transparent-input fee contribution depends only on
/// the sum of input sizes.
///
/// For `TargetValue::AllFunds`, no value bound is applied and the gather returns every
/// eligible output up to `max_inputs`.
///
/// When `address_allow_list` is `Some`, the eligible set is additionally restricted (within
/// the query, so that ineligible outputs do not consume the value bound) to outputs received
/// at one of the given transparent addresses.
#[cfg(feature = "transparent-inputs")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_spendable_transparent_outputs<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account: AccountUuid,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    output_filter: CoinbaseFilter,
    address_allow_list: Option<&[TransparentAddress]>,
    target_value: TargetValue,
    max_inputs: usize,
    fee_rule: &StandardFeeRule,
    lock_filter: LockFilter<'_>,
) -> Result<Vec<WalletTransparentOutput<AccountUuid>>, SqliteClientError> {
    // The post-fee bound for `TargetValue::AtLeast`. `TargetValue::AllFunds` has no bound; we
    // return every eligible output in that case.
    let target_zat: Option<u64> = match target_value {
        TargetValue::AtLeast(z) => Some(u64::from(z)),
        TargetValue::AllFunds(_) => None,
    };

    let coinbase_filter = coinbase_filter_encoding(output_filter);

    // This gathers outputs greedily in `ORDER BY` order until the value target is met, so a
    // `LockFilter::Policy` that prefers one lock tier prefixes the value ordering with a lock-tier
    // key (Part B): the preferred tier is drawn upon first, with value-descending order retained as
    // a secondary key within each tier. For `Exclude`/`Unfiltered` the ordering is unchanged.
    let order_by_sql = match locked_tier_expr(lock_filter, "u") {
        Some((expr, direction)) => {
            format!("{expr} {direction}, u.value_zat DESC, u.output_index")
        }
        None => "u.value_zat DESC, u.output_index".to_string(),
    };

    // `:has_address_allow_list` and `:addresses` are always bound (the latter to an empty
    // array when there is no allow list), following the same always-bound-flag idiom as
    // `:coinbase_filter`, so that there is a single query text regardless of whether an
    // allow list is present.
    let mut stmt_utxos = conn.prepare_cached(&spendable_transparent_outputs_query(
        params,
        "accounts.uuid = :account_uuid
         AND (
             :has_address_allow_list = 0
             OR addresses.cached_transparent_receiver_address IN rarray(:addresses)
         )",
        &output_eligible_condition(lock_filter, "u"),
        &excluding_immature_coinbase_outputs("t"),
        &order_by_sql,
    ))?;

    // We treat all transparent UTXOs as untrusted; however, if zero-conf shielding
    // is enabled, we set the minimum number of confirmations to zero.
    let min_confirmations = if confirmations_policy.allow_zero_conf_shielding() {
        0u32
    } else {
        u32::from(confirmations_policy.untrusted())
    };

    let address_values: Vec<Value> = address_allow_list
        .unwrap_or(&[])
        .iter()
        .map(|addr| Value::Text(addr.encode(params)))
        .collect();
    let addresses_ptr = Rc::new(address_values);

    let account_uuid = account.0;
    let target_height_arg = u32::from(target_height);
    let min_value = u64::from(zip317::marginal_fee(params, target_height.into()));
    let has_address_allow_list = address_allow_list.is_some();
    let overridable_owners = overridable_owners_rarray(lock_filter);
    let mut sql_params: Vec<(&str, &dyn ToSql)> = vec![
        (":account_uuid", &account_uuid),
        (":target_height", &target_height_arg),
        (":min_confirmations", &min_confirmations),
        (":min_value", &min_value),
        (":coinbase_filter", &coinbase_filter),
        (":has_address_allow_list", &has_address_allow_list),
        (":addresses", &addresses_ptr),
    ];
    push_lock_params(&mut sql_params, lock_filter, &overridable_owners);

    let mut rows = stmt_utxos.query(&sql_params[..])?;

    let mut p2sh_items = P2shItemCache::new();
    let mut utxos = Vec::<WalletTransparentOutput<_>>::new();
    let mut accumulated_value: u64 = 0;
    // Running total of the serialized size of the transparent inputs gathered so far.
    // Maintained incrementally so that the fee re-computation below is O(1) per candidate
    // UTXO rather than O(prefix length), keeping the overall gather linear.
    let mut cumulative_input_size: usize = 0;
    while let Some(row) = rows.next()? {
        // Stop once the cap on the number of transparent inputs is reached, regardless of
        // whether the value target has been met. This bounds the size of the resulting
        // transaction independent of `target_value`, since a wallet holding a very large
        // number of small (e.g. dust) UTXOs could otherwise require an unbounded number of
        // inputs to satisfy even a modest request.
        if utxos.len() >= max_inputs {
            break;
        }

        // `propose_transfer` gathers the inputs of a ZIP 48 account here, so the size of a
        // ZIP 48 input must be known here, as it is for a standalone P2SH input.
        let output = with_p2sh_input_size(
            params,
            row,
            to_unspent_transparent_output(conn, row)?,
            &mut p2sh_items,
        )?;

        // If we have a target bound, stop once the post-fee accumulated value reaches it.
        if let Some(target) = target_zat {
            let cumulative_fee = fee_rule
                .fee_required(
                    params,
                    BlockHeight::from(target_height),
                    [InputSize::Known(cumulative_input_size)],
                    std::iter::empty::<usize>(),
                    0,
                    0,
                    0,
                    0,
                )
                .map_err(SqliteClientError::from)?;
            if accumulated_value.saturating_sub(u64::from(cumulative_fee)) >= target {
                break;
            }
        }

        let input_size = match output.serialized_size() {
            InputSize::Known(size) => size,
            // Fall back to the standard P2PKH size for inputs whose exact serialized size is
            // not known (e.g. a P2SH output with an unrecognized redeem script). This is an
            // estimate for the purposes of this gather only; the real fee is computed by the
            // caller's actual change strategy once the transaction is built.
            InputSize::Unknown(_) => zip317::P2PKH_STANDARD_INPUT_SIZE,
        };
        cumulative_input_size += input_size;
        accumulated_value = accumulated_value.saturating_add(u64::from(output.value()));
        utxos.push(output);
    }

    Ok(utxos)
}

/// Returns a mapping from each transparent receiver associated with the specified account
/// to its not-yet-shielded UTXO balance, including only the effects of transactions mined
/// at a block height less than or equal to `summary_height`.
///
/// Only non-ephemeral transparent receivers with a non-zero balance at the summary height
/// will be included.
pub(crate) fn get_transparent_balances<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
) -> Result<TransparentBalances, SqliteClientError> {
    // We treat all transparent UTXOs as untrusted; however, if zero-conf shielding
    // is enabled, we set the minimum number of confirmations to zero.
    let min_confirmations = if confirmations_policy.allow_zero_conf_shielding() {
        0u32
    } else {
        u32::from(confirmations_policy.untrusted())
    };

    let uneconomic_threshold = zip317::marginal_fee(params, target_height.into());

    let mut result = HashMap::new();

    let mut stmt_address_balances = conn.prepare(&format!(
        "SELECT u.address, u.value_zat, u.lock_expiry_height, addresses.key_scope
         FROM transparent_received_outputs u
         JOIN accounts ON accounts.id = u.account_id
         JOIN transactions t ON t.id_tx = u.transaction_id
         JOIN addresses ON addresses.id = u.address_id
         WHERE accounts.uuid = :account_uuid
         AND u.value_zat > 0
         AND ({}) -- the output is mined with sufficient confirmations, or is unexpired and minconf is 0
         AND u.id NOT IN ({}) -- and the output is unspent
         AND ({}) -- exclude likely-spent wallet-internal ephemeral outputs",
        tx_unexpired_condition_minconf_0("t"),
        spent_utxos_clause(params),
        excluding_wallet_internal_ephemeral_outputs("u", "addresses", "t", "accounts"),
    ))?;

    let mut rows = stmt_address_balances.query(named_params![
        ":account_uuid": account_uuid.0,
        ":target_height": u32::from(target_height),
        ":min_confirmations": min_confirmations,
    ])?;

    while let Some(row) = rows.next()? {
        let taddr_str: String = row.get("address")?;
        let taddr = TransparentAddress::decode(params, &taddr_str)?;
        let value = Zatoshis::from_nonnegative_i64(row.get("value_zat")?)?;
        let lock_expiry_height: Option<u32> = row.get("lock_expiry_height")?;
        let key_scope_code: i64 = row.get("key_scope")?;
        let key_origin = KeyScope::decode(key_scope_code)?.as_key_origin();

        let entry = result.entry(taddr).or_insert((key_origin, Balance::ZERO));
        if value <= uneconomic_threshold {
            entry.1.add_uneconomic_value(value)?;
        } else if is_locked_at(lock_expiry_height, target_height) {
            entry.1.add_locked_value(value)?;
        } else {
            entry.1.add_spendable_value(value)?;
        }
    }

    // Compute pending spendable balance.
    //
    // Pending spendable balance for transparent UTXOs is only relevant for min_confirmations > 0;
    // with min_confirmations == 0, zero-conf spends are allowed and therefore the value will
    // appear in the spendable balance and we don't want to also count it as pending.
    //
    // For pending value, we can ignore locking considerations until the balance is no longer
    // pending, so we don't check locking here.
    if min_confirmations > 0 {
        let mut stmt_address_balances = conn.prepare(&format!(
            "SELECT u.address, u.value_zat, addresses.key_scope
             FROM transparent_received_outputs u
             JOIN accounts ON accounts.id = u.account_id
             JOIN transactions t ON t.id_tx = u.transaction_id
             JOIN addresses ON addresses.id = u.address_id
             WHERE accounts.uuid = :account_uuid
             AND u.value_zat > 0
             -- the transaction that created the output is mined or is definitely unexpired
             AND (
                 -- the transaction that created the output is mined with not enough confirmations
                (
                    t.mined_height < :target_height
                    AND :target_height - t.mined_height < :min_confirmations
                )
                -- or the tx is unmined but definitely not expired
                OR (
                    t.mined_height IS NULL
                    AND (t.expiry_height = 0 OR t.expiry_height >= :target_height)
                )
             )
             AND u.id NOT IN ({}) -- and the output is unspent
             AND ({}) -- exclude likely-spent wallet-internal ephemeral outputs",
            spent_utxos_clause(params),
            excluding_wallet_internal_ephemeral_outputs("u", "addresses", "t", "accounts")
        ))?;

        let mut rows = stmt_address_balances.query(named_params![
            ":account_uuid": account_uuid.0,
            ":target_height": u32::from(target_height),
            ":min_confirmations": min_confirmations
        ])?;

        while let Some(row) = rows.next()? {
            let taddr_str: String = row.get("address")?;
            let taddr = TransparentAddress::decode(params, &taddr_str)?;
            let value = Zatoshis::from_nonnegative_i64(row.get("value_zat")?)?;
            let key_scope_code: i64 = row.get("key_scope")?;
            let key_origin = KeyScope::decode(key_scope_code)?.as_key_origin();

            let entry = result.entry(taddr).or_insert((key_origin, Balance::ZERO));
            if value <= uneconomic_threshold {
                entry.1.add_uneconomic_value(value)?;
            } else {
                entry.1.add_spendable_value(value)?;
            }
        }
    }

    Ok(result)
}

#[tracing::instrument(skip(conn, params, account_balances))]
pub(crate) fn add_transparent_account_balances<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    account_balances: &mut HashMap<AccountUuid, AccountBalance>,
) -> Result<(), SqliteClientError> {
    // We treat all transparent UTXOs as untrusted; however, if zero-conf shielding
    // is enabled, we set the minimum number of confirmations to zero.
    let min_confirmations = if confirmations_policy.allow_zero_conf_shielding() {
        0u32
    } else {
        u32::from(confirmations_policy.untrusted())
    };

    let uneconomic_threshold = zip317::marginal_fee(params, target_height.into());

    let mut stmt_account_spendable_balances = conn.prepare(&format!(
        "SELECT accounts.uuid, u.lock_expiry_height, SUM(u.value_zat),
            (IFNULL(t.tx_index, 1) == 0) AS is_coinbase,
            (t.mined_height IS NOT NULL
             AND :target_height - t.mined_height >= {COINBASE_MATURITY_BLOCKS}) AS is_mature
         FROM transparent_received_outputs u
         JOIN accounts ON accounts.id = u.account_id
         JOIN transactions t ON t.id_tx = u.transaction_id
         JOIN addresses ON addresses.id = u.address_id
         WHERE ({}) -- the transaction is mined or unexpired with minconf 0
         AND u.id NOT IN ({}) -- and the received txo is unspent
         AND ({}) -- exclude likely-spent wallet-internal ephemeral outputs
         GROUP BY accounts.uuid, lock_expiry_height, is_coinbase, is_mature",
        tx_unexpired_condition_minconf_0("t"),
        spent_utxos_clause(params),
        excluding_wallet_internal_ephemeral_outputs("u", "addresses", "t", "accounts"),
    ))?;

    let mut rows = stmt_account_spendable_balances.query(named_params![
        ":target_height": u32::from(target_height),
        ":min_confirmations": min_confirmations,
    ])?;

    while let Some(row) = rows.next()? {
        let account = AccountUuid(row.get(0)?);
        let lock_expiry_height: Option<u32> = row.get(1)?;
        let raw_value = row.get(2)?;
        let value = Zatoshis::from_nonnegative_i64(raw_value).map_err(|_| {
            SqliteClientError::CorruptedData(format!("Negative UTXO value {raw_value:?}"))
        })?;
        let is_coinbase: bool = row.get("is_coinbase")?;
        let is_mature: bool = row.get("is_mature")?;

        let balance = account_balances
            .entry(account)
            .or_insert(AccountBalance::ZERO);
        if is_coinbase {
            balance.with_unshielded_coinbase_balance_mut(|bal| {
                if value <= uneconomic_threshold {
                    bal.add_uneconomic_value(value)
                } else if is_locked_at(lock_expiry_height, target_height) {
                    // A locked coinbase output (selected by an in-flight shielding
                    // proposal) is excluded from the spendable balance, exactly like a
                    // locked non-coinbase output.
                    bal.add_locked_value(value)
                } else if is_mature {
                    bal.add_spendable_value(value)
                } else {
                    // Immature coinbase value may not yet be spent (by shielding); report it
                    // as pending until the coinbase output reaches maturity.
                    bal.add_pending_spendable_value(value)
                }
            })?;
        } else {
            balance.with_unshielded_regular_balance_mut(|bal| {
                if value <= uneconomic_threshold {
                    bal.add_uneconomic_value(value)
                } else if is_locked_at(lock_expiry_height, target_height) {
                    bal.add_locked_value(value)
                } else {
                    bal.add_spendable_value(value)
                }
            })?;
        }
    }

    // Pending spendable balance for transparent UTXOs is only relevant for min_confirmations > 0;
    // with min_confirmations == 0, zero-conf spends are allowed and therefore the value will
    // appear in the spendable balance and we don't want to double-count it.
    // TODO (#1592): Ability to distinguish between Transparent pending change and pending non-change
    if min_confirmations > 0 {
        let mut stmt_account_unconfirmed_balances = conn.prepare(&format!(
            "SELECT accounts.uuid, u.lock_expiry_height, SUM(u.value_zat),
                (IFNULL(t.tx_index, 1) == 0) AS is_coinbase
             FROM transparent_received_outputs u
             JOIN accounts ON accounts.id = u.account_id
             JOIN transactions t ON t.id_tx = u.transaction_id
             JOIN addresses ON addresses.id = u.address_id
             WHERE (
                 -- the transaction that created the output is mined with not enough confirmations
                (
                    t.mined_height < :target_height
                    AND :target_height - t.mined_height < :min_confirmations
                )
                -- or the tx is unmined but definitely not expired
                OR (
                    t.mined_height IS NULL
                    AND (t.expiry_height = 0 OR t.expiry_height >= :target_height)
                )
             )
             AND u.id NOT IN ({}) -- and the received txo is unspent
             AND ({}) -- exclude likely-spent wallet-internal ephemeral outputs
             GROUP BY accounts.uuid, lock_expiry_height, is_coinbase",
            spent_utxos_clause(params),
            excluding_wallet_internal_ephemeral_outputs("u", "addresses", "t", "accounts"),
        ))?;

        let mut rows = stmt_account_unconfirmed_balances.query(named_params![
            ":target_height": u32::from(target_height),
            ":min_confirmations": min_confirmations,
        ])?;

        while let Some(row) = rows.next()? {
            let account = AccountUuid(row.get(0)?);
            let lock_expiry_height: Option<u32> = row.get(1)?;
            let raw_value = row.get(2)?;
            let value = Zatoshis::from_nonnegative_i64(raw_value).map_err(|_| {
                SqliteClientError::CorruptedData(format!("Negative UTXO value {raw_value:?}"))
            })?;
            let is_coinbase: bool = row.get("is_coinbase")?;

            let add_pending = |bal: &mut Balance| {
                if value <= uneconomic_threshold {
                    bal.add_uneconomic_value(value)
                } else if is_locked_at(lock_expiry_height, target_height) {
                    bal.add_locked_value(value)
                } else {
                    bal.add_pending_spendable_value(value)
                }
            };
            let balance = account_balances
                .entry(account)
                .or_insert(AccountBalance::ZERO);
            if is_coinbase {
                balance.with_unshielded_coinbase_balance_mut(add_pending)?;
            } else {
                balance.with_unshielded_regular_balance_mut(add_pending)?;
            }
        }
    }
    Ok(())
}

/// Marks the given UTXO as having been spent.
///
/// Returns `true` if the UTXO was known to the wallet.
pub(crate) fn mark_transparent_utxo_spent(
    conn: &rusqlite::Transaction,
    spent_in_tx: TxRef,
    outpoint: &OutPoint,
) -> Result<bool, SqliteClientError> {
    let spend_params = named_params![
        ":spent_in_tx": spent_in_tx.0,
        ":prevout_txid": outpoint.hash(),
        ":prevout_idx": outpoint.n(),
    ];
    let mut stmt_mark_transparent_utxo_spent = conn.prepare_cached(
        "INSERT INTO transparent_received_output_spends (transparent_received_output_id, transaction_id)
         SELECT txo.id, :spent_in_tx
         FROM transparent_received_outputs txo
         JOIN transactions t ON t.id_tx = txo.transaction_id
         WHERE t.txid = :prevout_txid
         AND txo.output_index = :prevout_idx
         ON CONFLICT (transparent_received_output_id, transaction_id)
         -- The following UPDATE is effectively a no-op, but we perform it anyway so that the
         -- number of affected rows can be used to determine whether a record existed.
         DO UPDATE SET transaction_id = :spent_in_tx",
    )?;
    let affected_rows = stmt_mark_transparent_utxo_spent.execute(spend_params)?;

    // Since we know that the output is spent, we no longer need to search for
    // it to find out if it has been spent.
    //
    // Both paths that record a received output — `observations::reconcile_output` and
    // `zcash_client_backend`'s `put_received_transparent_output` — queue the outpoint for spend
    // detection AFTER `put_transparent_output` returns, so an entry this deletes on their behalf
    // is put back. That ordering is load-bearing. A spend known only by locator gives the
    // spending transaction a row carrying no transaction data, and this queue is the only thing
    // that goes on to ask for it; the data is what supplies the transaction's own outputs their
    // funding account. Queueing before the output is stored would drop the request silently.
    let mut stmt_remove_spend_detection = conn.prepare_cached(
        "DELETE FROM transparent_spend_search_queue
         WHERE output_index = :prevout_idx
         AND transaction_id IN (
            SELECT id_tx FROM transactions WHERE txid = :prevout_txid
         )",
    )?;
    stmt_remove_spend_detection.execute(named_params![
        ":prevout_txid": outpoint.hash(),
        ":prevout_idx": outpoint.n(),
    ])?;

    // If no rows were affected, we know that we don't actually have the output in
    // `transparent_received_outputs` yet, so we have to record the output as spent
    // so that when we eventually detect the output, we can create the spend record.
    if affected_rows == 0 {
        conn.execute(
            "INSERT INTO transparent_spend_map (
                spending_transaction_id,
                prevout_txid,
                prevout_output_index
            )
            VALUES (:spent_in_tx, :prevout_txid, :prevout_idx)
            ON CONFLICT (spending_transaction_id, prevout_txid, prevout_output_index)
            DO NOTHING",
            spend_params,
        )?;
    }

    Ok(affected_rows > 0)
}

/// Sets the max observed unspent height for all unspent transparent outputs received at the given
/// address to at least the given height (calling this method will not cause the max observed
/// unspent height to decrease).
pub(crate) fn update_observed_unspent_heights<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    address: TransparentAddress,
    checked_at: BlockHeight,
) -> Result<(), SqliteClientError> {
    let chain_tip_height = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    let checked_at = std::cmp::min(checked_at, chain_tip_height);

    let addr_str = address.encode(params);
    debug!(
        "Setting max_observed_unspent_height to {} for address {}",
        checked_at, addr_str
    );

    let mut stmt_update_observed_unspent = conn.prepare(
        "UPDATE transparent_received_outputs AS tro
         SET max_observed_unspent_height = CASE
            WHEN max_observed_unspent_height IS NULL THEN :checked_at
            WHEN max_observed_unspent_height < :checked_at THEN :checked_at
            ELSE max_observed_unspent_height
         END
         WHERE address = :addr_str
         AND tro.id NOT IN (
             SELECT transparent_received_output_id
             FROM transparent_received_output_spends
         )",
    )?;

    stmt_update_observed_unspent.execute(named_params![
        ":addr_str": addr_str,
        ":checked_at": u32::from(checked_at)
    ])?;

    Ok(())
}

/// Sets the max observed unspent height for the unspent transparent output identified by the given
/// outpoint to at least the given height (will not cause the height to decrease). Used to record
/// the result of a [`TransactionDataRequest::GetSpendingTx`] check that found the
/// output unspent.
///
/// [`TransactionDataRequest::GetSpendingTx`]: zcash_client_backend::data_api::TransactionDataRequest::GetSpendingTx
#[cfg(feature = "spend-index")]
pub(crate) fn update_observed_unspent_height_for_outpoint(
    conn: &rusqlite::Transaction,
    outpoint: &OutPoint,
    checked_at: BlockHeight,
) -> Result<(), SqliteClientError> {
    let chain_tip_height = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    let checked_at = std::cmp::min(checked_at, chain_tip_height);

    let mut stmt = conn.prepare(
        "UPDATE transparent_received_outputs AS tro
         SET max_observed_unspent_height = CASE
            WHEN max_observed_unspent_height IS NULL THEN :checked_at
            WHEN max_observed_unspent_height < :checked_at THEN :checked_at
            ELSE max_observed_unspent_height
         END
         FROM transactions t
         WHERE tro.transaction_id = t.id_tx
         AND t.txid = :txid
         AND tro.output_index = :output_index
         AND tro.id NOT IN (
             SELECT transparent_received_output_id
             FROM transparent_received_output_spends
         )",
    )?;

    stmt.execute(named_params![
        ":txid": outpoint.hash(),
        ":output_index": outpoint.n(),
        ":checked_at": u32::from(checked_at)
    ])?;

    Ok(())
}

/// Stores a transparent output that a query of the UTXO set returned as unspent.
///
/// A UTXO query returns the output alone, not the transaction that created it, and it is
/// not evidence of the output's later spend. So this also queues the creating transaction
/// for enhancement, where the wallet does not already hold its data, and queues the output
/// for spend detection. Without the first, the wallet cannot see whether the transaction
/// spent the wallet's own outputs. Without the second, a spend of the output after the last
/// query that returned it goes unnoticed.
pub(crate) fn put_received_transparent_utxo<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    output: &WalletTransparentOutput<AccountUuid>,
) -> Result<(AccountRef, AccountUuid, KeyScope, UtxoId), SqliteClientError> {
    let observed_height = mempool_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    let stored = put_transparent_output(
        conn,
        params,
        gap_limits,
        output,
        BlockHeight::from(observed_height),
        true,
        GapAdvance::Immediate,
    )?;

    super::queue_tx_retrieval(
        conn,
        std::iter::once(TxId::from_bytes(*output.outpoint().hash())),
        None,
    )?;

    let tx_ref = conn.query_row(
        "SELECT transaction_id FROM transparent_received_outputs WHERE id = :utxo_id",
        named_params! { ":utxo_id": stored.3.0 },
        |row| row.get(0).map(TxRef),
    )?;
    queue_transparent_spend_detection(
        conn,
        params,
        *output.recipient_address(),
        tx_ref,
        output.outpoint().n(),
    )?;

    Ok(stored)
}

/// An enumeration of the types of errors that can occur when scheduling an event to happen at a
/// specific time.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SchedulingError {
    /// An error occurred in sampling a time offset using an exponential distribution.
    Distribution(rand_distr::ExpError),
    /// The system attempted to generate an invalid timestamp.
    Time(SystemTimeError),
    /// A generated duration was out of the range of valid integer values for durations.
    OutOfRange(TryFromIntError),
}

impl std::fmt::Display for SchedulingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            SchedulingError::Distribution(e) => {
                write!(f, "Failure in sampling scheduling time: {e}")
            }
            SchedulingError::Time(t) => write!(f, "Invalid system time: {t}"),
            SchedulingError::OutOfRange(t) => write!(f, "Not a valid timestamp or duration: {t}"),
        }
    }
}

impl std::error::Error for SchedulingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self {
            SchedulingError::Distribution(_) => None,
            SchedulingError::Time(t) => Some(t),
            SchedulingError::OutOfRange(i) => Some(i),
        }
    }
}

impl From<rand_distr::ExpError> for SchedulingError {
    fn from(value: rand_distr::ExpError) -> Self {
        SchedulingError::Distribution(value)
    }
}

impl From<SystemTimeError> for SchedulingError {
    fn from(value: SystemTimeError) -> Self {
        SchedulingError::Time(value)
    }
}

impl From<TryFromIntError> for SchedulingError {
    fn from(value: TryFromIntError) -> Self {
        SchedulingError::OutOfRange(value)
    }
}

/// Sample a random timestamp from an exponential distribution such that the expected value of the
/// generated timestamp is `check_interval_seconds` after the provided `from_event` time.
pub(crate) fn next_check_time<R: Rng, D: DerefMut<Target = R>>(
    mut rng: D,
    from_event: SystemTime,
    check_interval_seconds: u32,
) -> Result<SystemTime, SchedulingError> {
    // A λ parameter of 1/check_interval_seconds will result in a distribution with an expected
    // value of `check_interval_seconds`.
    let dist = rand_distr::Exp::new(1.0 / f64::from(check_interval_seconds))?;
    let event_delay = dist.sample(rng.deref_mut()).round() as u64;

    Ok(from_event + Duration::new(event_delay, 0))
}

pub(crate) fn schedule_next_check<P: consensus::Parameters, C: Clock, R: Rng>(
    conn: &rusqlite::Transaction,
    params: &P,
    clock: C,
    mut rng: R,
    address: &TransparentAddress,
    offset_seconds: u32,
) -> Result<Option<SystemTime>, SqliteClientError> {
    let addr_str = address.encode(params);
    let now = clock.now();
    let next_check = next_check_time(&mut rng, now, offset_seconds)?;
    let scheduled_next_check = conn
        .query_row(
            "UPDATE addresses
             SET transparent_receiver_next_check_time = CASE
                WHEN transparent_receiver_next_check_time < :current_time THEN :next_check
                WHEN :next_check <= IFNULL(transparent_receiver_next_check_time, :next_check) THEN :next_check
                ELSE IFNULL(transparent_receiver_next_check_time, :next_check)
             END
             WHERE cached_transparent_receiver_address = :addr_str
             RETURNING transparent_receiver_next_check_time",
            named_params! {
                ":current_time": epoch_seconds(now)?,
                ":addr_str": addr_str,
                ":next_check": epoch_seconds(next_check)?
            },
            |row| row.get::<_, i64>(0),
        )
        .optional()?;

    scheduled_next_check
        .map(decode_epoch_seconds)
        .transpose()
        .map_err(SqliteClientError::from)
}

/// Marks each of the given transparent addresses as having been exposed to an external party
/// at or before its paired block height. For any address whose wallet row already tracks an
/// earlier exposure, that earlier height is retained.
///
/// The operation is atomic: if any address in `exposures` does not match a wallet row, the
/// call returns [`SqliteClientError::AddressNotRecognized`] for the first such address and
/// relies on the enclosing transaction being rolled back by the caller.
pub(crate) fn mark_transparent_addresses_exposed<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    exposures: &[(TransparentAddress, BlockHeight)],
) -> Result<(), SqliteClientError> {
    if exposures.is_empty() {
        return Ok(());
    }

    let mut stmt = conn.prepare_cached(
        "UPDATE addresses
         SET exposed_at_height = MIN(
             IFNULL(exposed_at_height, :height),
             :height
         )
         WHERE cached_transparent_receiver_address = :addr_str",
    )?;

    for (address, exposure_height) in exposures {
        let updated = stmt.execute(named_params! {
            ":height": u32::from(*exposure_height),
            ":addr_str": address.encode(params),
        })?;

        if updated == 0 {
            return Err(SqliteClientError::AddressNotRecognized(*address));
        }
    }

    Ok(())
}

/// Returns the vector of [`TransactionDataRequest`]s that represents the information needed by the
/// wallet backend in order to be able to present a complete view of wallet history and memo data.
///
/// FIXME: the need for these requests will be obviated if transparent spend and output information
/// is added to compact block data.
///
/// `lightwalletd` will return an error for `GetTaddressTxids` requests having an end height
/// greater than the current chain tip height, so we take the chain tip height into account
/// here in order to make this pothole easier for clients of the API to avoid.
pub(crate) fn transaction_data_requests<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    chain_tip_height: BlockHeight,
) -> Result<Vec<TransactionDataRequest>, SqliteClientError> {
    debug!(
        "Generating transaction data requests as of chain tip height {}",
        chain_tip_height
    );

    // Create transaction data requests that can find spends of our received UTXOs.
    //
    // With the `spend-index` feature, the chain-data source can resolve the spend of an
    // individual outpoint directly, so we request spends per-outpoint. Otherwise we fall back to
    // address-based requests (which, so long as address-based transaction data requests are
    // required at all, are served by address-based lookups rather than by querying the spends of
    // the associated outpoints directly).
    #[cfg(feature = "spend-index")]
    let spend_search_requests = {
        // Per-outpoint spend resolution is privacy-preserving (it does not correlate the
        // wallet's addresses to an untrusted server), so unlike the address-based path below
        // there is no need to exclude ephemeral-address outpoints here.
        let mut spend_requests_stmt = conn.prepare_cached(
            "SELECT t.txid, ssq.output_index
             FROM transparent_spend_search_queue ssq
             JOIN transactions t ON t.id_tx = ssq.transaction_id
             JOIN transparent_received_outputs tro
                ON tro.transaction_id = ssq.transaction_id AND tro.output_index = ssq.output_index
             LEFT OUTER JOIN transparent_received_output_spends tros
                ON tros.transparent_received_output_id = tro.id
             WHERE tros.transaction_id IS NULL
             AND (
                 tro.max_observed_unspent_height IS NULL
                 OR tro.max_observed_unspent_height < :chain_tip_height
             )",
        )?;

        spend_requests_stmt
            .query_and_then(
                named_params! {
                    ":chain_tip_height": u32::from(chain_tip_height)
                },
                |row| {
                    let outpoint = OutPoint::new(row.get::<_, [u8; 32]>(0)?, row.get::<_, u32>(1)?);
                    Ok::<TransactionDataRequest, SqliteClientError>(
                        TransactionDataRequest::GetSpendingTx(outpoint),
                    )
                },
            )?
            .collect::<Result<Vec<_>, _>>()?
    };

    #[cfg(not(feature = "spend-index"))]
    let spend_search_requests = {
        let mut spend_requests_stmt = conn.prepare_cached(
            "SELECT
                ssq.address,
                COALESCE(tro.max_observed_unspent_height + 1, t.mined_height) AS block_range_start
             FROM transparent_spend_search_queue ssq
             JOIN transactions t ON t.id_tx = ssq.transaction_id
             JOIN transparent_received_outputs tro
                ON tro.transaction_id = ssq.transaction_id AND tro.output_index = ssq.output_index
             JOIN addresses ON addresses.id = tro.address_id
             LEFT OUTER JOIN transparent_received_output_spends tros
                ON tros.transparent_received_output_id = tro.id
             WHERE tros.transaction_id IS NULL
             AND addresses.key_scope != :ephemeral_key_scope
             AND (
                 tro.max_observed_unspent_height IS NULL
                 OR tro.max_observed_unspent_height < :chain_tip_height
             )
             AND (
                 block_range_start IS NOT NULL
                 OR t.expiry_height > :chain_tip_height
             )",
        )?;

        spend_requests_stmt
            .query_and_then(
                named_params! {
                    ":ephemeral_key_scope": KeyScope::Ephemeral.encode(),
                    ":chain_tip_height": u32::from(chain_tip_height)
                },
                |row| {
                    let address = TransparentAddress::decode(params, &row.get::<_, String>(0)?)?;
                    // If the transaction that creates this UTXO is unmined, then this must be a
                    // mempool transaction so we default to the chain tip for block_range_start
                    let block_range_start = row
                        .get::<_, Option<u32>>(1)?
                        .map(BlockHeight::from)
                        .unwrap_or(chain_tip_height);
                    let max_end_height = block_range_start
                        + default_tx_expiry_delta(BranchId::for_height(params, block_range_start))
                        + 1;
                    Ok::<TransactionDataRequest, SqliteClientError>(
                        TransactionDataRequest::transactions_involving_address(
                            address,
                            block_range_start,
                            Some(std::cmp::min(chain_tip_height + 1, max_end_height)),
                            None,
                            TransactionStatusFilter::Mined,
                            OutputStatusFilter::All,
                        ),
                    )
                },
            )?
            .collect::<Result<Vec<_>, _>>()?
    };

    // Query for transactions that "return" funds to an ephemeral address. By including a block
    // range start equal to the mined height of the transaction, we make it harder to distinguish
    // these requests from the spend detection requests above.
    //
    // Since we don't want to interpret funds that are temporarily held by an ephemeral address in
    // the course of creating ZIP 320 transaction pair as belonging to the wallet, we will perform
    // ephemeral address checks only for addresses that do not have an unexpired transaction
    // associated with them in the database. If, for some reason, the second transaction in a ZIP
    // 320 pair fails to be mined after the first transaction in the pair succeeded, we will begin
    // including the associated ephemeral address in the set to be checked for funds only after
    // the transaction that spends from it has expired.
    let mut ephemeral_check_stmt = conn.prepare_cached(
        "SELECT
            cached_transparent_receiver_address,
            MIN(COALESCE(tro.max_observed_unspent_height + 1, t.mined_height)),
            transparent_receiver_next_check_time
         FROM addresses
         LEFT OUTER JOIN transparent_received_outputs tro ON tro.address_id = addresses.id
         LEFT OUTER JOIN transactions t ON t.id_tx = tro.transaction_id
         WHERE addresses.key_scope = :ephemeral_key_scope
         -- ensure that there is not a pending transaction
         AND NOT EXISTS (
            SELECT 'x'
            FROM transparent_received_outputs tro
            JOIN transactions t ON t.id_tx = tro.transaction_id
            WHERE tro.address_id = addresses.id
            AND t.expiry_height > :chain_tip_height
         )
         GROUP BY addresses.id",
    )?;

    let ephemeral_check_rows = ephemeral_check_stmt.query_and_then(
        named_params! {
            ":ephemeral_key_scope": KeyScope::Ephemeral.encode(),
            ":chain_tip_height": u32::from(chain_tip_height)
        },
        |row| {
            let address = TransparentAddress::decode(params, &row.get::<_, String>(0)?)?;
            let block_range_start = BlockHeight::from(row.get::<_, Option<u32>>(1)?.unwrap_or(0));
            let request_at = row
                .get::<_, Option<i64>>(2)?
                .map(decode_epoch_seconds)
                .transpose()?;

            Ok::<TransactionDataRequest, SqliteClientError>(
                TransactionDataRequest::transactions_involving_address(
                    address,
                    block_range_start,
                    None,
                    request_at,
                    TransactionStatusFilter::All,
                    OutputStatusFilter::Unspent,
                ),
            )
        },
    )?;

    let mut requests = spend_search_requests;
    for request in ephemeral_check_rows {
        requests.push(request?);
    }
    Ok(requests)
}

pub(crate) fn get_transparent_address_metadata<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    gap_limits: &GapLimits,
    account_uuid: AccountUuid,
    address: &TransparentAddress,
) -> Result<Option<TransparentAddressMetadata>, SqliteClientError> {
    let mut metadata = get_transparent_addresses_metadata(
        conn,
        params,
        gap_limits,
        account_uuid,
        core::slice::from_ref(address),
    )?;
    // The list holds one entry, for `address`.
    Ok(metadata.pop().flatten())
}

/// Returns the metadata of each of the given receivers of the account, in order, or `None` for a
/// receiver that the account does not track.
pub(crate) fn get_transparent_addresses_metadata<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    gap_limits: &GapLimits,
    account_uuid: AccountUuid,
    addresses: &[TransparentAddress],
) -> Result<Vec<Option<TransparentAddressMetadata>>, SqliteClientError> {
    let encoded_addresses = addresses
        .iter()
        .map(|address| address.encode(params))
        .collect::<Vec<_>>();
    let addresses_ptr = Rc::new(
        encoded_addresses
            .iter()
            .cloned()
            .map(Value::Text)
            .collect::<Vec<_>>(),
    );
    let mut stmt = conn.prepare_cached(
        "SELECT
            cached_transparent_receiver_address,
            account_id,
            diversifier_index_be,
            key_scope,
            imported_transparent_receiver_pubkey,
            exposed_at_height,
            transparent_receiver_next_check_time,
            imported_transparent_receiver_script,
            accounts.p2sh_ivk_item_cache IS NOT NULL AS has_p2sh_item
         FROM addresses
         JOIN accounts ON addresses.account_id = accounts.id
         WHERE accounts.uuid = :account_uuid
         AND cached_transparent_receiver_address IN rarray(:addresses)",
    )?;
    let tracked = stmt
        .query_and_then(
            named_params![":account_uuid": account_uuid.0, ":addresses": &addresses_ptr],
            |row| {
                let metadata = address_metadata_from_row(conn, gap_limits, row)?;
                Ok::<_, SqliteClientError>((row.get::<_, String>(0)?, metadata))
            },
        )?
        .collect::<Result<HashMap<_, _>, _>>()?;

    // The legacy transparent address of the account, which the wallet may not track; it is
    // needed only for an address that the wallet does not track.
    let legacy_address = if encoded_addresses
        .iter()
        .any(|encoded| !tracked.contains_key(encoded))
    {
        get_legacy_transparent_address(params, conn, account_uuid)?
    } else {
        None
    };
    Ok(addresses
        .iter()
        .zip(&encoded_addresses)
        .map(|(address, encoded)| match tracked.get(encoded) {
            Some(metadata) => Some(metadata.clone()),
            None => match legacy_address {
                Some((legacy_taddr, address_index)) if &legacy_taddr == address => {
                    Some(TransparentAddressMetadata::derived(
                        Scope::External.into(),
                        address_index,
                        Exposure::CannotKnow,
                        None,
                    ))
                }
                _ => None,
            },
        })
        .collect())
}

/// Returns the metadata of the address of `row`, which selects the columns of the `addresses`
/// table that it reads, and `has_p2sh_item` for its account.
fn address_metadata_from_row(
    conn: &rusqlite::Connection,
    gap_limits: &GapLimits,
    row: &Row,
) -> Result<TransparentAddressMetadata, SqliteClientError> {
    let account_id = row.get("account_id").map(AccountRef)?;
    let scope_code = row.get("key_scope")?;
    let derivation = AddressDerivation::from_p2sh_item_presence(row.get("has_p2sh_item")?);

    let next_check_time = row
        .get::<_, Option<i64>>("transparent_receiver_next_check_time")?
        .map(decode_epoch_seconds)
        .transpose()?;

    KeyScope::decode(scope_code).and_then(|key_scope| {
        let address_index =
            address_index_from_diversifier_index_be(row.get("diversifier_index_be")?)?;
        let exposed_at_height = row
            .get::<_, Option<u32>>("exposed_at_height")?
            .map(BlockHeight::from);

        match key_scope.as_transparent().zip(address_index) {
            Some((t_key_scope, address_index)) => {
                let exposure = exposed_at_height.map_or(
                    Ok::<_, SqliteClientError>(Exposure::Unknown),
                    |at_height| {
                        let gap_metadata = match gap_limits.limit_for(t_key_scope) {
                            None => GapMetadata::DerivationUnknown,
                            Some(gap_limit) => {
                                find_gap_start(conn, account_id, t_key_scope, gap_limit)?.map_or(
                                    GapMetadata::GapRecoverable { gap_limit },
                                    |gap_start| {
                                        if let Some(gap_position) =
                                            address_index.index().checked_sub(gap_start.index())
                                        {
                                            GapMetadata::InGap {
                                                gap_position,
                                                gap_limit,
                                            }
                                        } else {
                                            GapMetadata::GapRecoverable { gap_limit }
                                        }
                                    },
                                )
                            }
                        };

                        Ok(Exposure::Exposed {
                            at_height,
                            gap_metadata,
                        })
                    },
                )?;

                derivation.metadata(t_key_scope, address_index, exposure, next_check_time)
            }
            None => {
                let _imported_transparent_receiver_script_bytes: Option<Vec<u8>> =
                    row.get("imported_transparent_receiver_script")?;
                let _pubkey_bytes =
                    row.get::<_, Option<Vec<u8>>>("imported_transparent_receiver_pubkey")?;

                let _standalone_exposure =
                    exposed_at_height.map_or(Exposure::Unknown, |at_height| Exposure::Exposed {
                        at_height,
                        gap_metadata: GapMetadata::DerivationUnknown,
                    });

                #[cfg(feature = "transparent-key-import")]
                {
                    if let Some(ref rs_bytes) = _imported_transparent_receiver_script_bytes {
                        let imported_transparent_receiver_script =
                            script::Redeem::parse(&Code(rs_bytes.clone()))
                                .map_err(SqliteClientError::UnparsableRedeemScript)?;

                        Ok(TransparentAddressMetadata::standalone_script(
                            imported_transparent_receiver_script,
                            _standalone_exposure,
                            next_check_time,
                        ))
                    } else if let Some(ref pubkey_bytes_vec) = _pubkey_bytes {
                        let pubkey_bytes = PublicKeyBytes::try_from(pubkey_bytes_vec.clone())
                            .map_err(|_| SqliteClientError::InvalidStoredPublicKeyLength)?;
                        let pubkey = secp256k1::PublicKey::from_bytes(pubkey_bytes)?;

                        Ok(TransparentAddressMetadata::standalone_p2pkh(
                            pubkey,
                            _standalone_exposure,
                            next_check_time,
                        ))
                    } else {
                        // A Foreign row with neither imported-material column set
                        // is an address imported without key material.
                        Ok(TransparentAddressMetadata::standalone_address(
                            _standalone_exposure,
                            next_check_time,
                        ))
                    }
                }

                #[cfg(not(feature = "transparent-key-import"))]
                {
                    Err(SqliteClientError::StandaloneAddressesNotSupported)
                }
            }
        }
    })
}

/// Attempts to determine the account that received the given transparent output.
///
/// The following three locations in the wallet's key tree are searched:
/// - Transparent receivers that have been generated as part of a Unified Address.
/// - Transparent ephemeral addresses that have been reserved or are within
///   the gap limit from the last reserved address.
/// - "Legacy transparent addresses" (at BIP 44 address index 0 within an account).
///
/// Returns `Ok(None)` if the transparent output's recipient address is not in any of the
/// above locations. This means the wallet considers the output "not interesting".
pub(crate) fn find_account_uuid_for_transparent_address<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    address: &TransparentAddress,
) -> Result<Option<(AccountUuid, KeyScope)>, SqliteClientError> {
    let address_str = address.encode(params);

    if let Some((account_id, key_scope_code)) = conn
        .query_row(
            "SELECT accounts.uuid, addresses.key_scope
             FROM addresses
             JOIN accounts ON accounts.id = addresses.account_id
             WHERE cached_transparent_receiver_address = :address",
            named_params![":address": &address_str],
            |row| Ok((AccountUuid(row.get(0)?), row.get(1)?)),
        )
        .optional()?
    {
        return Ok(Some((account_id, KeyScope::decode(key_scope_code)?)));
    }

    let account_ids = get_account_ids(conn)?;

    // If the UTXO is received at the legacy transparent address (at BIP 44 address
    // index 0 within its particular account, which we specifically ensure is returned
    // from `get_transparent_receivers`), there may be no entry in the addresses table
    // that can be used to tie the address to a particular account. In this case, we
    // look up the legacy address for each account in the wallet, and check whether it
    // matches the address for the received UTXO.
    for &account_id in account_ids.iter() {
        if let Some((legacy_taddr, _)) = get_legacy_transparent_address(params, conn, account_id)?
            && &legacy_taddr == address
        {
            return Ok(Some((account_id, KeyScope::EXTERNAL)));
        }
    }

    Ok(None)
}

/// Returns every transparent receiver the wallet knows of, mapped to the account that controls
/// it and the key scope under which it was derived.
///
/// This is the wallet-wide counterpart of [`find_account_uuid_for_transparent_address`] and
/// searches the same locations: the `addresses` table, which holds the receivers of unified
/// addresses, ephemeral receivers and imported standalone addresses; and the legacy transparent
/// address (BIP 44 address index 0) of each account, which may have no `addresses` row. Where
/// both name the same receiver, the `addresses` row takes precedence.
pub(crate) fn get_receiver_accounts<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
) -> Result<
    HashMap<TransparentAddress, (AccountUuid, Option<TransparentKeyScope>)>,
    SqliteClientError,
> {
    let mut stmt = conn.prepare_cached(
        "SELECT addresses.cached_transparent_receiver_address, accounts.uuid, addresses.key_scope
         FROM addresses
         JOIN accounts ON accounts.id = addresses.account_id
         WHERE addresses.cached_transparent_receiver_address IS NOT NULL",
    )?;

    let mut receivers = stmt
        .query_and_then([], |row| {
            let address_str: String = row.get(0)?;
            let address = TransparentAddress::decode(params, &address_str)?;
            let account_id = AccountUuid(row.get(1)?);
            let key_scope = KeyScope::decode(row.get(2)?)?;
            Ok::<_, SqliteClientError>((address, (account_id, key_scope.as_transparent())))
        })?
        .collect::<Result<HashMap<_, _>, _>>()?;

    for account_id in get_account_ids(conn)? {
        if let Some((legacy_taddr, _)) = get_legacy_transparent_address(params, conn, account_id)? {
            receivers
                .entry(legacy_taddr)
                .or_insert((account_id, KeyScope::EXTERNAL.as_transparent()));
        }
    }

    Ok(receivers)
}

/// Lowers the birthday of the given account to `height`, and queues the range this widens for
/// scanning. Does nothing if the account's birthday is already at or below `height`.
///
/// Involvement mined below an account's birthday means the birthday is wrong: the account was
/// active earlier than the wallet was told, and every height floor derived from the birthday —
/// including the range over which the wallet requests transparent address history — sits too
/// high. Lowering the birthday moves all of them at once, so the birthday is set to `height`
/// itself.
///
/// The range queued for scanning is clamped to Sapling activation, because activity earlier than
/// the recorded birthday implies the account may have history in every pool over the widened
/// range, but no shielded pool exists below activation for it to have history in. Every other
/// writer to the scan queue anchors there for the same reason. Within that range the work is
/// queued at [`ScanPriority::Historic`], and a range already recorded as scanned is queued again,
/// because it was scanned without this account among the keys in use. The same reasoning covers a
/// range recorded as [`ScanPriority::Ignored`], which is why the queued range runs up through
/// [`widened_range_end`] rather than stopping at the previous birthday: lowering leaves no
/// `Ignored` range between the new birthday and the previous one.
///
/// Where the queued range reaches into the chain-tip pruning window, queueing it leaves blocks of
/// the window unscanned, and the lowered birthday can extend the window downward. The window's
/// unscanned ranges are therefore given [`ScanPriority::Anchor`] priority afterwards, so that the
/// wallet re-establishes a usable anchor before it continues the rest of the rescan.
///
/// The note commitment tree sizes stored alongside the birthday are the sizes as of the birthday
/// height, and cannot be determined offline for a height the wallet has not scanned, so they are
/// cleared. They inform the reporting of scan progress, which falls back to estimating from
/// scanned block data when they are absent, and it is that data the queued rescan restores.
pub(crate) fn lower_account_birthday<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    account_uuid: AccountUuid,
    height: BlockHeight,
) -> Result<(), SqliteClientError> {
    let current = conn
        .query_row(
            "SELECT birthday_height FROM accounts WHERE uuid = :uuid",
            named_params! { ":uuid": account_uuid.expose_uuid() },
            |row| row.get::<_, u32>(0).map(BlockHeight::from),
        )
        .optional()?;

    let Some(current) = current.filter(|current| height < *current) else {
        return Ok(());
    };

    conn.execute(
        "UPDATE accounts
         SET birthday_height = :height,
             birthday_sapling_tree_size = NULL,
             birthday_orchard_tree_size = NULL
         WHERE uuid = :uuid AND birthday_height > :height",
        named_params! {
            ":height": u32::from(height),
            ":uuid": account_uuid.expose_uuid(),
        },
    )?;

    // In regtest the Sapling activation height may be unset; the genesis block is then the floor.
    let activation = params
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap_or_else(|| BlockHeight::from(0));
    let queue_from = std::cmp::max(height, activation);

    if queue_from < current {
        let widened = queue_from..widened_range_end(conn, queue_from, current)?;
        queue_rescan(conn, widened)?;

        // This runs after the birthday update above, because the window's lower bound depends
        // on the wallet birthday.
        mark_anchor_priority_window(conn)?;
    }

    Ok(())
}

/// The exclusive upper bound of the range that lowering a birthday to `queue_from` must queue,
/// given that the birthday previously sat at `previous`.
///
/// The bound is `previous`, extended over the [`ScanPriority::Ignored`] coverage that the range
/// reaches, including an entry that begins at `previous` itself. An `Ignored` entry records blocks
/// that the wallet skips because no account's keys reach them. Evidence that puts an account's
/// birthday inside such an entry refutes that for the entry as a whole, so the entry is queued in
/// full: were it queued only up to `previous`, the remainder would survive as `Ignored` coverage
/// above the previous birthday, which [`suggest_scan_ranges`] never offers and which nothing
/// afterwards revisits, because the birthday no longer sits above it.
///
/// [`suggest_scan_ranges`]: crate::wallet::scanning::suggest_scan_ranges
fn widened_range_end(
    conn: &rusqlite::Transaction<'_>,
    queue_from: BlockHeight,
    previous: BlockHeight,
) -> Result<BlockHeight, SqliteClientError> {
    let mut end = previous;

    // Each round takes in the `Ignored` entries that the range now reaches; the bound rises
    // strictly, and the queue is finite, so the loop terminates. A second round is reached only
    // where `Ignored` entries lie adjacent to one another, which records one skipped region in
    // more than one row.
    while let Some(extended) = conn
        .query_row(
            "SELECT MAX(block_range_end) FROM scan_queue
             WHERE priority = :ignored
             AND block_range_start <= :end
             AND block_range_end > :start",
            named_params! {
                ":ignored": priority_code(&ScanPriority::Ignored),
                ":start": u32::from(queue_from),
                ":end": u32::from(end),
            },
            |row| row.get::<_, Option<u32>>(0),
        )?
        .map(BlockHeight::from)
        .filter(|extended| *extended > end)
    {
        end = extended;
    }

    Ok(end)
}

/// Whether recording a transparent output should also extend the gap of preallocated addresses
/// for each key scope the containing transaction involves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GapAdvance {
    /// Extend the gap as part of recording the output.
    Immediate,
    /// Leave the gap to the caller, which is already deriving successive gap windows and would
    /// otherwise re-enter that process once per recognized output.
    Deferred,
}

/// Add a transparent output relevant to this wallet to the database.
///
/// `output_height` may be None if this is an ephemeral output from a
/// transaction we created, that we do not yet know to have been mined.
#[allow(clippy::too_many_arguments)]
pub(crate) fn put_transparent_output<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    output: &WalletTransparentOutput<AccountUuid>,
    observation_height: BlockHeight,
    known_unspent: bool,
    gap_advance: GapAdvance,
) -> Result<(AccountRef, AccountUuid, KeyScope, UtxoId), SqliteClientError> {
    let addr_str = output.recipient_address().encode(params);

    // Unlike the shielded pools, we only can receive transparent outputs on addresses for which we
    // have an `addresses` table entry, so we can just query for that here.
    let (address_id, account_id, account_uuid, key_scope_code) = conn
        .query_row(
            "SELECT addresses.id, account_id, accounts.uuid, key_scope
             FROM addresses
             JOIN accounts ON accounts.id = addresses.account_id
             WHERE cached_transparent_receiver_address = :transparent_address",
            named_params! {":transparent_address": addr_str},
            |row| {
                Ok((
                    row.get("id").map(AddressRef)?,
                    row.get("account_id").map(AccountRef)?,
                    row.get("uuid").map(AccountUuid)?,
                    row.get("key_scope")?,
                ))
            },
        )
        .optional()?
        .ok_or(SqliteClientError::AddressNotRecognized(
            *output.recipient_address(),
        ))?;

    let key_scope = KeyScope::decode(key_scope_code)?;

    let output_height = output.mined_height().map(u32::from);

    // Check whether we have an entry in the blocks table for the output height;
    // if not, the transaction will be updated with its mined height when the
    // associated block is scanned.
    let block = match output_height {
        Some(height) => conn
            .query_row(
                "SELECT height FROM blocks WHERE height = :height",
                named_params![":height": height],
                |row| row.get::<_, u32>(0),
            )
            .optional()?,
        None => None,
    };

    let id_tx = conn.query_row(
        "INSERT INTO transactions (txid, block, mined_height, min_observed_height)
         VALUES (:txid, :block, :mined_height, :observation_height)
         ON CONFLICT (txid) DO UPDATE
         SET block = IFNULL(block, :block),
             -- A NULL :mined_height means the height is unknown to the caller (e.g. the
             -- output was observed in the mempool), not that the transaction is unmined;
             -- it must not discard a previously-recorded mined height. Un-mining is the
             -- responsibility of `truncate_to_height`.
             mined_height = IFNULL(:mined_height, mined_height),
             min_observed_height = MIN(min_observed_height, :observation_height),
             confirmed_unmined_at_height = CASE
                WHEN :mined_height IS NOT NULL THEN NULL
                ELSE confirmed_unmined_at_height
             END
         RETURNING id_tx",
        named_params![
           ":txid": &output.outpoint().hash().to_vec(),
           ":block": block,
           ":mined_height": output_height,
           ":observation_height": output_height.map_or_else(
               || u32::from(observation_height),
               |h| std::cmp::min(h, u32::from(observation_height))
           )
        ],
        |row| row.get::<_, i64>(0),
    )?;

    let spent_height = conn
        .query_row(
            "SELECT t.mined_height
             FROM transactions t
             JOIN transparent_received_output_spends ts ON ts.transaction_id = t.id_tx
             JOIN transparent_received_outputs tro ON tro.id = ts.transparent_received_output_id
             WHERE tro.transaction_id = :transaction_id
             AND tro.output_index = :output_index",
            named_params![
                ":transaction_id": id_tx,
                ":output_index": output.outpoint().n(),
            ],
            |row| {
                row.get::<_, Option<u32>>(0)
                    .map(|o| o.map(BlockHeight::from))
            },
        )
        .optional()?
        .flatten();

    // The max observed unspent height is either the spending transaction's mined height - 1, or
    // the current chain tip height if the UTXO was received via a path that confirmed that it was
    // unspent, such as by querying the UTXO set of the network.
    let max_observed_unspent = match spent_height {
        Some(h) => Some(h - 1),
        None => {
            if known_unspent {
                chain_tip_height(conn)?
            } else {
                None
            }
        }
    };

    let mut stmt_upsert_transparent_output = conn.prepare_cached(
        "INSERT INTO transparent_received_outputs (
            transaction_id, output_index,
            account_id, address_id, address, script,
            value_zat, max_observed_unspent_height
        )
        VALUES (
            :transaction_id, :output_index,
            :account_id, :address_id, :address, :script,
            :value_zat, :max_observed_unspent_height
        )
        ON CONFLICT (transaction_id, output_index) DO UPDATE
        SET account_id = :account_id,
            address_id = :address_id,
            address = :address,
            script = :script,
            value_zat = :value_zat,
            max_observed_unspent_height = IFNULL(:max_observed_unspent_height, max_observed_unspent_height)
        RETURNING id",
    )?;

    let addr_str = output.recipient_address().encode(params);
    let sql_args = named_params![
        ":transaction_id": id_tx,
        ":output_index": output.outpoint().n(),
        ":account_id": account_id.0,
        ":address_id": address_id.0,
        ":address": &addr_str,
        ":script": &output.txout().script_pubkey().0.0,
        ":value_zat": &i64::from(ZatBalance::from(output.txout().value())),
        ":max_observed_unspent_height": max_observed_unspent.map(u32::from),
    ];

    let utxo_id = stmt_upsert_transparent_output
        .query_row(sql_args, |row| row.get::<_, i64>(0).map(UtxoId))?;

    // If we have a record of the output already having been spent, then mark it as spent using the
    // stored reference to the spending transaction. The spend may have been recorded by either
    // route: against a transaction the wallet stores, or -- for a spend observed while scanning a
    // block, whose spending transaction the wallet has no other reason to store -- by locator.
    let spending_tx_ref = conn
        .query_row(
            "SELECT ts.spending_transaction_id
             FROM transparent_spend_map ts
             JOIN transactions t ON t.id_tx = ts.spending_transaction_id
             WHERE ts.prevout_txid = :prevout_txid
             AND ts.prevout_output_index = :prevout_idx
             ORDER BY t.mined_height NULLS LAST LIMIT 1",
            named_params![
                ":prevout_txid": output.outpoint().hash().as_slice(),
                ":prevout_idx": output.outpoint().n()
            ],
            |row| row.get::<_, i64>(0).map(TxRef),
        )
        .optional()?
        .map(Ok)
        .or_else(|| {
            super::find_or_create_spending_tx_for_outpoint(conn, output.outpoint()).transpose()
        })
        .transpose()?;

    if let Some(spending_transaction_id) = spending_tx_ref {
        let link = || mark_transparent_utxo_spent(conn, spending_transaction_id, output.outpoint());

        // Linking the spend establishes that a wallet account funded the spending transaction,
        // which is what makes that transaction's own outputs the wallet's sends. It was stored
        // before this output was recognized, so nothing could record them then, and nothing
        // revisits a stored transaction on its own.
        #[cfg(feature = "transparent-inputs")]
        crate::wallet::attribution::link_spend(conn, params, spending_transaction_id, link)?;
        #[cfg(not(feature = "transparent-inputs"))]
        link()?;
    }

    // The wallet was paid at this address when the transaction was mined, so it was active then.
    // This covers recognition from either direction: a transaction stored or scanned against an
    // address the wallet already held, and an address added afterwards that reconciliation
    // matched against a transaction already stored.
    if let Some(height) = output_height.map(BlockHeight::from) {
        lower_account_birthday(conn, params, account_uuid, height)?;
    }

    #[cfg(feature = "transparent-inputs")]
    {
        let involvement_height = output_height.map_or(observation_height, BlockHeight::from);
        match gap_advance {
            GapAdvance::Immediate => update_gap_limits(
                conn,
                params,
                gap_limits,
                TxId::from_bytes(*output.outpoint().hash()),
                involvement_height,
            )?,
            GapAdvance::Deferred => {
                mark_addresses_involved(
                    conn,
                    TxId::from_bytes(*output.outpoint().hash()),
                    involvement_height,
                )?;
            }
        }
    }

    Ok((account_id, account_uuid, key_scope, utxo_id))
}

/// Adds a request to retrieve transactions involving the specified address to the transparent
/// spend search queue. Note that such requests are _not_ for data related to `tx_ref`, but instead
/// a request to find where the UTXO with the outpoint `(tx_ref, output_index)` is spent.
///
/// ### Parameters
/// - `receiving_address`: The address that received the UTXO.
/// - `tx_ref`: The transaction in which the UTXO was received.
/// - `output_index`: The index of the output within `vout` of the specified transaction.
pub(crate) fn queue_transparent_spend_detection<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    receiving_address: TransparentAddress,
    tx_ref: TxRef,
    output_index: u32,
) -> Result<(), SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO transparent_spend_search_queue
         (address, transaction_id, output_index)
         VALUES
         (:address, :transaction_id, :output_index)
         ON CONFLICT (transaction_id, output_index) DO NOTHING",
    )?;

    let addr_str = receiving_address.encode(params);
    stmt.execute(named_params! {
        ":address": addr_str,
        ":transaction_id": tx_ref.0,
        ":output_index": output_index
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use secrecy::Secret;
    use transparent::{
        address::TransparentAddress,
        bundle::{OutPoint, TxOut},
    };
    use zcash_client_backend::{
        data_api::{
            Account as _, AddressSource, TransactionDataRequest, WalletRead, WalletWrite,
            testing::TestBuilder,
        },
        wallet::{Exposure, TransparentAddressMetadata, WalletTransparentOutput},
    };
    use zcash_primitives::block::BlockHash;
    use zip32::DiversifierIndex;

    use crate::{
        GapLimits, WalletDb,
        error::SqliteClientError,
        testing::{BlockCache, db::TestDbFactory},
        wallet::{
            encoding::{KeyScope, ReceiverFlags, encode_diversifier_index_be},
            get_account_ref,
            transparent::{ephemeral, find_gap_start, reserve_next_n_addresses},
            upsert_address,
        },
    };
    use rusqlite::named_params;
    use zcash_keys::{
        address::{Address, TransparentReceiver, UnifiedAddress},
        encoding::AddressCodec,
        keys::{
            ReceiverRequirement, UnifiedAddressRequest,
            transparent::{NonHardenedChildIndex, TransparentKeyScope},
        },
    };
    use zcash_protocol::value::Zatoshis;
    #[cfg(feature = "transparent-key-import")]
    use {
        proptest::prelude::*,
        secp256k1::{PublicKey, SecretKey},
        std::collections::HashSet,
        zcash_client_backend::data_api::testing::TestState,
        zcash_client_backend::data_api::{AccountBirthday, chain::ChainState},
        zcash_protocol::consensus::{NetworkUpgrade, Parameters},
        zcash_protocol::local_consensus::LocalNetwork,
    };

    #[cfg(not(feature = "spend-index"))]
    use crate::TxRef;

    #[test]
    fn put_received_transparent_utxo() {
        zcash_client_backend::data_api::testing::transparent::put_received_transparent_utxo(
            TestDbFactory::default(),
        );
    }

    #[test]
    fn put_received_unmined_utxo_uses_mempool_height_expiry_delta() {
        zcash_client_backend::data_api::testing::transparent::put_received_unmined_utxo_uses_mempool_height_expiry_delta(
            TestDbFactory::default(),
        );
    }

    #[test]
    fn scan_full_block_persists_transparent_outputs() {
        zcash_client_backend::data_api::testing::transparent::scan_full_block_persists_transparent_outputs(
            TestDbFactory::default(),
        );
    }

    #[test]
    fn put_blocks_rolls_back_transparent_outputs() {
        zcash_client_backend::data_api::testing::transparent::put_blocks_rolls_back_transparent_outputs(
            TestDbFactory::default(),
        );
    }

    #[test]
    fn scan_full_block_detects_transparent_spend() {
        zcash_client_backend::data_api::testing::transparent::scan_full_block_detects_transparent_spend(
            TestDbFactory::default(),
        );
    }

    #[test]
    fn scan_full_block_detects_out_of_order_transparent_spend() {
        zcash_client_backend::data_api::testing::transparent::scan_full_block_detects_out_of_order_transparent_spend(
            TestDbFactory::default(),
        );
    }

    #[test]
    fn scan_detects_transparent_spend() {
        zcash_client_backend::data_api::testing::transparent::scan_detects_transparent_spend(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn scan_detects_out_of_order_transparent_spend() {
        zcash_client_backend::data_api::testing::transparent::scan_detects_out_of_order_transparent_spend(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    /// Re-storing a transparent output with an unknown mined height (`None`) must not discard
    /// the mined height already recorded for its transaction. A `None` height means "we do not
    /// yet know this to have been mined" — for example, an output re-observed via the mempool
    /// or a transaction fetched from a backend that could not locate it on the best chain — and
    /// carries no evidence that a previously-recorded height is wrong. (Genuine un-mining is the
    /// responsibility of `truncate_to_height`.)
    #[test]
    fn put_received_transparent_utxo_preserves_mined_height() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = st.test_account().unwrap().id();
        let birthday = st.test_account().unwrap().birthday().height();
        let taddr = *st
            .wallet()
            .get_last_generated_address_matching(
                account_id,
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap()
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .unwrap();

        let mined_at = birthday + 100;
        st.wallet_mut().update_chain_tip(mined_at + 10).unwrap();

        let outpoint = OutPoint::fake();
        let txout = TxOut::new(Zatoshis::const_from_u64(100_000), taddr.script().into());

        // Store the output as mined at `mined_at`.
        let mined_utxo = WalletTransparentOutput::from_parts(
            outpoint.clone(),
            txout.clone(),
            Some(mined_at),
            Some(account_id),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&mined_utxo)
            .unwrap();

        let mined_height: Option<u32> = st
            .wallet()
            .db()
            .conn
            .query_row(
                "SELECT mined_height FROM transactions WHERE txid = :txid",
                rusqlite::named_params! { ":txid": outpoint.hash().to_vec() },
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(mined_height, Some(u32::from(mined_at)));

        // Re-store the same output with an unknown mined height.
        let unknown_height_utxo = WalletTransparentOutput::from_parts(
            outpoint.clone(),
            txout,
            None,
            Some(account_id),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&unknown_height_utxo)
            .unwrap();

        // The previously-recorded mined height must be preserved.
        let mined_height: Option<u32> = st
            .wallet()
            .db()
            .conn
            .query_row(
                "SELECT mined_height FROM transactions WHERE txid = :txid",
                rusqlite::named_params! { ":txid": outpoint.hash().to_vec() },
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(mined_height, Some(u32::from(mined_at)));
    }

    /// An output that a UTXO query returns has its creating transaction queued for
    /// enhancement, and is itself queued for spend detection. Once the chain moves past the
    /// last height at which a query saw the output unspent, the wallet asks for its spend.
    #[test]
    fn put_received_transparent_utxo_queues_enhancement_and_spend_detection() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = st.test_account().unwrap().id();
        let birthday = st.test_account().unwrap().birthday().height();
        let taddr = *st
            .wallet()
            .get_last_generated_address_matching(
                account_id,
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap()
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .unwrap();

        let mined_at = birthday + 100;
        st.wallet_mut().update_chain_tip(mined_at + 10).unwrap();

        let outpoint = OutPoint::fake();
        let utxo = WalletTransparentOutput::from_parts(
            outpoint.clone(),
            TxOut::new(Zatoshis::const_from_u64(100_000), taddr.script().into()),
            Some(mined_at),
            Some(account_id),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();

        let requests = st.wallet().transaction_data_requests().unwrap();
        assert!(requests.contains(&TransactionDataRequest::Enhancement(
            zcash_protocol::TxId::from_bytes(*outpoint.hash())
        )));

        // While the chain tip is the height at which the query saw the output unspent,
        // there is nothing to ask about its spend.
        let asks_for_spend = |requests: &[TransactionDataRequest]| {
            requests.iter().any(|request| match request {
                #[cfg(feature = "spend-index")]
                TransactionDataRequest::GetSpendingTx(spent) => *spent == outpoint,
                TransactionDataRequest::TransactionsInvolvingAddress(involving) => {
                    involving.address() == taddr
                }
                _ => false,
            })
        };
        assert!(!asks_for_spend(&requests));

        st.wallet_mut().update_chain_tip(mined_at + 20).unwrap();
        let requests = st.wallet().transaction_data_requests().unwrap();
        assert!(asks_for_spend(&requests));
    }

    /// Without `spend-index`, the wallet asks about the spend of a queued output only when that
    /// output itself is eligible. An eligible output of the same transaction at another address
    /// does not make the queued output's address eligible.
    #[test]
    #[cfg(not(feature = "spend-index"))]
    fn spend_search_requests_match_the_queued_outpoint() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = st.test_account().unwrap().id();
        let birthday = st.test_account().unwrap().birthday().height();
        let mined_at = birthday + 100;
        let stored_at = mined_at + 10;
        st.wallet_mut().update_chain_tip(stored_at).unwrap();

        let observed_now = *st
            .wallet()
            .get_last_generated_address_matching(
                account_id,
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap()
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .unwrap();
        let observed_before = *st
            .wallet_mut()
            .get_next_available_address(account_id, UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .unwrap()
            .0
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .unwrap();
        assert_ne!(observed_now, observed_before);

        let params = *st.network();
        let tx = st.wallet_mut().db_mut().conn.transaction().unwrap();
        for (output_index, address) in [(0, observed_now), (1, observed_before)] {
            let output = WalletTransparentOutput::from_parts(
                OutPoint::new([7; 32], output_index),
                TxOut::new(Zatoshis::const_from_u64(100_000), address.script().into()),
                Some(mined_at),
                Some(account_id),
                Some(TransparentKeyScope::EXTERNAL),
                None,
            )
            .unwrap();
            let (_, _, _, utxo_id) = super::put_transparent_output(
                &tx,
                &params,
                &GapLimits::default(),
                &output,
                stored_at,
                true,
                super::GapAdvance::Immediate,
            )
            .unwrap();
            let tx_ref = tx
                .query_row(
                    "SELECT transaction_id FROM transparent_received_outputs WHERE id = :utxo_id",
                    named_params! { ":utxo_id": utxo_id.0 },
                    |row| row.get(0).map(TxRef),
                )
                .unwrap();
            super::queue_transparent_spend_detection(&tx, &params, address, tx_ref, output_index)
                .unwrap();
        }
        tx.commit().unwrap();

        // At the new tip, the address of output 0 is seen with output 0 unspent, so its spend
        // cannot be searched for yet. Output 1 was last seen unspent below the tip, so its spend
        // can be.
        let tip = stored_at + 5;
        st.wallet_mut().update_chain_tip(tip).unwrap();
        let tx = st.wallet_mut().db_mut().conn.transaction().unwrap();
        super::update_observed_unspent_heights(&tx, &params, observed_now, tip).unwrap();
        tx.commit().unwrap();

        let requested = |address: TransparentAddress| {
            st.wallet()
                .transaction_data_requests()
                .unwrap()
                .iter()
                .any(|request| {
                    matches!(
                        request,
                        TransactionDataRequest::TransactionsInvolvingAddress(involving)
                            if involving.address() == address
                    )
                })
        };
        assert!(requested(observed_before));
        assert!(!requested(observed_now));
    }

    /// `v_tx_outputs.to_address` must report the transparent receiver at which a transparent
    /// output was received — not the unified address that contains that receiver — and for an
    /// output the wallet itself created, the recipient address recorded at transaction
    /// construction time is authoritative.
    ///
    /// Both properties regressed when the view began resolving received outputs through
    /// `addresses.address`, which holds the unified encoding for external-scope rows: a
    /// payment to one of the wallet's own transparent addresses was reported with the
    /// receiving account's unified address as its recipient, because the received-output row
    /// carried the unified encoding and the `MAX(to_address)` merge preferred it to the
    /// transparent encoding recorded in `sent_notes` (`'u' > 't'` in byte order). See
    /// zcash/librustzcash#2845.
    #[test]
    fn v_tx_outputs_reports_transparent_receiver_for_transparent_outputs() {
        use transparent::bundle::{OutPoint, TxOut};
        use zcash_client_backend::{
            data_api::WalletRead as _,
            wallet::{Recipient, WalletTransparentOutput},
        };
        use zcash_keys::{encoding::AddressCodec as _, keys::UnifiedAddressRequest};
        use zcash_protocol::value::Zatoshis;

        use crate::{TxRef, wallet::put_sent_output};

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = st.test_account().unwrap().id();
        let birthday = st.test_account().unwrap().birthday().height();
        let params = st.wallet().db().params;
        let taddr = *st
            .wallet()
            .get_last_generated_address_matching(
                account_id,
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap()
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .unwrap();
        let taddr_str = taddr.encode(&params);

        let mined_at = birthday + 100;
        st.wallet_mut().update_chain_tip(mined_at + 10).unwrap();

        // Receive an output at the transparent receiver of the account's unified address.
        let outpoint = OutPoint::fake();
        let value = Zatoshis::const_from_u64(100_000);
        let utxo = WalletTransparentOutput::from_parts(
            outpoint.clone(),
            TxOut::new(value, taddr.script().into()),
            Some(mined_at),
            Some(account_id),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();

        let to_address = |conn: &rusqlite::Connection| -> Option<String> {
            conn.query_row(
                "SELECT to_address FROM v_tx_outputs WHERE txid = :txid",
                rusqlite::named_params! { ":txid": outpoint.hash().to_vec() },
                |row| row.get(0),
            )
            .unwrap()
        };

        assert_eq!(
            to_address(st.wallet().conn()).as_deref(),
            Some(taddr_str.as_str()),
            "a received transparent output must be reported at its transparent receiver, \
             not at the unified address containing it",
        );

        // Record the send side of the same output, as transaction-data processing does when
        // the wallet discovers that it funded a transaction paying its own transparent
        // address.
        let id_tx: i64 = st
            .wallet()
            .conn()
            .query_row(
                "SELECT id_tx FROM transactions WHERE txid = :txid",
                rusqlite::named_params! { ":txid": outpoint.hash().to_vec() },
                |row| row.get(0),
            )
            .unwrap();
        let conn_tx = st.wallet_mut().conn_mut().transaction().unwrap();
        put_sent_output(
            &conn_tx,
            &params,
            account_id,
            TxRef(id_tx),
            outpoint.n() as usize,
            &Recipient::InternalTransparent {
                receiving_account: account_id,
                recipient_address: taddr,
            },
            value,
            None,
        )
        .unwrap();
        conn_tx.commit().unwrap();

        assert_eq!(
            to_address(st.wallet().conn()).as_deref(),
            Some(taddr_str.as_str()),
            "the transparent address the wallet paid must not be shadowed by the unified \
             address of the receiving account",
        );
    }

    /// `v_tx_outputs` must emit the `diversifier_index_be` of the receiving address for
    /// outputs received by the wallet, as its documentation has promised since the column
    /// was introduced. The outer merge projection previously dropped it, so the documented
    /// column did not exist in the view's output at all. See zcash/librustzcash#2863.
    #[test]
    fn v_tx_outputs_exposes_diversifier_index() {
        use transparent::bundle::{OutPoint, TxOut};
        use zcash_client_backend::{
            data_api::WalletRead as _,
            wallet::{Recipient, WalletTransparentOutput},
        };
        use zcash_keys::{encoding::AddressCodec as _, keys::UnifiedAddressRequest};
        use zcash_protocol::value::Zatoshis;

        use crate::{TxRef, wallet::put_sent_output};

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = st.test_account().unwrap().id();
        let birthday = st.test_account().unwrap().birthday().height();
        let params = st.wallet().db().params;
        let taddr = *st
            .wallet()
            .get_last_generated_address_matching(
                account_id,
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap()
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .unwrap();
        let taddr_str = taddr.encode(&params);

        let mined_at = birthday + 100;
        st.wallet_mut().update_chain_tip(mined_at + 10).unwrap();

        let outpoint = OutPoint::fake();
        let value = Zatoshis::const_from_u64(100_000);
        let utxo = WalletTransparentOutput::from_parts(
            outpoint.clone(),
            TxOut::new(value, taddr.script().into()),
            Some(mined_at),
            Some(account_id),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();

        let expected: Vec<u8> = st
            .wallet()
            .conn()
            .query_row(
                "SELECT diversifier_index_be FROM addresses
                 WHERE cached_transparent_receiver_address = :addr",
                rusqlite::named_params! { ":addr": taddr_str },
                |row| row.get(0),
            )
            .unwrap();

        let div_idx = |conn: &rusqlite::Connection| -> Option<Vec<u8>> {
            conn.query_row(
                "SELECT diversifier_index_be FROM v_tx_outputs WHERE txid = :txid",
                rusqlite::named_params! { ":txid": outpoint.hash().to_vec() },
                |row| row.get(0),
            )
            .unwrap()
        };

        assert_eq!(
            div_idx(st.wallet().conn()),
            Some(expected.clone()),
            "a received output must carry the diversifier index of its receiving address",
        );

        // Recording the send side of the same output must not displace the index: the
        // received arm's non-NULL value survives the merge.
        let id_tx: i64 = st
            .wallet()
            .conn()
            .query_row(
                "SELECT id_tx FROM transactions WHERE txid = :txid",
                rusqlite::named_params! { ":txid": outpoint.hash().to_vec() },
                |row| row.get(0),
            )
            .unwrap();
        let conn_tx = st.wallet_mut().conn_mut().transaction().unwrap();
        put_sent_output(
            &conn_tx,
            &params,
            account_id,
            TxRef(id_tx),
            outpoint.n() as usize,
            &Recipient::InternalTransparent {
                receiving_account: account_id,
                recipient_address: taddr,
            },
            value,
            None,
        )
        .unwrap();
        conn_tx.commit().unwrap();

        assert_eq!(
            div_idx(st.wallet().conn()),
            Some(expected),
            "the receiving address's diversifier index must survive the sent/received merge",
        );
    }

    #[test]
    fn transparent_balance_across_shielding() {
        zcash_client_backend::data_api::testing::transparent::transparent_balance_across_shielding(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn shielding_many_transparent_utxos() {
        zcash_client_backend::data_api::testing::transparent::shielding_many_transparent_utxos(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn get_spendable_transparent_outputs_for_addresses() {
        zcash_client_backend::data_api::testing::transparent::get_spendable_transparent_outputs_for_addresses(
            TestDbFactory::default(),
        );
    }

    #[test]
    fn shielding_transparent_input_cap() {
        zcash_client_backend::data_api::testing::transparent::shielding_transparent_input_cap(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn propose_t2t_shielded_only_is_insufficient() {
        zcash_client_backend::data_api::testing::transparent::propose_t2t_shielded_only_is_insufficient(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn propose_t2t_any_account_taddr() {
        zcash_client_backend::data_api::testing::transparent::propose_t2t_any_account_taddr(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn propose_t2t_from_addresses() {
        zcash_client_backend::data_api::testing::transparent::propose_t2t_from_addresses(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn reserve_next_n_internal_addresses_gap_limit() {
        zcash_client_backend::data_api::testing::transparent::reserve_next_n_internal_addresses_gap_limit(
            TestDbFactory::default(),
            BlockCache::new(),
            |e, _, expected_bad_index| {
                matches!(
                    e,
                    SqliteClientError::ReachedGapLimit(scope, bad_index)
                    if scope == &TransparentKeyScope::INTERNAL && bad_index == &expected_bad_index
                )
            },
        );
    }

    #[test]
    fn propose_t2t_with_transparent_change() {
        zcash_client_backend::data_api::testing::transparent::propose_t2t_with_transparent_change(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn propose_t2t_transparent_change_exact_match() {
        zcash_client_backend::data_api::testing::transparent::propose_t2t_transparent_change_exact_match(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn propose_t2shielded_requires_transparent_regather() {
        zcash_client_backend::data_api::testing::transparent::propose_t2shielded_requires_transparent_regather(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn propose_transfer_transparent_input_cap() {
        zcash_client_backend::data_api::testing::transparent::propose_transfer_transparent_input_cap(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn value_bounded_transparent_gather() {
        zcash_client_backend::data_api::testing::transparent::value_bounded_transparent_gather(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn transparent_balance_spendability() {
        zcash_client_backend::data_api::testing::transparent::transparent_balance_spendability(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn transparent_coinbase_balance_split() {
        zcash_client_backend::data_api::testing::transparent::transparent_coinbase_balance_split(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn transparent_coinbase_balance_dust() {
        zcash_client_backend::data_api::testing::transparent::transparent_coinbase_balance_dust(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn transparent_dust_threshold_follows_marginal_fee_at_target_height() {
        zcash_client_backend::data_api::testing::transparent::transparent_dust_threshold_follows_marginal_fee_at_target_height(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn gap_limits() {
        zcash_client_backend::data_api::testing::transparent::gap_limits(
            TestDbFactory::default(),
            BlockCache::new(),
            GapLimits::default(),
        );
    }

    /// Every unified address that gap-limit generation stores keeps the transparent receiver
    /// cached for its row, and the row's receiver flags record that receiver.
    #[test]
    fn store_address_range_retains_transparent_receiver() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();

        let mut stmt = st
            .wallet()
            .db()
            .conn
            .prepare(
                "SELECT address, cached_transparent_receiver_address, receiver_flags
                 FROM addresses
                 WHERE key_scope = :external_scope
                   AND transparent_child_index IS NOT NULL",
            )
            .unwrap();
        let rows: Vec<(String, Option<String>, i64)> = stmt
            .query_map(
                named_params! { ":external_scope": KeyScope::EXTERNAL.encode() },
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();

        // The account has shielded keys, so every gap-limit row is a unified address.
        assert!(!rows.is_empty());
        for (address, cached_taddr, flags) in rows {
            let ua = UnifiedAddress::decode(&network, &address).unwrap();
            assert!(ua.has_orchard() || ua.has_sapling());
            assert_eq!(
                ua.transparent()
                    .and_then(TransparentReceiver::legacy)
                    .map(|taddr| taddr.encode(&network)),
                cached_taddr,
                "address {address} omits its cached transparent receiver"
            );
            assert!(
                ReceiverFlags::from_bits_retain(flags).contains(ReceiverFlags::P2PKH),
                "receiver flags of {address} omit P2PKH"
            );
        }
    }

    /// `list_addresses` reports the transparent receiver that the wallet tracks at the index of
    /// an exposed unified address that omits it, as a transparent address of its own.
    #[test]
    fn list_addresses_reports_tracked_transparent_receiver() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account_uuid = st.test_account().unwrap().id();
        let network = *st.network();

        // The unexposed external rows that gap-limit generation stored, each with a cached
        // transparent receiver.
        let mut stmt = st
            .wallet()
            .db()
            .conn
            .prepare(
                "SELECT transparent_child_index FROM addresses
                 WHERE key_scope = :external_scope
                   AND exposed_at_height IS NULL
                   AND transparent_child_index IS NOT NULL
                 ORDER BY transparent_child_index",
            )
            .unwrap();
        let unexposed: Vec<u32> = stmt
            .query_map(
                named_params! { ":external_scope": KeyScope::EXTERNAL.encode() },
                |r| r.get(0),
            )
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        drop(stmt);

        // Expose a shielded-only address at one of those indices.
        let shielded_only = UnifiedAddressRequest::unsafe_custom(
            ReceiverRequirement::Allow,
            ReceiverRequirement::Allow,
            ReceiverRequirement::Omit,
        );
        let (index, ua) = unexposed
            .into_iter()
            .find_map(|i| {
                st.wallet_mut()
                    .get_address_for_index(account_uuid, DiversifierIndex::from(i), shielded_only)
                    .unwrap()
                    .map(|ua| (DiversifierIndex::from(i), ua))
            })
            .expect("some unexposed index is a valid Sapling diversifier index");
        assert!(!ua.has_transparent());

        let cached_taddr: String = st
            .wallet()
            .db()
            .conn
            .query_row(
                "SELECT cached_transparent_receiver_address FROM addresses
                 WHERE key_scope = :external_scope AND diversifier_index_be = :di_be",
                named_params! {
                    ":external_scope": KeyScope::EXTERNAL.encode(),
                    ":di_be": encode_diversifier_index_be(index),
                },
                |r| r.get(0),
            )
            .unwrap();
        let taddr = TransparentAddress::decode(&network, &cached_taddr).unwrap();

        let listed = st.wallet().list_addresses(account_uuid).unwrap();
        let at_index: Vec<_> = listed
            .iter()
            .filter(|info| {
                matches!(
                    info.source(),
                    AddressSource::Derived { diversifier_index, .. } if diversifier_index == index
                )
            })
            .collect();
        assert_eq!(at_index.len(), 2);
        assert_eq!(at_index[0].address(), &Address::from(ua));
        assert_eq!(at_index[1].address(), &Address::Transparent(taddr));
        assert_eq!(
            at_index[1].source().transparent_key_scope(),
            Some(&TransparentKeyScope::EXTERNAL)
        );
    }

    /// Deriving an address that already exists as a standalone (`Foreign`) import upgrades the
    /// existing row in place — same `id`, derived scope, import columns cleared — rather than
    /// inserting a duplicate row for the same transparent receiver, and any UTXO already
    /// attached to the imported row carries over.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn store_address_range_upgrades_imported_receiver() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_uuid = st.test_account().unwrap().id();
        let network = *st.network();

        // An address we pretend was imported standalone and is also derivable at child index 100
        // (beyond the default external gap of 10, so no real derived row occupies that index).
        let taddr = TransparentAddress::PublicKeyHash([0x11; 20]);
        let taddr_enc = taddr.encode(&network);
        let child_index = NonHardenedChildIndex::from_index(100).unwrap();

        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
        let account_id = get_account_ref(&tx, account_uuid).unwrap();

        // A standalone (`Foreign`) row for the receiver, exposed at height 55.
        tx.execute(
            "INSERT INTO addresses
                 (account_id, key_scope, address, cached_transparent_receiver_address,
                  imported_transparent_receiver_pubkey, receiver_flags, exposed_at_height)
             VALUES (:account_id, :foreign, :address, :taddr,
                  X'020000000000000000000000000000000000000000000000000000000000000001', 1, 55)",
            named_params! {
                ":account_id": account_id.0,
                ":foreign": KeyScope::Foreign.encode(),
                ":address": &taddr_enc,
                ":taddr": &taddr_enc,
            },
        )
        .unwrap();
        let foreign_id = tx.last_insert_rowid();

        // A UTXO attached to the imported row.
        tx.execute(
            "INSERT INTO transactions (id_tx, txid, min_observed_height) VALUES (1, X'00', 1)",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO transparent_received_outputs
                 (transaction_id, output_index, account_id, address, script, value_zat, address_id)
             VALUES (1, 0, :account_id, :taddr, X'00', 100000, :addr_id)",
            named_params! { ":account_id": account_id.0, ":taddr": &taddr_enc, ":addr_id": foreign_id },
        )
        .unwrap();

        // Derive the same address at child index 100 via the gap-generation storage entry point.
        super::store_address_range(
            &tx,
            &network,
            account_id,
            TransparentKeyScope::EXTERNAL,
            vec![(Address::from(taddr), taddr, child_index)],
        )
        .unwrap();

        // Exactly one row remains for the receiver: the upgraded former-import row.
        let mut stmt = tx
            .prepare(
                "SELECT id, key_scope, transparent_child_index,
                        imported_transparent_receiver_pubkey IS NULL
                 FROM addresses WHERE cached_transparent_receiver_address = :taddr",
            )
            .unwrap();
        let rows: Vec<(i64, i64, Option<u32>, bool)> = stmt
            .query_map(named_params! { ":taddr": &taddr_enc }, |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        drop(stmt);

        assert_eq!(rows.len(), 1);
        let (id, key_scope, child, pubkey_is_null) = rows[0];
        assert_eq!(id, foreign_id, "upgraded in place, same id");
        assert_eq!(key_scope, KeyScope::EXTERNAL.encode());
        assert_eq!(child, Some(100));
        assert!(pubkey_is_null, "standalone-import column cleared");

        // The UTXO still references the (now-derived) row.
        let utxo_addr_id: i64 = tx
            .query_row(
                "SELECT address_id FROM transparent_received_outputs
                 WHERE transaction_id = 1 AND output_index = 0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(utxo_addr_id, foreign_id);

        tx.commit().unwrap();
    }

    /// Deriving an address that was imported as a standalone (`Foreign`) receiver under a
    /// *different* account also upgrades the existing row in place: deriving the address is
    /// itself proof that the deriving account owns it, so the row's account attribution moves
    /// to the deriving account, along with the account attribution of any outputs received at
    /// the address. Without this, the derive would fail on the receiver-uniqueness index.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn store_address_range_upgrades_receiver_imported_under_other_account() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_a_uuid = st.test_account().unwrap().id();
        let network = *st.network();

        // A second account, under which the address will be imported.
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                network.activation_height(NetworkUpgrade::Sapling).unwrap() - 1,
                BlockHash([0; 32]),
            ),
            None,
        );
        let seed_b = Secret::new(vec![42u8; 32]);
        let (account_b_uuid, _) = st
            .wallet_mut()
            .create_account("b", &seed_b, &birthday, None)
            .unwrap();

        // An address we pretend was imported standalone under account B, and is derivable by
        // account A at child index 100 (beyond the default external gap of 10).
        let taddr = TransparentAddress::PublicKeyHash([0x22; 20]);
        let taddr_enc = taddr.encode(&network);
        let child_index = NonHardenedChildIndex::from_index(100).unwrap();

        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
        let account_a = get_account_ref(&tx, account_a_uuid).unwrap();
        let account_b = get_account_ref(&tx, account_b_uuid).unwrap();

        // The standalone (`Foreign`) row under account B.
        tx.execute(
            "INSERT INTO addresses
                 (account_id, key_scope, address, cached_transparent_receiver_address,
                  imported_transparent_receiver_pubkey, receiver_flags, exposed_at_height)
             VALUES (:account_id, :foreign, :address, :taddr,
                  X'020000000000000000000000000000000000000000000000000000000000000004', 1, 55)",
            named_params! {
                ":account_id": account_b.0,
                ":foreign": KeyScope::Foreign.encode(),
                ":address": &taddr_enc,
                ":taddr": &taddr_enc,
            },
        )
        .unwrap();
        let foreign_id = tx.last_insert_rowid();

        // A UTXO attached to the imported row, attributed to account B.
        tx.execute(
            "INSERT INTO transactions (id_tx, txid, min_observed_height) VALUES (1, X'00', 1)",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO transparent_received_outputs
                 (transaction_id, output_index, account_id, address, script, value_zat, address_id)
             VALUES (1, 0, :account_id, :taddr, X'00', 100000, :addr_id)",
            named_params! { ":account_id": account_b.0, ":taddr": &taddr_enc, ":addr_id": foreign_id },
        )
        .unwrap();

        // Account A derives the same address.
        super::store_address_range(
            &tx,
            &network,
            account_a,
            TransparentKeyScope::EXTERNAL,
            vec![(Address::from(taddr), taddr, child_index)],
        )
        .unwrap();

        // Exactly one row remains for the receiver: the upgraded former-import row, now
        // belonging to account A.
        let mut stmt = tx
            .prepare(
                "SELECT id, account_id, key_scope, transparent_child_index,
                        imported_transparent_receiver_pubkey IS NULL
                 FROM addresses WHERE cached_transparent_receiver_address = :taddr",
            )
            .unwrap();
        let rows: Vec<(i64, i64, i64, Option<u32>, bool)> = stmt
            .query_map(named_params! { ":taddr": &taddr_enc }, |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        drop(stmt);

        assert_eq!(rows.len(), 1);
        let (id, account_id, key_scope, child, pubkey_is_null) = rows[0];
        assert_eq!(id, foreign_id, "upgraded in place, same id");
        assert_eq!(
            account_id, account_a.0,
            "attribution moved to the deriving account"
        );
        assert_eq!(key_scope, KeyScope::EXTERNAL.encode());
        assert_eq!(child, Some(100));
        assert!(pubkey_is_null, "standalone-import column cleared");

        // The UTXO followed the row, and its account attribution moved with it.
        let (utxo_addr_id, utxo_account_id): (i64, i64) = tx
            .query_row(
                "SELECT address_id, account_id FROM transparent_received_outputs
                 WHERE transaction_id = 1 AND output_index = 0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((utxo_addr_id, utxo_account_id), (foreign_id, account_a.0));

        tx.commit().unwrap();
    }

    /// How the internal gap window is brought up to date after the used standalone imports have
    /// been recorded, in [`check_gap_refill_after_used_imports`].
    #[cfg(feature = "transparent-key-import")]
    #[derive(Clone, Copy, Debug)]
    enum GapMaintenance {
        /// A mined output is received at the last derived change address through
        /// [`WalletWrite::put_received_transparent_utxo`], which maintains the gap window.
        ReceiveOutput,
        /// The same output is recorded without gap maintenance, followed by a single
        /// `find_gap_start` / `generate_address_range` pass. This is what gap maintenance did
        /// before it iterated to a fixpoint, and reproduces the state that wallets maintained by
        /// earlier releases are left in.
        LegacySinglePass,
    }

    /// Records `output`, mined at `mined_height`, as received at the account's derived internal
    /// address at child index `index`, without performing the gap maintenance that every API
    /// recording an output also does. This reproduces states that earlier releases' gap
    /// maintenance left behind.
    #[cfg(feature = "transparent-key-import")]
    fn record_mined_receipt_without_gap_maintenance(
        tx: &rusqlite::Transaction,
        account_id: crate::AccountRef,
        index: u32,
        output: &WalletTransparentOutput<crate::AccountUuid>,
        mined_height: zcash_protocol::consensus::BlockHeight,
    ) {
        let id_tx: i64 = tx
            .query_row(
                "INSERT INTO transactions (txid, mined_height, min_observed_height)
                 VALUES (:txid, :height, :height)
                 RETURNING id_tx",
                named_params! {
                    ":txid": output.outpoint().hash().to_vec(),
                    ":height": u32::from(mined_height),
                },
                |r| r.get(0),
            )
            .unwrap();
        let inserted = tx
            .execute(
                "INSERT INTO transparent_received_outputs
                     (transaction_id, output_index, account_id, address, script, value_zat,
                      address_id)
                 SELECT :tx, :output_index, account_id, cached_transparent_receiver_address,
                        :script, :value, id
                 FROM addresses
                 WHERE account_id = :account_id
                   AND key_scope = :internal
                   AND transparent_child_index = :index",
                named_params! {
                    ":tx": id_tx,
                    ":output_index": output.outpoint().n(),
                    ":script": output.txout().script_pubkey().0.0.clone(),
                    ":value": u64::from(output.txout().value()),
                    ":account_id": account_id.0,
                    ":internal": KeyScope::INTERNAL.encode(),
                    ":index": index,
                },
            )
            .unwrap();
        assert_eq!(
            inserted, 1,
            "internal address {index} must already be derived"
        );
    }

    /// Imports `used + unused` of the account's own internal (change) receivers, at the child
    /// indices immediately beyond its initial internal gap window, as standalone (`Foreign`)
    /// pubkeys, as a migration from a zcashd keypool does. The first `used` have each received a
    /// mined output; the remaining `unused` have received nothing but are marked as exposed, as
    /// a migration that cannot tell unused keypool reserves apart from disclosed keys does. A
    /// mined output is then received at the last derived change address, so that gap
    /// maintenance derives (and thereby upgrades) the imported receivers.
    ///
    /// Asserts that a full gap limit of change addresses can then be reserved, starting
    /// immediately after the last used imported receiver.
    #[cfg(feature = "transparent-key-import")]
    fn check_gap_refill_after_imports(used: u32, unused: u32, maintenance: GapMaintenance) {
        let case = format!("{used} used + {unused} unused exposed imports, {maintenance:?}");
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account = st.test_account().unwrap();
        let account_uuid = account.id();
        let account_pubkey = account.usk().transparent().unwrap().to_account_pubkey();
        let import_exposure_height = account.birthday().height() + 1;
        let mined_height = account.birthday().height() + 10;
        let network = *st.network();
        let gap_limits = st.wallet().db().gap_limits;
        let internal_gap_limit = gap_limits.internal();
        st.wallet_mut().update_chain_tip(mined_height).unwrap();

        let internal_pubkey = |i: u32| {
            account_pubkey
                .derive_address_pubkey(
                    TransparentKeyScope::INTERNAL,
                    NonHardenedChildIndex::from_index(i).unwrap(),
                )
                .unwrap()
        };
        let mined_output_to = |pubkey: &PublicKey, n: u32| {
            let mut txid = [0xAA; 32];
            txid[..4].copy_from_slice(&n.to_le_bytes());
            WalletTransparentOutput::from_parts(
                OutPoint::new(txid, 0),
                TxOut::new(
                    Zatoshis::const_from_u64(10_000),
                    TransparentAddress::from_pubkey(pubkey).script().into(),
                ),
                Some(mined_height),
                None,
                None,
                None,
            )
            .unwrap()
        };

        // The initial internal gap window is [0, internal_gap_limit); the imported receivers lie
        // immediately beyond it, so no derived row occupies their indices yet.
        let used_range = internal_gap_limit..internal_gap_limit + used;
        let unused_range = used_range.end..used_range.end + unused;
        let imported_pubkeys: Vec<PublicKey> = (used_range.start..unused_range.end)
            .map(internal_pubkey)
            .collect();
        st.wallet_mut()
            .import_standalone_transparent_pubkeys(account_uuid, &imported_pubkeys)
            .unwrap();
        for i in used_range.clone() {
            // A `Foreign` receiver: recording the output does not touch any derived gap window.
            st.wallet_mut()
                .put_received_transparent_utxo(&mined_output_to(&internal_pubkey(i), i))
                .unwrap();
        }
        let unused_exposures: Vec<_> = unused_range
            .clone()
            .map(|i| {
                (
                    TransparentAddress::from_pubkey(&internal_pubkey(i)),
                    import_exposure_height,
                )
            })
            .collect();
        st.wallet_mut()
            .mark_transparent_addresses_exposed(&unused_exposures)
            .unwrap();

        // A mined output at the last derived change address moves the gap start to the first
        // imported index.
        let last_derived = internal_gap_limit - 1;
        let trigger = mined_output_to(&internal_pubkey(last_derived), last_derived);
        match maintenance {
            GapMaintenance::ReceiveOutput => {
                st.wallet_mut()
                    .put_received_transparent_utxo(&trigger)
                    .unwrap();
            }
            GapMaintenance::LegacySinglePass => {
                // The output is written directly, because every API that records one also
                // maintains the gap window.
                let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
                let account_id = get_account_ref(&tx, account_uuid).unwrap();
                record_mined_receipt_without_gap_maintenance(
                    &tx,
                    account_id,
                    last_derived,
                    &trigger,
                    mined_height,
                );
                let gap_start = find_gap_start(
                    &tx,
                    account_id,
                    TransparentKeyScope::INTERNAL,
                    internal_gap_limit,
                )
                .unwrap()
                .unwrap();
                assert_eq!(gap_start.index(), internal_gap_limit);
                super::generate_address_range(
                    &tx,
                    &network,
                    account_id,
                    TransparentKeyScope::INTERNAL,
                    UnifiedAddressRequest::unsafe_custom(
                        ReceiverRequirement::Allow,
                        ReceiverRequirement::Allow,
                        ReceiverRequirement::Require,
                    ),
                    gap_start..gap_start.saturating_add(internal_gap_limit),
                    false,
                )
                .unwrap();
                tx.commit().unwrap();
            }
        }

        // Every imported receiver is used, so the gap begins immediately after the last of them,
        // and a full gap limit of change addresses must be reservable from there.
        let expected: Vec<(TransparentAddress, Option<NonHardenedChildIndex>)> = (used_range.end
            ..used_range.end + internal_gap_limit)
            .map(|i| {
                (
                    TransparentAddress::from_pubkey(&internal_pubkey(i)),
                    NonHardenedChildIndex::from_index(i),
                )
            })
            .collect();
        let reserved = st
            .wallet_mut()
            .reserve_next_n_internal_addresses(
                account_uuid,
                usize::try_from(internal_gap_limit).unwrap(),
            )
            .unwrap_or_else(|e| panic!("{case}: reservation failed: {e:?}"));
        let reserved: Vec<(TransparentAddress, Option<NonHardenedChildIndex>)> = reserved
            .into_iter()
            .map(|(addr, meta)| (addr, meta.address_index()))
            .collect();
        assert_eq!(reserved, expected, "{case}");
    }

    /// Counts of used imported change receivers, relative to the default internal gap limit of
    /// 5: within one window, exactly one window, just over one window, several windows, and a
    /// zcashd keypool's worth of used change keys.
    #[cfg(feature = "transparent-key-import")]
    const USED_IMPORT_COUNTS: [u32; 6] = [1, 4, 5, 6, 17, 120];

    /// Deriving a gap window can upgrade standalone imports that have already received outputs
    /// into used derived addresses, which moves the gap start beyond the window just derived.
    /// Gap maintenance must keep deriving until the gap start is stable, so that the window
    /// starting there exists and can be reserved from.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn gap_maintenance_refills_window_after_upgrading_used_imports() {
        for used in USED_IMPORT_COUNTS {
            check_gap_refill_after_imports(used, 0, GapMaintenance::ReceiveOutput);
        }
    }

    /// Deriving a gap window can upgrade standalone imports that have never received an output
    /// but were marked as exposed when imported. Were that exposure kept, those rows would
    /// occupy the change window permanently, as no output will ever arrive to move the gap start
    /// past them; it is released on upgrade instead. This covers a window made up only of such
    /// rows, one that begins with used imports, and the shape of a migrated zcashd keypool: a run
    /// of used change keys followed by a run of unused reserves.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn gap_maintenance_releases_import_exposure_of_unused_change_receivers() {
        for (used, unused) in [(0, 5), (0, 7), (3, 4), (112, 88)] {
            check_gap_refill_after_imports(used, unused, GapMaintenance::ReceiveOutput);
        }
    }

    /// A wallet whose gap window was left unfilled by single-pass gap maintenance can reserve
    /// change addresses again without first receiving another output, including when used
    /// imports are followed by unused, exposed ones that the single pass did not reach.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn reservation_heals_window_left_unfilled_by_single_pass_maintenance() {
        for used in USED_IMPORT_COUNTS {
            check_gap_refill_after_imports(used, 0, GapMaintenance::LegacySinglePass);
        }
        for (used, unused) in [(5, 5), (112, 88)] {
            check_gap_refill_after_imports(used, unused, GapMaintenance::LegacySinglePass);
        }
    }

    /// The highest internal child index of the reported wallet that is a derived address. It
    /// has received outputs.
    #[cfg(feature = "transparent-key-import")]
    const REPORTED_LAST_DERIVED_INDEX: u32 = 111;
    /// The highest internal child index of the reported wallet that is held as a standalone
    /// import. Every index from just above [`REPORTED_LAST_DERIVED_INDEX`] up to and including
    /// this one is held only as a standalone import.
    #[cfg(feature = "transparent-key-import")]
    const REPORTED_LAST_IMPORTED_INDEX: u32 = 324;
    /// The one imported internal child index of the reported wallet that has never received an
    /// output; the import marked it as exposed. Every other import has received outputs.
    #[cfg(feature = "transparent-key-import")]
    const REPORTED_UNUSED_IMPORTED_INDEX: u32 = 276;

    /// Builds the state reported by a wallet migrated from zcashd that could not reserve change
    /// addresses: internal addresses are derived up to and including
    /// [`REPORTED_LAST_DERIVED_INDEX`], which has received outputs, and the internal addresses
    /// above it up to and including [`REPORTED_LAST_IMPORTED_INDEX`] are held only as
    /// standalone imports, all of which have received outputs except
    /// [`REPORTED_UNUSED_IMPORTED_INDEX`], which the import marked as exposed. No gap
    /// maintenance has run since the imports were recorded.
    ///
    /// Returns the state, with its chain tip at the height at which the outputs were mined.
    #[cfg(feature = "transparent-key-import")]
    fn reported_wallet_state() -> TestState<(), crate::testing::db::TestDb, LocalNetwork> {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account = st.test_account().unwrap();
        let account_uuid = account.id();
        let account_pubkey = account.usk().transparent().unwrap().to_account_pubkey();
        let import_exposure_height = account.birthday().height() + 1;
        let mined_height = account.birthday().height() + 10;
        let network = *st.network();
        st.wallet_mut().update_chain_tip(mined_height).unwrap();

        let internal_pubkey = |i: u32| {
            account_pubkey
                .derive_address_pubkey(
                    TransparentKeyScope::INTERNAL,
                    NonHardenedChildIndex::from_index(i).unwrap(),
                )
                .unwrap()
        };
        let mined_output_to = |i: u32| {
            let mut txid = [0xBB; 32];
            txid[..4].copy_from_slice(&i.to_le_bytes());
            WalletTransparentOutput::from_parts(
                OutPoint::new(txid, 0),
                TxOut::new(
                    Zatoshis::const_from_u64(10_000),
                    TransparentAddress::from_pubkey(&internal_pubkey(i))
                        .script()
                        .into(),
                ),
                Some(mined_height),
                None,
                None,
                None,
            )
            .unwrap()
        };

        // Derived internal addresses up to and including the last derived index, which has
        // received an output.
        {
            let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
            let account_id = get_account_ref(&tx, account_uuid).unwrap();
            super::generate_address_range(
                &tx,
                &network,
                account_id,
                TransparentKeyScope::INTERNAL,
                UnifiedAddressRequest::unsafe_custom(
                    ReceiverRequirement::Allow,
                    ReceiverRequirement::Allow,
                    ReceiverRequirement::Require,
                ),
                NonHardenedChildIndex::ZERO
                    ..NonHardenedChildIndex::from_index(REPORTED_LAST_DERIVED_INDEX + 1).unwrap(),
                false,
            )
            .unwrap();
            record_mined_receipt_without_gap_maintenance(
                &tx,
                account_id,
                REPORTED_LAST_DERIVED_INDEX,
                &mined_output_to(REPORTED_LAST_DERIVED_INDEX),
                mined_height,
            );
            tx.commit().unwrap();
        }

        // The standalone imports above it. Recording an output at a standalone import does not
        // maintain any derived gap window.
        let imported = REPORTED_LAST_DERIVED_INDEX + 1..=REPORTED_LAST_IMPORTED_INDEX;
        let imported_pubkeys: Vec<PublicKey> = imported.clone().map(internal_pubkey).collect();
        st.wallet_mut()
            .import_standalone_transparent_pubkeys(account_uuid, &imported_pubkeys)
            .unwrap();
        for i in imported.filter(|i| *i != REPORTED_UNUSED_IMPORTED_INDEX) {
            st.wallet_mut()
                .put_received_transparent_utxo(&mined_output_to(i))
                .unwrap();
        }
        st.wallet_mut()
            .mark_transparent_addresses_exposed(&[(
                TransparentAddress::from_pubkey(&internal_pubkey(REPORTED_UNUSED_IMPORTED_INDEX)),
                import_exposure_height,
            )])
            .unwrap();

        // The reported symptom: the gap starts just above the last derived index, where no
        // address has been derived.
        {
            let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
            let account_id = get_account_ref(&tx, account_uuid).unwrap();
            let gap_start = find_gap_start(
                &tx,
                account_id,
                TransparentKeyScope::INTERNAL,
                st.wallet().db().gap_limits.internal(),
            )
            .unwrap();
            assert_eq!(
                gap_start.map(|i| i.index()),
                Some(REPORTED_LAST_DERIVED_INDEX + 1)
            );
            let max_internal_index: u32 = tx
                .query_row(
                    "SELECT MAX(transparent_child_index) FROM addresses
                     WHERE account_id = :account_id AND key_scope = :internal",
                    named_params! {
                        ":account_id": account_id.0,
                        ":internal": KeyScope::INTERNAL.encode(),
                    },
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(max_internal_index, REPORTED_LAST_DERIVED_INDEX);
        }

        st
    }

    /// In the reported wallet, a single change-address reservation derives every standalone
    /// import into the internal scope, leaves the gap starting just above the last import, and
    /// reserves from there. The unused, exposed import does not block anything: it is released
    /// on upgrade, and in any case lies between used addresses rather than in the gap window.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn reservation_heals_reported_wallet_in_one_call() {
        let mut st = reported_wallet_state();
        let account = st.test_account().unwrap();
        let account_uuid = account.id();
        let account_pubkey = account.usk().transparent().unwrap().to_account_pubkey();
        let internal_gap_limit = st.wallet().db().gap_limits.internal();
        let expected_gap_start = REPORTED_LAST_IMPORTED_INDEX + 1;
        let internal_address = |i: u32| {
            TransparentAddress::from_pubkey(
                &account_pubkey
                    .derive_address_pubkey(
                        TransparentKeyScope::INTERNAL,
                        NonHardenedChildIndex::from_index(i).unwrap(),
                    )
                    .unwrap(),
            )
        };

        let reserved = st
            .wallet_mut()
            .reserve_next_n_internal_addresses(account_uuid, 1)
            .unwrap();
        assert_eq!(
            reserved
                .into_iter()
                .map(|(addr, meta)| (addr, meta.address_index().map(|i| i.index())))
                .collect::<Vec<_>>(),
            vec![(
                internal_address(expected_gap_start),
                Some(expected_gap_start)
            )]
        );

        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
        let account_id = get_account_ref(&tx, account_uuid).unwrap();
        assert_eq!(
            find_gap_start(
                &tx,
                account_id,
                TransparentKeyScope::INTERNAL,
                internal_gap_limit
            )
            .unwrap()
            .map(|i| i.index()),
            Some(expected_gap_start)
        );
        // No standalone import remains, and the unused one is now an unexposed internal address.
        let foreign_rows: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM addresses WHERE key_scope = :foreign",
                named_params! { ":foreign": KeyScope::Foreign.encode() },
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(foreign_rows, 0);
        let unused_row: (i64, Option<u32>) = tx
            .query_row(
                "SELECT key_scope, exposed_at_height FROM addresses
                 WHERE account_id = :account_id AND transparent_child_index = :index
                   AND key_scope = :internal",
                named_params! {
                    ":account_id": account_id.0,
                    ":index": REPORTED_UNUSED_IMPORTED_INDEX,
                    ":internal": KeyScope::INTERNAL.encode(),
                },
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(unused_row, (KeyScope::INTERNAL.encode(), None));
        drop(tx);

        // The rest of the window is reservable too.
        let rest = st
            .wallet_mut()
            .reserve_next_n_internal_addresses(
                account_uuid,
                usize::try_from(internal_gap_limit - 1).unwrap(),
            )
            .unwrap();
        assert_eq!(
            rest.into_iter()
                .map(|(_, meta)| meta.address_index().map(|i| i.index()))
                .collect::<Vec<_>>(),
            (expected_gap_start + 1..expected_gap_start + internal_gap_limit)
                .map(Some)
                .collect::<Vec<_>>()
        );
    }

    /// In the reported wallet, a single pass of gap maintenance (as run when any output is
    /// received at a derived internal address) reaches the same fixpoint as a reservation.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn gap_maintenance_heals_reported_wallet_in_one_call() {
        let st = reported_wallet_state();
        let account_uuid = st.test_account().unwrap().id();
        let network = *st.network();
        let gap_limits = st.wallet().db().gap_limits;

        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
        let account_id = get_account_ref(&tx, account_uuid).unwrap();
        super::generate_gap_addresses(
            &tx,
            &network,
            &gap_limits,
            account_id,
            TransparentKeyScope::INTERNAL,
            UnifiedAddressRequest::unsafe_custom(
                ReceiverRequirement::Allow,
                ReceiverRequirement::Allow,
                ReceiverRequirement::Require,
            ),
            false,
        )
        .unwrap();
        let gap_start = find_gap_start(
            &tx,
            account_id,
            TransparentKeyScope::INTERNAL,
            gap_limits.internal(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(gap_start.index(), REPORTED_LAST_IMPORTED_INDEX + 1);
        let (_, reservable) = super::select_addrs_to_reserve(
            &tx,
            &network,
            account_id,
            TransparentKeyScope::INTERNAL,
            gap_limits.internal(),
            usize::try_from(gap_limits.internal()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            reservable
                .iter()
                .map(|(_, _, meta)| meta.address_index().map(|i| i.index()))
                .collect::<Vec<_>>(),
            (gap_start.index()..gap_start.index() + gap_limits.internal())
                .map(Some)
                .collect::<Vec<_>>()
        );
    }

    /// Releasing an import-time exposure on upgrade is confined to receivers that have never
    /// received an output, and to the internal and ephemeral scopes. An external receiver keeps
    /// its exposure, as does an internal receiver that has received an output.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn store_address_range_keeps_import_exposure_unless_unused_change() {
        const IMPORT_EXPOSURE_HEIGHT: u32 = 55;
        /// Above every default gap limit, so no derived row occupies this index.
        const CHILD_INDEX: u32 = 100;

        for (key_scope, received_output, expect_released) in [
            (TransparentKeyScope::INTERNAL, false, true),
            (TransparentKeyScope::EPHEMERAL, false, true),
            (TransparentKeyScope::INTERNAL, true, false),
            (TransparentKeyScope::EXTERNAL, false, false),
        ] {
            let st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_account_from_sapling_activation(BlockHash([0; 32]))
                .build();
            let account_uuid = st.test_account().unwrap().id();
            let network = *st.network();
            let taddr = TransparentAddress::PublicKeyHash([0x22; 20]);
            let taddr_enc = taddr.encode(&network);

            let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
            let account_id = get_account_ref(&tx, account_uuid).unwrap();
            tx.execute(
                "INSERT INTO addresses
                     (account_id, key_scope, address, cached_transparent_receiver_address,
                      imported_transparent_receiver_pubkey, receiver_flags, exposed_at_height)
                 VALUES (:account_id, :foreign, :address, :address,
                      X'020000000000000000000000000000000000000000000000000000000000000001', 1,
                      :exposed_at_height)",
                named_params! {
                    ":account_id": account_id.0,
                    ":foreign": KeyScope::Foreign.encode(),
                    ":address": &taddr_enc,
                    ":exposed_at_height": IMPORT_EXPOSURE_HEIGHT,
                },
            )
            .unwrap();
            let foreign_id = tx.last_insert_rowid();
            if received_output {
                tx.execute(
                    "INSERT INTO transactions (id_tx, txid, min_observed_height)
                     VALUES (1, X'00', 1)",
                    [],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO transparent_received_outputs
                         (transaction_id, output_index, account_id, address, script, value_zat,
                          address_id)
                     VALUES (1, 0, :account_id, :address, X'00', 100000, :address_id)",
                    named_params! {
                        ":account_id": account_id.0,
                        ":address": &taddr_enc,
                        ":address_id": foreign_id,
                    },
                )
                .unwrap();
            }

            super::store_address_range(
                &tx,
                &network,
                account_id,
                key_scope,
                vec![(
                    Address::from(taddr),
                    taddr,
                    NonHardenedChildIndex::from_index(CHILD_INDEX).unwrap(),
                )],
            )
            .unwrap();

            let exposed_at_height: Option<u32> = tx
                .query_row(
                    "SELECT exposed_at_height FROM addresses WHERE id = :id",
                    named_params! { ":id": foreign_id },
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                exposed_at_height,
                (!expect_released).then_some(IMPORT_EXPOSURE_HEIGHT),
                "{key_scope:?}, received output: {received_output}"
            );
        }
    }

    /// When the upgrade of a standalone (`Foreign`) import moves the address record to the
    /// deriving account, notes attached to that record follow it for *every* shielded pool that
    /// has a received-note table, not just some of them.
    ///
    /// The rows this seeds are ones the current code does not produce: a `Foreign` record is a
    /// transparent-only import, and a shielded note's `address_id` only ever comes from
    /// `upsert_address`, which writes the external key scope and a non-null diversifier index
    /// (see `foreign_addresses_cannot_carry_a_diversifier_index`). They are written directly so
    /// that the reattribution is covered pool-by-pool even though nothing can reach this state
    /// today; a pool omitted here would mis-attribute funds silently and permanently if that
    /// invariant were ever relaxed.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn store_address_range_reattributes_shielded_notes_of_imported_receiver() {
        /// The transparent receiver imported under account B and derived by account A. Its
        /// bytes are arbitrary; nothing derives from or validates them.
        const IMPORTED_RECEIVER_HASH: [u8; 20] = [0x33; 20];
        /// The compressed pubkey recorded against the import. Only its presence matters: the
        /// `addresses` check constraint requires exactly one import column to be set, and
        /// nothing here parses it as a key.
        const IMPORTED_PUBKEY: [u8; 33] = [0x02; 33];
        /// Above the account's default external gap limit, so no derived record already occupies
        /// this index and the derivation below reaches the import-upgrade path.
        const DERIVED_CHILD_INDEX: u32 = 100;
        /// The height at which the import was recorded as exposed.
        const IMPORT_EXPOSURE_HEIGHT: u32 = 55;
        /// The single transaction that all of the seeded notes belong to, and the columns it
        /// needs; the reattribution does not read any of them.
        const TX_ROW_ID: i64 = 1;
        const TXID: [u8; 32] = [7; 32];
        const OBSERVED_HEIGHT: u32 = 1;
        /// Placeholders for the note columns that these assertions never read back; they exist
        /// only to satisfy the received-note tables' NOT NULL constraints.
        const NOTE_INDEX: i64 = 0;
        const DIVERSIFIER: [u8; 11] = [0; 11];
        const NOTE_VALUE_ZATS: i64 = 100_000;
        const NOTE_COMPONENT: [u8; 32] = [0; 32];
        /// The note plaintext version recorded for the seeded Orchard and Ironwood notes. Only
        /// the Ironwood table requires it, and its value is immaterial here.
        const NOTE_VERSION: i64 = 2;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_a_uuid = st.test_account().unwrap().id();
        let network = *st.network();

        // A second account, under which the address will be imported.
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                network.activation_height(NetworkUpgrade::Sapling).unwrap() - 1,
                BlockHash([0; 32]),
            ),
            None,
        );
        let seed_b = Secret::new(vec![42u8; 32]);
        let (account_b_uuid, _) = st
            .wallet_mut()
            .create_account("b", &seed_b, &birthday, None)
            .unwrap();

        let taddr = TransparentAddress::PublicKeyHash(IMPORTED_RECEIVER_HASH);
        let taddr_enc = taddr.encode(&network);
        let child_index = NonHardenedChildIndex::from_index(DERIVED_CHILD_INDEX).unwrap();

        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
        let account_a = get_account_ref(&tx, account_a_uuid).unwrap();
        let account_b = get_account_ref(&tx, account_b_uuid).unwrap();

        // The standalone (`Foreign`) row under account B.
        tx.execute(
            "INSERT INTO addresses
                 (account_id, key_scope, address, cached_transparent_receiver_address,
                  imported_transparent_receiver_pubkey, receiver_flags, exposed_at_height)
             VALUES (:account_id, :foreign, :address, :taddr, :pubkey, :receiver_flags,
                  :exposed_at_height)",
            named_params! {
                ":account_id": account_b.0,
                ":foreign": KeyScope::Foreign.encode(),
                ":address": &taddr_enc,
                ":taddr": &taddr_enc,
                ":pubkey": &IMPORTED_PUBKEY[..],
                ":receiver_flags": ReceiverFlags::P2PKH.bits(),
                ":exposed_at_height": IMPORT_EXPOSURE_HEIGHT,
            },
        )
        .unwrap();
        let foreign_id = tx.last_insert_rowid();

        tx.execute(
            "INSERT INTO transactions (id_tx, txid, min_observed_height)
             VALUES (:id_tx, :txid, :min_observed_height)",
            named_params! {
                ":id_tx": TX_ROW_ID,
                ":txid": &TXID[..],
                ":min_observed_height": OBSERVED_HEIGHT,
            },
        )
        .unwrap();

        // One note in each shielded pool, attached to the imported record and attributed to
        // account B.
        tx.execute(
            "INSERT INTO sapling_received_notes
                 (transaction_id, output_index, account_id, address_id, diversifier, value,
                  rcm, is_change)
             VALUES (:tx, :note_index, :account_id, :address_id, :diversifier, :value,
                  :note_component, :is_change)",
            named_params! {
                ":tx": TX_ROW_ID,
                ":note_index": NOTE_INDEX,
                ":account_id": account_b.0,
                ":address_id": foreign_id,
                ":diversifier": &DIVERSIFIER[..],
                ":value": NOTE_VALUE_ZATS,
                ":note_component": &NOTE_COMPONENT[..],
                ":is_change": false,
            },
        )
        .unwrap();

        for table in ["orchard_received_notes", "ironwood_received_notes"] {
            tx.execute(
                &format!(
                    "INSERT INTO {table}
                         (transaction_id, action_index, account_id, address_id, diversifier,
                          value, rho, rseed, is_change, note_version)
                     VALUES (:tx, :note_index, :account_id, :address_id, :diversifier,
                          :value, :note_component, :note_component, :is_change, :note_version)"
                ),
                named_params! {
                    ":tx": TX_ROW_ID,
                    ":note_index": NOTE_INDEX,
                    ":account_id": account_b.0,
                    ":address_id": foreign_id,
                    ":diversifier": &DIVERSIFIER[..],
                    ":value": NOTE_VALUE_ZATS,
                    ":note_component": &NOTE_COMPONENT[..],
                    ":is_change": false,
                    ":note_version": NOTE_VERSION,
                },
            )
            .unwrap();
        }

        // Account A derives the same address.
        super::store_address_range(
            &tx,
            &network,
            account_a,
            TransparentKeyScope::EXTERNAL,
            vec![(Address::from(taddr), taddr, child_index)],
        )
        .unwrap();

        // Every seeded note followed the record to the deriving account.
        for table in [
            "sapling_received_notes",
            "orchard_received_notes",
            "ironwood_received_notes",
        ] {
            let note_account_id: i64 = tx
                .query_row(
                    &format!("SELECT account_id FROM {table} WHERE address_id = :address_id"),
                    named_params! { ":address_id": foreign_id },
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                note_account_id, account_a.0,
                "{table} was not reattributed to the deriving account"
            );
        }

        tx.commit().unwrap();
    }

    /// Pins the invariant that makes the shielded arms of the reattribution above unreachable in
    /// practice, so that they stay provably redundant rather than quietly becoming load-bearing.
    ///
    /// A shielded note's `address_id` is only ever produced by `upsert_address`, which writes the
    /// external key scope and a non-null diversifier index. The `addresses` check constraint
    /// makes a null diversifier index and the `Foreign` key scope equivalent, so a `Foreign`
    /// record can be neither inserted nor matched by that function, and no shielded note can
    /// resolve to one.
    #[test]
    fn foreign_addresses_cannot_carry_a_diversifier_index() {
        /// An address string for the rejected insert. It is never decoded, only stored.
        const UNUSED_ADDRESS: &str = "placeholder-address";

        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account = st.test_account().unwrap();
        let account_uuid = account.id();
        let uivk = account.uivk();
        let network = *st.network();

        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
        let account_id = get_account_ref(&tx, account_uuid).unwrap();

        // The lowest diversifier index at which this account has a shielded address, and the
        // address itself. A Sapling receiver is required so that the address exists whether or
        // not the `orchard` feature is enabled; the search skips the indices at which the
        // account's Sapling key has no valid diversifier.
        let shielded_request = UnifiedAddressRequest::custom(
            ReceiverRequirement::Omit,
            ReceiverRequirement::Require,
            ReceiverRequirement::Allow,
        )
        .unwrap();
        let (ua, diversifier_index) = uivk.default_address(shielded_request).unwrap();

        // A `Foreign` record carrying a diversifier index is rejected by the schema.
        let rejected = tx.execute(
            "INSERT INTO addresses
                 (account_id, key_scope, diversifier_index_be, address, receiver_flags)
             VALUES (:account_id, :foreign, :diversifier_index_be, :address, :receiver_flags)",
            named_params! {
                ":account_id": account_id.0,
                ":foreign": KeyScope::Foreign.encode(),
                ":diversifier_index_be": encode_diversifier_index_be(diversifier_index),
                ":address": UNUSED_ADDRESS,
                ":receiver_flags": ReceiverFlags::P2PKH.bits(),
            },
        );
        assert!(
            rejected.is_err(),
            "a Foreign address record must not carry a diversifier index"
        );

        // The records that shielded notes are attached to are the complement of that: external
        // scope, with a diversifier index.
        let address_id = upsert_address(
            &tx,
            &network,
            account_id,
            diversifier_index,
            &ua,
            None,
            false,
        )
        .unwrap();

        let (key_scope, has_diversifier_index): (i64, bool) = tx
            .query_row(
                "SELECT key_scope, diversifier_index_be IS NOT NULL
                 FROM addresses WHERE id = :id",
                named_params! { ":id": address_id.0 },
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(key_scope, KeyScope::EXTERNAL.encode());
        assert!(has_diversifier_index);

        tx.commit().unwrap();
    }

    /// Smoke test that the `spend-index` feature's SQL is valid: `transaction_data_requests`
    /// runs its per-outpoint spend-search query, and `update_observed_unspent_height_for_outpoint`
    /// runs its `UPDATE ... FROM`. Exercised on a minimal wallet so the queries execute (failing
    /// the test on any SQL error) without needing a populated spend-search queue.
    #[test]
    #[cfg(feature = "spend-index")]
    fn spend_index_queries_are_valid_sql() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let chain_tip = st.test_account().unwrap().birthday().height() + 100;
        st.wallet_mut().update_chain_tip(chain_tip).unwrap();

        // Exercises the `spend-index` SELECT in `transaction_data_requests`.
        st.wallet().transaction_data_requests().unwrap();

        // Exercises the `spend-index` `UPDATE ... FROM` in
        // `update_observed_unspent_height_for_outpoint` (the outpoint matches no rows).
        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
        super::update_observed_unspent_height_for_outpoint(
            &tx,
            &OutPoint::new([1u8; 32], 0),
            chain_tip,
        )
        .unwrap();
        tx.commit().unwrap();
    }

    /// Importing a standalone (`Foreign`) receiver whose address is already present as a derived
    /// account receiver inserts nothing (returns 0) rather than failing the transparent-receiver
    /// uniqueness invariant. This is the import-direction counterpart of
    /// `store_address_range_upgrades_imported_receiver`.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkey_noop_when_address_derived() {
        proptest!(
            ProptestConfig::with_cases(16),
            |(
                sk in any::<[u8; 32]>()
                    .prop_filter_map("valid secp256k1 secret key", |b| SecretKey::from_secret_bytes(b).ok()),
                // Above the account's default external gap (10) so store_address_range actually
                // inserts our receiver rather than skipping an already-derived index.
                child_index in 16u32..0x8000_0000u32,
            )| {
                let st = TestBuilder::new()
                    .with_data_store_factory(TestDbFactory::default())
                    .with_account_from_sapling_activation(BlockHash([0; 32]))
                    .build();

                let account_uuid = st.test_account().unwrap().id();
                let network = *st.network();

                // A real pubkey and the transparent receiver it hashes to.
                let pubkey = PublicKey::from_secret_key(&sk);
                let taddr = TransparentAddress::from_pubkey(&pubkey);
                let taddr_enc = taddr.encode(&network);
                let child = NonHardenedChildIndex::from_index(child_index).unwrap();

                let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
                let account_id = get_account_ref(&tx, account_uuid).unwrap();

                // Derive the receiver into `addresses` (as the account-import path would), so a
                // row with a NULL `imported_transparent_receiver_pubkey` already holds this
                // receiver address.
                super::store_address_range(
                    &tx,
                    &network,
                    account_id,
                    TransparentKeyScope::EXTERNAL,
                    vec![(Address::from(taddr), taddr, child)],
                )
                .unwrap();

                // Importing the same receiver as a standalone pubkey inserts nothing: the pubkey
                // lookup does not match the derived (NULL-pubkey) row, but the address-existence
                // check does.
                let inserted = crate::wallet::import_standalone_transparent_pubkey(
                    &tx,
                    &network,
                    &GapLimits::default(),
                    account_uuid,
                    pubkey,
                )
                .unwrap();
                prop_assert_eq!(inserted, 0);

                // Exactly one row remains for the receiver.
                let count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM addresses \
                         WHERE cached_transparent_receiver_address = :taddr",
                        named_params! { ":taddr": &taddr_enc },
                        |r| r.get(0),
                    )
                    .unwrap();
                prop_assert_eq!(count, 1);
            }
        );
    }

    /// Importing a standalone receiver that is not yet recorded inserts exactly one row (returns
    /// 1); importing the same pubkey again is a no-op (returns 0). Together with
    /// `import_standalone_transparent_pubkey_noop_when_address_derived` this covers both return
    /// values.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkey_returns_rows_inserted() {
        proptest!(
            ProptestConfig::with_cases(16),
            |(sk in any::<[u8; 32]>()
                .prop_filter_map("valid secp256k1 secret key", |b| SecretKey::from_secret_bytes(b).ok()))| {
                let st = TestBuilder::new()
                    .with_data_store_factory(TestDbFactory::default())
                    .with_account_from_sapling_activation(BlockHash([0; 32]))
                    .build();

                let account_uuid = st.test_account().unwrap().id();
                let network = *st.network();

                let pubkey = PublicKey::from_secret_key(&sk);
                let taddr_enc = TransparentAddress::from_pubkey(&pubkey).encode(&network);

                let tx = st.wallet().db().conn.unchecked_transaction().unwrap();

                // The receiver is not yet recorded: the first import inserts exactly one row.
                let inserted = crate::wallet::import_standalone_transparent_pubkey(
                    &tx,
                    &network,
                    &GapLimits::default(),
                    account_uuid,
                    pubkey,
                )
                .unwrap();
                prop_assert_eq!(inserted, 1);

                // Re-importing the same pubkey inserts nothing.
                let reinserted = crate::wallet::import_standalone_transparent_pubkey(
                    &tx,
                    &network,
                    &GapLimits::default(),
                    account_uuid,
                    pubkey,
                )
                .unwrap();
                prop_assert_eq!(reinserted, 0);

                // Exactly one row exists for the receiver.
                let count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM addresses \
                         WHERE cached_transparent_receiver_address = :taddr",
                        named_params! { ":taddr": &taddr_enc },
                        |r| r.get(0),
                    )
                    .unwrap();
                prop_assert_eq!(count, 1);
            }
        );
    }

    /// Importing into an account that does not exist returns `AccountUnknown`, resolved
    /// explicitly up front rather than inferred from a zero-row insert.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkey_unknown_account() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let network = *st.network();
        let pubkey = PublicKey::from_secret_key(&SecretKey::from_secret_bytes([0x11; 32]).unwrap());

        // A uuid that matches no account in the wallet.
        let unknown = crate::AccountUuid::from_uuid(uuid::Uuid::from_bytes([0xff; 16]));

        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
        let result = crate::wallet::import_standalone_transparent_pubkey(
            &tx,
            &network,
            &GapLimits::default(),
            unknown,
            pubkey,
        );
        assert!(matches!(
            result,
            Err(crate::error::SqliteClientError::AccountUnknown)
        ));
    }

    /// The batch import resolves the account once and imports every pubkey: the returned count is
    /// the number of distinct receivers inserted, all receivers are present, and re-importing the
    /// same batch inserts nothing.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkeys_batch() {
        proptest!(
            ProptestConfig::with_cases(12),
            |(sks in proptest::collection::vec(
                any::<[u8; 32]>()
                    .prop_filter_map("valid secp256k1 secret key", |b| SecretKey::from_secret_bytes(b).ok()),
                1..8usize,
            ))| {
                let st = TestBuilder::new()
                    .with_data_store_factory(TestDbFactory::default())
                    .with_account_from_sapling_activation(BlockHash([0; 32]))
                    .build();

                let account_uuid = st.test_account().unwrap().id();
                let network = *st.network();

                let pubkeys: Vec<PublicKey> =
                    sks.iter().map(PublicKey::from_secret_key).collect();
                let distinct: HashSet<String> = pubkeys
                    .iter()
                    .map(|pk| TransparentAddress::from_pubkey(pk).encode(&network))
                    .collect();

                let tx = st.wallet().db().conn.unchecked_transaction().unwrap();

                // Resolves the account once and inserts one row per distinct receiver.
                let inserted = crate::wallet::import_standalone_transparent_pubkeys(
                    &tx,
                    &network,
                    &GapLimits::default(),
                    account_uuid,
                    &pubkeys,
                )
                .unwrap();
                prop_assert_eq!(inserted, distinct.len());

                // Every receiver is present, exactly once.
                for addr in &distinct {
                    let count: i64 = tx
                        .query_row(
                            "SELECT COUNT(*) FROM addresses \
                             WHERE cached_transparent_receiver_address = :a",
                            named_params! { ":a": addr },
                            |r| r.get(0),
                        )
                        .unwrap();
                    prop_assert_eq!(count, 1);
                }

                // Re-importing the same batch inserts nothing.
                let again = crate::wallet::import_standalone_transparent_pubkeys(
                    &tx,
                    &network,
                    &GapLimits::default(),
                    account_uuid,
                    &pubkeys,
                )
                .unwrap();
                prop_assert_eq!(again, 0);
            }
        );
    }

    /// The batch import resolves the account up front, so a batch targeting an account that does
    /// not exist returns `AccountUnknown`.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkeys_unknown_account() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let network = *st.network();
        let pubkey = PublicKey::from_secret_key(&SecretKey::from_secret_bytes([0x22; 32]).unwrap());
        let unknown = crate::AccountUuid::from_uuid(uuid::Uuid::from_bytes([0xfe; 16]));

        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
        let result = crate::wallet::import_standalone_transparent_pubkeys(
            &tx,
            &network,
            &GapLimits::default(),
            unknown,
            &[pubkey],
        );
        assert!(matches!(
            result,
            Err(crate::error::SqliteClientError::AccountUnknown)
        ));
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_address() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_address(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_address_idempotent() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_address_idempotent(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_address_conflict() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_address_conflict(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_address_balance() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_address_balance(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_address_upgrade() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_address_upgrade(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_pubkey() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_pubkey(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_pubkey_idempotent() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_pubkey_idempotent(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_pubkey_conflict() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_pubkey_conflict(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_pubkey_balance() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_pubkey_balance(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_spend_from_standalone_pubkey() {
        zcash_client_backend::data_api::testing::transparent::spend_from_standalone_pubkey(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_p2sh() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_p2sh(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_p2sh_idempotent() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_p2sh_idempotent(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_p2sh_conflict() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_p2sh_conflict(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_import_standalone_transparent_p2sh_balance() {
        zcash_client_backend::data_api::testing::transparent::import_standalone_transparent_p2sh_balance(
            TestDbFactory::default(),
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn test_spend_from_standalone_p2sh() {
        zcash_client_backend::data_api::testing::transparent::spend_from_standalone_p2sh(
            TestDbFactory::default(),
            BlockCache::new(),
        );
    }

    #[test]
    fn ephemeral_address_management() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let birthday = st.test_account().unwrap().birthday().clone();
        let account0_uuid = st.test_account().unwrap().account().id();
        let account0_id = get_account_ref(&st.wallet().db().conn, account0_uuid).unwrap();

        // The chain height must be known in order to reserve addresses, as we store the height at
        // which the address was considered to be exposed.
        st.wallet_mut()
            .db_mut()
            .update_chain_tip(birthday.height())
            .unwrap();

        let check = |db: &WalletDb<_, _, _, _>, account_id| {
            eprintln!("checking {account_id:?}");
            let gap_start = find_gap_start(
                &db.conn,
                account_id,
                TransparentKeyScope::EPHEMERAL,
                db.gap_limits.ephemeral(),
            );
            assert_matches!(
                gap_start, Ok(addr_index)
                    if addr_index == Some(NonHardenedChildIndex::ZERO)
            );
            //assert_matches!(ephemeral::first_unstored_index(&db.conn, account_id), Ok(addr_index) if addr_index == GAP_LIMIT);

            let known_addrs = ephemeral::get_known_ephemeral_addresses(
                &db.conn,
                &db.params,
                &db.gap_limits,
                account_id,
                None,
            )
            .unwrap();

            let expected_metadata: Vec<TransparentAddressMetadata> = (0..db.gap_limits.ephemeral())
                .map(|i| {
                    ephemeral::metadata(
                        NonHardenedChildIndex::from_index(i).unwrap(),
                        Exposure::Unknown,
                        None,
                    )
                })
                .collect();
            let actual_metadata: Vec<TransparentAddressMetadata> =
                known_addrs.into_iter().map(|(_, meta)| meta).collect();
            assert_eq!(actual_metadata, expected_metadata);

            let transaction = &db.conn.unchecked_transaction().unwrap();
            // reserve half the addresses (rounding down)
            let reserved = reserve_next_n_addresses(
                transaction,
                &db.params,
                account_id,
                TransparentKeyScope::EPHEMERAL,
                db.gap_limits.ephemeral(),
                (db.gap_limits.ephemeral() / 2) as usize,
            )
            .unwrap();
            assert_eq!(reserved.len(), (db.gap_limits.ephemeral() / 2) as usize);

            // we have not yet used any of the addresses, so the maximum available address index
            // should not have increased, and therefore attempting to reserve a full gap limit
            // worth of addresses should fail.
            assert_matches!(
                reserve_next_n_addresses(
                    transaction,
                    &db.params,
                    account_id,
                    TransparentKeyScope::EPHEMERAL,
                    db.gap_limits.ephemeral(),
                    db.gap_limits.ephemeral() as usize
                ),
                Err(SqliteClientError::ReachedGapLimit(..))
            );
        };

        check(st.wallet().db(), account0_id);

        // Creating a new account should initialize `ephemeral_addresses` for that account.
        let seed1 = vec![0x01; 32];
        let (account1_uuid, _usk) = st
            .wallet_mut()
            .db_mut()
            .create_account("test1", &Secret::new(seed1), &birthday, None)
            .unwrap();
        let account1_id = get_account_ref(&st.wallet().db().conn, account1_uuid).unwrap();
        assert_ne!(account0_id, account1_id);
        check(st.wallet().db(), account1_id);
    }

    #[test]
    fn mark_transparent_addresses_exposed() {
        zcash_client_backend::data_api::testing::transparent::mark_transparent_addresses_exposed(
            TestDbFactory::default(),
        );
    }

    #[test]
    fn mark_transparent_addresses_exposed_bulk() {
        zcash_client_backend::data_api::testing::transparent::mark_transparent_addresses_exposed_bulk(
            TestDbFactory::default(),
        );
    }

    #[test]
    fn mark_transparent_addresses_exposed_unknown_address() {
        zcash_client_backend::data_api::testing::transparent::mark_transparent_addresses_exposed_unknown_address(
            TestDbFactory::default(),
        );
    }

    /// Scenarios for the funding account that a transparent output reports, which
    /// [`super::to_unspent_transparent_output`] takes from [`super::list_funding_accounts`].
    ///
    /// Each scenario builds a transparent output through the wallet's own write path, then
    /// writes the spent notes of its creating transaction directly: the wallet cannot yet be
    /// driven to produce a transaction that spends Ironwood value, and the point under test is
    /// what the query makes of those rows once they exist.
    mod funding_accounts {
        use rusqlite::named_params;
        use secrecy::Secret;
        use transparent::bundle::{OutPoint, TxOut};
        use zcash_client_backend::{
            data_api::{
                Account as _, AccountBirthday, WalletRead as _, WalletWrite, chain::ChainState,
                testing::TestBuilder,
            },
            wallet::WalletTransparentOutput,
        };
        use zcash_keys::{
            address::TransparentReceiver,
            keys::{UnifiedAddressRequest, transparent::TransparentKeyScope},
        };
        use zcash_primitives::block::BlockHash;
        use zcash_protocol::{
            consensus::{self, BlockHeight},
            value::Zatoshis,
        };

        use crate::{
            AccountUuid,
            testing::db::TestDbFactory,
            wallet::{get_account_ref, transparent::get_wallet_transparent_output},
        };

        /// Value of the transparent output whose funding account each scenario inspects. It
        /// plays no part in the funding-account computation; the output just has to be
        /// well-formed.
        const FUNDED_OUTPUT_ZATS: Zatoshis = Zatoshis::const_from_u64(10_000);

        /// Value of the Ironwood note that the creating transaction spends.
        const IRONWOOD_INPUT_ZATS: i64 = 200_000;

        /// Value of the Sapling note that the second account contributes in the mixed-pool
        /// scenario. Strictly smaller than [`IRONWOOD_INPUT_ZATS`], so the Ironwood-holding
        /// account is the largest contributor once Ironwood value is counted at all.
        const MIXED_POOL_SAPLING_INPUT_ZATS: i64 = 50_000;
        const _: () = assert!(IRONWOOD_INPUT_ZATS > MIXED_POOL_SAPLING_INPUT_ZATS);

        /// Blocks between the account birthday, the transaction that funds the seeded notes,
        /// the transaction that spends them, and the chain tip. Any positive separation will
        /// do; these scenarios do not depend on confirmation counts.
        const SCENARIO_BLOCK_SPACING: u32 = 10;

        /// Transaction id of the transaction in which the seeded notes were received. It only
        /// has to be distinct from the ids the wallet generates for its own transactions.
        const NOTE_FUNDING_TXID: [u8; 32] = [0xf0; 32];

        /// `note_version` for a seeded Ironwood note. Ironwood notes are obtained from version
        /// 3 note plaintexts ([ZIP 2005]), which is what
        /// `crate::wallet::orchard::note_version_code(NoteVersion::V3)` encodes; that helper is
        /// not reachable here because it lives behind the `orchard` feature, while the Ironwood
        /// tables (and these tests) exist regardless of it.
        ///
        /// [ZIP 2005]: https://zips.z.cash/zip-2005
        const IRONWOOD_NOTE_VERSION: i64 = 3;

        /// Placeholder note components. Nothing here decrypts or re-derives the seeded notes,
        /// so any well-formed value satisfies the columns' `NOT NULL` constraints.
        const NOTE_DIVERSIFIER: [u8; 11] = [0; 11];
        const NOTE_COMPONENT: [u8; 32] = [0; 32];

        /// Output/action index of each seeded note. Every seeded note is alone in its pool
        /// within its transaction, so this satisfies the tables' uniqueness constraints.
        const NOTE_OUTPUT_INDEX: i64 = 0;

        /// A seeded note is never itself change; each is an ordinary receipt that a later
        /// transaction spends.
        const NOTE_IS_CHANGE: bool = false;

        /// The state each scenario starts from: a wallet with two accounts, a transparent
        /// output belonging to account A, and the internal ids needed to attach spent notes to
        /// the transaction that created it.
        struct Scenario {
            account_a_uuid: AccountUuid,
            account_a_id: i64,
            account_b_uuid: AccountUuid,
            account_b_id: i64,
            outpoint: OutPoint,
            /// `transactions.id_tx` of the transaction that created the transparent output.
            creating_tx_id: i64,
            /// `transactions.id_tx` of the earlier transaction in which the seeded notes were
            /// received.
            note_funding_tx_id: i64,
        }

        /// Builds the state described by [`Scenario`], leaving `st` holding the wallet.
        ///
        /// The transparent output is written through `put_received_transparent_utxo` so that
        /// its address, script, and creating transaction are exactly what the wallet would
        /// record for a real output.
        macro_rules! scenario {
            ($st:ident) => {{
                let account_a_uuid = $st.test_account().unwrap().id();
                let birthday = $st.test_account().unwrap().birthday().height();

                let taddr = *$st
                    .wallet()
                    .get_last_generated_address_matching(
                        account_a_uuid,
                        UnifiedAddressRequest::AllAvailableKeys,
                    )
                    .unwrap()
                    .unwrap()
                    .transparent()
                    .and_then(TransparentReceiver::legacy)
                    .unwrap();

                // A second account, so that a scenario can pit two accounts' contributions
                // against each other.
                let account_b_birthday = AccountBirthday::from_parts(
                    ChainState::empty(birthday - 1, BlockHash([0; 32])),
                    None,
                );
                let (account_b_uuid, _) = $st
                    .wallet_mut()
                    .create_account("b", &Secret::new(vec![42u8; 32]), &account_b_birthday, None)
                    .unwrap();

                let note_funding_height = birthday + SCENARIO_BLOCK_SPACING;
                let created_at = note_funding_height + SCENARIO_BLOCK_SPACING;
                $st.wallet_mut()
                    .update_chain_tip(created_at + SCENARIO_BLOCK_SPACING)
                    .unwrap();

                let outpoint = OutPoint::fake();
                let utxo = WalletTransparentOutput::from_parts(
                    outpoint.clone(),
                    TxOut::new(FUNDED_OUTPUT_ZATS, taddr.script().into()),
                    Some(created_at),
                    Some(account_a_uuid),
                    Some(TransparentKeyScope::EXTERNAL),
                    None,
                )
                .unwrap();
                $st.wallet_mut()
                    .put_received_transparent_utxo(&utxo)
                    .unwrap();

                let conn = &$st.wallet().db().conn;
                let account_a_id = get_account_ref(conn, account_a_uuid).unwrap().0;
                let account_b_id = get_account_ref(conn, account_b_uuid).unwrap().0;
                let creating_tx_id = conn
                    .query_row(
                        "SELECT id_tx FROM transactions WHERE txid = :txid",
                        named_params! { ":txid": &outpoint.hash()[..] },
                        |row| row.get::<_, i64>(0),
                    )
                    .unwrap();
                let note_funding_tx_id = insert_note_funding_transaction(conn, note_funding_height);

                Scenario {
                    account_a_uuid,
                    account_a_id,
                    account_b_uuid,
                    account_b_id,
                    outpoint,
                    creating_tx_id,
                    note_funding_tx_id,
                }
            }};
        }

        /// Records the transaction in which the seeded notes were received, and returns its
        /// `transactions.id_tx`.
        fn insert_note_funding_transaction(
            conn: &rusqlite::Connection,
            mined_height: BlockHeight,
        ) -> i64 {
            conn.execute(
                "INSERT INTO transactions (txid, mined_height, min_observed_height)
                 VALUES (:txid, :mined_height, :mined_height)",
                named_params! {
                    ":txid": &NOTE_FUNDING_TXID[..],
                    ":mined_height": u32::from(mined_height),
                },
            )
            .unwrap();

            conn.last_insert_rowid()
        }

        /// Gives `account_id` an Ironwood note in `funding_tx_id`, and records `spending_tx_id`
        /// as having spent it.
        fn spend_an_ironwood_note(
            conn: &rusqlite::Connection,
            account_id: i64,
            funding_tx_id: i64,
            spending_tx_id: i64,
            value: i64,
        ) {
            conn.execute(
                "INSERT INTO ironwood_received_notes
                 (transaction_id, action_index, account_id, diversifier, value, rho, rseed,
                  is_change, note_version)
                 VALUES (:tx, :action_index, :account, :diversifier, :value, :note_component,
                         :note_component, :is_change, :note_version)",
                named_params! {
                    ":tx": funding_tx_id,
                    ":action_index": NOTE_OUTPUT_INDEX,
                    ":account": account_id,
                    ":diversifier": &NOTE_DIVERSIFIER[..],
                    ":value": value,
                    ":note_component": &NOTE_COMPONENT[..],
                    ":is_change": NOTE_IS_CHANGE,
                    ":note_version": IRONWOOD_NOTE_VERSION,
                },
            )
            .unwrap();
            let note_id = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO ironwood_received_note_spends
                 (ironwood_received_note_id, transaction_id)
                 VALUES (:note_id, :tx)",
                named_params! { ":note_id": note_id, ":tx": spending_tx_id },
            )
            .unwrap();
        }

        /// Gives `account_id` a Sapling note in `funding_tx_id`, and records `spending_tx_id`
        /// as having spent it.
        fn spend_a_sapling_note(
            conn: &rusqlite::Connection,
            account_id: i64,
            funding_tx_id: i64,
            spending_tx_id: i64,
            value: i64,
        ) {
            conn.execute(
                "INSERT INTO sapling_received_notes
                 (transaction_id, output_index, account_id, diversifier, value, rcm, is_change)
                 VALUES (:tx, :output_index, :account, :diversifier, :value, :note_component,
                         :is_change)",
                named_params! {
                    ":tx": funding_tx_id,
                    ":output_index": NOTE_OUTPUT_INDEX,
                    ":account": account_id,
                    ":diversifier": &NOTE_DIVERSIFIER[..],
                    ":value": value,
                    ":note_component": &NOTE_COMPONENT[..],
                    ":is_change": NOTE_IS_CHANGE,
                },
            )
            .unwrap();
            let note_id = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO sapling_received_note_spends
                 (sapling_received_note_id, transaction_id)
                 VALUES (:note_id, :tx)",
                named_params! { ":note_id": note_id, ":tx": spending_tx_id },
            )
            .unwrap();
        }

        /// The funding account the wallet reports for the scenario's transparent output.
        fn reported_funding_account<P: consensus::Parameters>(
            conn: &rusqlite::Connection,
            params: &P,
            outpoint: &OutPoint,
        ) -> Option<AccountUuid> {
            get_wallet_transparent_output(conn, params, outpoint, None)
                .unwrap()
                .expect("the seeded transparent output is retrievable")
                .funding_account()
                .copied()
        }

        /// Scenario: a transparent output whose creating transaction was funded entirely from
        /// the Ironwood pool has no funding account at all.
        ///
        /// This is the ordinary post-NU6.3 case rather than an exotic one: no value may be
        /// added to the Orchard pool after the turnstile, so a wallet that has crossed it holds
        /// its shielded value in Ironwood, and every deshielding transaction it makes is funded
        /// from there. The output is the wallet's own, created by the wallet's own transaction,
        /// and yet it reports no account as having funded it.
        #[test]
        fn scenario_ironwood_funded_output_reports_no_funding_account() {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_account_from_sapling_activation(BlockHash([0; 32]))
                .build();
            let scenario = scenario!(st);

            spend_an_ironwood_note(
                &st.wallet().db().conn,
                scenario.account_a_id,
                scenario.note_funding_tx_id,
                scenario.creating_tx_id,
                IRONWOOD_INPUT_ZATS,
            );

            assert_eq!(
                reported_funding_account(&st.wallet().db().conn, st.network(), &scenario.outpoint),
                Some(scenario.account_a_uuid),
                "the bug: an output funded entirely from Ironwood reports no funding account, \
                 because the funding-account query counts no Ironwood value",
            );
        }

        /// Scenario: on a transaction funded from two pools by two accounts, the account with
        /// the larger contribution loses to the account with the smaller one.
        ///
        /// A transparent output records at most one funding account, chosen as the largest
        /// contributor. With Ironwood value uncounted, account A's larger Ironwood
        /// contribution is invisible, so account B wins on the strength of a smaller Sapling
        /// note. This is worse than the scenario above: the answer is not absent but wrong, and
        /// nothing downstream can tell that it is.
        #[test]
        fn scenario_largest_ironwood_contributor_loses_to_a_smaller_one() {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_account_from_sapling_activation(BlockHash([0; 32]))
                .build();
            let scenario = scenario!(st);

            spend_an_ironwood_note(
                &st.wallet().db().conn,
                scenario.account_a_id,
                scenario.note_funding_tx_id,
                scenario.creating_tx_id,
                IRONWOOD_INPUT_ZATS,
            );
            spend_a_sapling_note(
                &st.wallet().db().conn,
                scenario.account_b_id,
                scenario.note_funding_tx_id,
                scenario.creating_tx_id,
                MIXED_POOL_SAPLING_INPUT_ZATS,
            );

            let reported =
                reported_funding_account(&st.wallet().db().conn, st.network(), &scenario.outpoint);
            assert_ne!(
                reported,
                Some(scenario.account_b_uuid),
                "the bug: the smaller Sapling contributor is reported as the funding account, \
                 because the larger Ironwood contribution is not counted",
            );
            assert_eq!(
                reported,
                Some(scenario.account_a_uuid),
                "the largest contributor funds the output, whichever pool it contributed from",
            );
        }
    }
}
