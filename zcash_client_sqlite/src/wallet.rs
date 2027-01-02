//! Functions for querying information in the wallet database.
//!
//! These functions should generally not be used directly; instead,
//! their functionality is available via the [`WalletRead`] and
//! [`WalletWrite`] traits.
//!
//! [`WalletRead`]: zcash_client_backend::data_api::WalletRead
//! [`WalletWrite`]: zcash_client_backend::data_api::WalletWrite
//!
//! # Views
//!
//! The wallet database exposes the following views as part of its public API:
//!
//! ## `v_transactions`
//!
//! This view exposes the history of transactions that affect the balance of each account in the
//! wallet. A transaction may be represented by multiple rows in this view, one for each account in
//! the wallet that contributes funds to or receives funds from the transaction in question. Each
//! row of the view contains:
//! - `account_balance_delta`: the net effect of the transaction on the associated account's
//!   balance. This value is positive when funds are received by the account, and negative when the
//!   balance of the account decreases due to a spend.
//! - `pq_spent` and `pq_received`: the gross values, in zatoshis, of the account's recorded
//!   post-quantum transparent coins spent and received by the transaction, respectively. Each
//!   value is nonnegative and is zero when no corresponding coins are known. These amounts are
//!   included in `total_spent` and `total_received`.
//! - `fee_paid`: the total fee paid to send the transaction, as a positive value. This fee is
//!   associated with the transaction (similar to e.g. `txid` or `mined_height`), and not with any
//!   specific account involved with that transaction. ` If multiple rows exist for a single
//!   transaction, this fee amount will be repeated for each such row. Therefore, if more than one
//!   of the wallet's accounts is involved with the transaction, this fee should be considered only
//!   once in determining the total value sent from the wallet as a whole.
//! - `pool_crossing_value`: non-NULL exactly when the transaction is a wallet-internal transfer
//!   that moves the account's own funds between shielded pools (for example, a ZIP 318
//!   Orchard -> Ironwood migration transfer): every wallet-spent note and wallet-received output
//!   is shielded, the account spent at least one note, at least one output was received in a pool
//!   the account spent nothing from, and no external outputs of the transaction are known. Its
//!   value is the total received in the pools the account did not spend from, the amount that
//!   crossed. For such a transaction `account_balance_delta` is just the negated fee, so this is
//!   the amount to present to a user rather than the balance delta; deriving one from
//!   `total_spent` or `total_received` instead overstates the crossing whenever the transaction
//!   also returns change to a pool it spent from. Use `pool_crossing_value IS NOT NULL` as the
//!   classification predicate; there is deliberately no separate boolean column, since it would
//!   restate the same condition in a second place that could drift. A payment that returns value
//!   to one of the wallet's own addresses is classified once the wallet has observed the returned
//!   output (which the scanner marks as change); while such a transaction is unmined it is
//!   treated as an ordinary payment.
//!
//! `v_transactions_with_pending_migrations` also exposes these columns, with zeros for scheduled
//! migration transactions that have not been broadcast. It lists only the scheduled transactions
//! that are built. In a Sapling to Ironwood migration, a transaction that spends a note of the
//! migration itself is built once that note is mined, and a truncation of the wallet (a reorg, or a
//! rewind on an unchanged chain) can require it to be built again; until then it has no row.
//!
//! ### Seed Phrase with Single Account
//!
//! In the case that the seed phrase for in this wallet has only been used to create a single
//! account, this view will contain one row per transaction, in the case that
//! `account_balance_delta` is negative, it is usually safe to add `fee_paid` back to the
//! `account_balance_delta` value to determine the amount sent to addresses outside the wallet.
//!
//! ### Seed Phrase with Multiple Accounts
//!
//! In the case that the seed phrase for in this wallet has been used to create multiple accounts,
//! this view may contain multiple rows per transaction, one for each account involved. In this
//! case, the total amount sent to addresses outside the wallet can usually be calculated by
//! grouping rows by `id_tx` and then using `SUM(account_balance_delta) + MAX(fee_paid)`.
//!
//! ### Imported Seed Phrases
//!
//! If a seed phrase is imported, and not every account associated with it is loaded into the
//! wallet, this view may show partial information about some transactions. In particular, any
//! computation that involves both `account_balance_delta` and `fee_paid` is likely to be
//! inaccurate.
//!
//! ## `v_tx_outputs`
//!
//! This view exposes the history of transaction outputs received by and sent from the wallet,
//! keyed by transaction ID, pool type, and output index. The contents of this view are useful for
//! producing a detailed report of the effects of a transaction. Each row of this view contains:
//! - `from_account_id` for sent outputs, the account from which the value was sent.
//! - `to_account_id` in the case that the output was received by an account in the wallet, the
//!   identifier for the account receiving the funds.
//! - `to_address` the address to which an output was sent, or the address at which value was
//!   received in the case of received transparent funds.
//! - `value` the value of the output. This is always a positive number, for both sent and received
//!   outputs.
//! - `is_change` a boolean flag indicating whether this is a change output belonging to the
//!   wallet.
//! - `memo` the shielded memo associated with the output, if any.

use std::{
    collections::{HashMap, HashSet},
    convert::TryFrom,
    io::{self, Cursor},
    num::NonZeroU32,
    ops::{Range, RangeInclusive},
    time::SystemTime,
};

use encoding::{
    KeyScope, ReceiverFlags, account_kind_code, decode_diversifier_index_be,
    encode_diversifier_index_be, memo_repr, parse_pool_code, pool_code,
};
use incrementalmerkletree::{Marking, Retention};
use rusqlite::{self, Connection, OptionalExtension, named_params, params};
use secrecy::{ExposeSecret, SecretVec};
use shardtree::{error::ShardTreeError, store::ShardStore};
use tracing::warn;
use uuid::Uuid;

use zcash_address::{
    ZcashAddress,
    unified::{MetadataTypecode, Typecode},
};
use zcash_client_backend::{
    DecryptedOutput,
    data_api::{
        Account as _, AccountBalance, AccountBirthday, AccountPurpose, AccountSource, AddressInfo,
        AddressSource, BlockMetadata, ChangeReceivers, Progress, Ratio, ReceivedTransactionOutput,
        SAPLING_SHARD_HEIGHT, SentTransaction, SentTransactionOutput, TransactionDataRequest,
        TransactionStatus, WalletSummary, Zip32Derivation,
        anchor_retention::AnchorRetentionInterval,
        chain::ChainState,
        error::{FindAccountForAddressError, RewindError},
        scanning::{ScanPriority, ScanRange},
        wallet::{ConfirmationsPolicy, SpendPurpose, TargetHeight},
    },
    wallet::{Note, NoteId, Recipient, WalletTx},
};
use zcash_keys::{
    address::{Address, Receiver, TransparentReceiver, UnifiedAddress},
    encoding::AddressCodec,
    keys::{
        AddressGenerationError, UnifiedAddressRequest, UnifiedFullViewingKey,
        UnifiedIncomingViewingKey, UnifiedSpendingKey,
    },
};
use zcash_primitives::{
    block::BlockHash,
    merkle_tree::{HashSer, read_commitment_tree},
    transaction::{Transaction, coinbase::is_coinbase, fees::zip317},
};
use zcash_protocol::{
    PoolType, ShieldedPool, TxId,
    consensus::{self, BlockHeight, BranchId, NetworkUpgrade, Parameters, TxIndex},
    memo::{Memo, MemoBytes},
    value::{ZatBalance, Zatoshis},
    zip315::{self, Epoch},
};
use zip32::{DiversifierIndex, fingerprint::SeedFingerprint};

use self::{
    common::{
        TableConstants, default_tx_expiry_delta_sql, table_constants,
        tx_spends_account_output_condition,
    },
    scanning::{priority_code, replace_queue_entries},
};
use crate::{
    AccountRef, AccountUuid, AddressRef, PRUNING_DEPTH, SqlTransaction, TransferType, TxRef,
    WalletCommitmentTrees, WalletDb,
    error::{BackendError, SqliteClientError},
    util::Clock,
    wallet::{
        commitment_tree::{SqliteShardStore, max_checkpoint_at_or_below},
        encoding::LEGACY_ADDRESS_INDEX_NULL,
    },
};

#[cfg(feature = "transparent-inputs")]
use {
    crate::GapLimits,
    ::transparent::{
        address::TransparentAddress,
        bundle::{OutPoint, TxOut},
    },
    rusqlite::types::Value,
    std::rc::Rc,
    zcash_client_backend::{
        data_api::DecryptedTransaction,
        wallet::{WalletTransparentOutput, transparent_address_observations},
    },
    zcash_keys::keys::{
        ReceiverRequirement::*,
        ReceiverRequirements,
        transparent::{IncomingViewingKey as _, NonHardenedChildIndex, TransparentKeyScope},
        zip273::PqKeyIndex,
    },
};

#[cfg(feature = "orchard")]
use zcash_client_backend::data_api::{IRONWOOD_SHARD_HEIGHT, ORCHARD_SHARD_HEIGHT};

use FindAccountForAddressError as E;
#[cfg(feature = "transparent-key-import")]
use zcash_script::{descriptor::sh, script::Evaluable};
#[cfg(feature = "zcashd-compat")]
use {
    crate::wallet::encoding::{decode_legacy_account_index, encode_legacy_account_index},
    zcash_keys::keys::zcashd,
};

pub(crate) mod attribution;
pub mod commitment_tree;
pub(crate) mod common;
mod db;
pub(crate) mod encoding;
pub mod init;
pub(crate) mod locking;
#[cfg(feature = "orchard")]
pub(crate) mod orchard;
pub(crate) mod sapling;
pub(crate) mod scanning;
#[cfg(feature = "transparent-inputs")]
pub(crate) mod transparent;
#[cfg(feature = "zip-48")]
pub(crate) mod zip48;

pub(crate) const BLOCK_SAPLING_FRONTIER_ABSENT: &[u8] = &[0x0];

/// A constant for use in converting Unix timestamps to shielded-only diversifier indices. The
/// value here is intended to be added to the current time, in seconds since the epoch, to obtain
/// an index that is greater than or equal to 2^32. While it would be possible to use indices in
/// the range 2^31..2^32, we wish to avoid any confusion with indices in the BIP 32 child
/// index derivation space.
///
/// 2^32 - (date --date "Oct 28, 2016 07:56 UTC" +%s)
pub(crate) const MIN_SHIELDED_DIVERSIFIER_OFFSET: u64 = 2817325936;

fn parse_account_source(
    account_kind: u32,
    hd_seed_fingerprint: Option<[u8; 32]>,
    hd_account_index: Option<u32>,
    #[cfg(feature = "zcashd-compat")] legacy_account_index: i64,
    spending_key_available: bool,
    key_source: Option<String>,
) -> Result<AccountSource, SqliteClientError> {
    let derivation = hd_seed_fingerprint
        .zip(hd_account_index)
        .map(|(seed_fp, idx)| {
            zip32::AccountId::try_from(idx).map_or_else(
                |_| {
                    Err(SqliteClientError::CorruptedData(
                        "ZIP-32 account ID is out of range.".to_string(),
                    ))
                },
                |idx| {
                    Ok(Zip32Derivation::new(
                        SeedFingerprint::from_bytes(seed_fp),
                        idx,
                        #[cfg(feature = "zcashd-compat")]
                        decode_legacy_account_index(legacy_account_index)?,
                    ))
                },
            )
        })
        .transpose()?;

    match (account_kind, derivation) {
        (0, Some(derivation)) => Ok(AccountSource::Derived {
            derivation,
            key_source,
        }),
        (1, derivation) => Ok(AccountSource::Imported {
            purpose: if spending_key_available {
                AccountPurpose::Spending { derivation }
            } else {
                AccountPurpose::ViewOnly
            },
            key_source,
        }),
        (0, None) => Err(SqliteClientError::CorruptedData(
            "Wallet DB account_kind constraint violated".to_string(),
        )),
        (_, _) => Err(SqliteClientError::CorruptedData(
            "Unrecognized account_kind".to_string(),
        )),
    }
}

/// The viewing key that an [`Account`] has available to it.
#[derive(Debug, Clone)]
pub(crate) enum ViewingKey {
    /// A full viewing key.
    ///
    /// This is available to derived accounts, as well as accounts directly imported as
    /// full viewing keys. Use [`ViewingKey::full`] to construct this variant.
    Full {
        ufvk: Box<UnifiedFullViewingKey>,
        /// The incoming viewing key derived from `ufvk`.
        uivk: Box<UnifiedIncomingViewingKey>,
    },

    /// An incoming viewing key.
    ///
    /// Accounts that have this kind of viewing key cannot be used in wallet contexts,
    /// because they are unable to maintain an accurate balance.
    Incoming(Box<UnifiedIncomingViewingKey>),
}

/// An account stored in a `zcash_client_sqlite` database.
#[derive(Debug, Clone)]
pub struct Account {
    id: AccountRef,
    uuid: AccountUuid,
    name: Option<String>,
    kind: AccountSource,
    viewing_key: ViewingKey,
    birthday: BlockHeight,
}

impl Account {
    /// Returns the default Unified Address for the account, along with the diversifier index that
    /// generated it.
    ///
    /// The diversifier index may be non-zero if the Unified Address includes a Sapling
    /// receiver, and there was no valid Sapling receiver at diversifier index zero.
    pub(crate) fn default_address(
        &self,
        request: UnifiedAddressRequest,
    ) -> Result<(UnifiedAddress, DiversifierIndex), AddressGenerationError> {
        self.uivk().default_address(request)
    }

    pub(crate) fn internal_id(&self) -> AccountRef {
        self.id
    }

    pub(crate) fn birthday(&self) -> BlockHeight {
        self.birthday
    }
}

impl zcash_client_backend::data_api::Account for Account {
    type AccountId = AccountUuid;

    fn id(&self) -> AccountUuid {
        self.uuid
    }

    fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    fn birthday_height(&self) -> BlockHeight {
        self.birthday()
    }

    fn source(&self) -> &AccountSource {
        &self.kind
    }

    fn ufvk(&self) -> Option<&UnifiedFullViewingKey> {
        self.viewing_key.ufvk()
    }

    fn uivk(&self) -> UnifiedIncomingViewingKey {
        self.viewing_key.uivk()
    }
}

impl ViewingKey {
    /// Constructs the viewing key of an account from the full viewing key of the account.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `ufvk`: the full viewing key of the account.
    ///
    /// Outputs: the viewing key, or one of these errors:
    /// - [`SqliteClientError::UnsupportedViewingKey`], if `zcash_keys` cannot derive the incoming
    ///   viewing key of `ufvk`.
    /// - [`SqliteClientError::UnsupportedViewingKeyItem`], if `ufvk` holds a post-quantum P2SH
    ///   item. `zcash_keys` can derive the receivers of such an item, but this crate cannot store
    ///   them correctly in every case. The wallet stores each receiver under its position in the
    ///   list. That position is not the child number if the item does not start at child 0, and
    ///   an index mapping can authorize the receiver at another index. The wallet also does not
    ///   watch the receivers of an account with a full viewing key that lie above its watch
    ///   window.
    ///
    /// Side effects: None.
    pub(crate) fn full(ufvk: UnifiedFullViewingKey) -> Result<Self, SqliteClientError> {
        let uivk = ufvk
            .to_unified_incoming_viewing_key()
            .map_err(SqliteClientError::UnsupportedViewingKey)?;
        if ufvk.has_zip273() {
            return Err(SqliteClientError::UnsupportedViewingKeyItem(
                Typecode::ZIP273,
            ));
        }
        Ok(ViewingKey::Full {
            ufvk: Box::new(ufvk),
            uivk: Box::new(uivk),
        })
    }

    /// Constructs the viewing key of an account from the incoming viewing key of the account.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `uivk`: the incoming viewing key of the account.
    ///
    /// Outputs: the viewing key, or [`SqliteClientError::UnsupportedViewingKeyItem`] if `uivk`
    /// holds an index mapping of post-quantum P2SH receivers. The wallet database stores each
    /// receiver under its position in the list, and permits an address for every stored receiver.
    /// Both can contradict the mapping.
    ///
    /// Side effects: None.
    pub(crate) fn incoming(uivk: UnifiedIncomingViewingKey) -> Result<Self, SqliteClientError> {
        if uivk.zip273_index_mapping().is_some() {
            Err(SqliteClientError::UnsupportedViewingKeyItem(
                Typecode::Metadata(MetadataTypecode::Zip273IndexMapping),
            ))
        } else {
            Ok(ViewingKey::Incoming(Box::new(uivk)))
        }
    }

    /// Constructs the viewing key of an account from the full viewing key that the wallet stores
    /// for the account.
    ///
    /// The wallet stores a threshold policy with an index mapping that authorizes no address for
    /// a policy account, and for no other account. [`Self::full`] refuses such a key, so that an
    /// import of a viewing key cannot add an account without its policy.
    ///
    /// Preconditions: `ufvk` comes from the `accounts` table, or the caller stores the policy of
    /// `ufvk` for the account in the same transaction.
    ///
    /// Inputs:
    /// - `ufvk`: the full viewing key of the account.
    ///
    /// Outputs: the viewing key. For any other key than the key of a policy account, the outputs
    /// are those of [`Self::full`]. Returns [`SqliteClientError::UnsupportedViewingKey`] if
    /// `zcash_keys` cannot derive the incoming viewing key of `ufvk`.
    ///
    /// Side effects: None.
    pub(crate) fn stored(ufvk: UnifiedFullViewingKey) -> Result<Self, SqliteClientError> {
        if is_monitoring_only_policy(&ufvk) {
            let uivk = ufvk
                .to_unified_incoming_viewing_key()
                .map_err(SqliteClientError::UnsupportedViewingKey)?;
            Ok(ViewingKey::Full {
                ufvk: Box::new(ufvk),
                uivk: Box::new(uivk),
            })
        } else {
            Self::full(ufvk)
        }
    }

    /// Returns whether this is the viewing key of a policy account. The wallet watches the
    /// receivers of such a key, and issues no address for the key.
    fn is_monitoring_only(&self) -> bool {
        self.ufvk().is_some_and(is_monitoring_only_policy)
    }

    fn ufvk(&self) -> Option<&UnifiedFullViewingKey> {
        match self {
            ViewingKey::Full { ufvk, .. } => Some(ufvk),
            ViewingKey::Incoming(_) => None,
        }
    }

    fn uivk(&self) -> UnifiedIncomingViewingKey {
        match self {
            ViewingKey::Full { uivk, .. } | ViewingKey::Incoming(uivk) => uivk.as_ref().clone(),
        }
    }
}

/// Returns whether a full viewing key holds the threshold policy of a [ZIP 48] Revision 1 wallet,
/// with an index mapping that authorizes no address.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
fn is_monitoring_only_policy(ufvk: &UnifiedFullViewingKey) -> bool {
    ufvk.zip273().is_some_and(|item| item.policy().is_some())
        && ufvk
            .zip273_index_mapping()
            .is_some_and(|mapping| mapping.records().is_empty())
}

/// Serialized IVK items extracted from a [`UnifiedIncomingViewingKey`] for storage
/// in the `accounts` table cache columns.
struct IvkItemCache {
    orchard: Option<Vec<u8>>,
    sapling: Option<Vec<u8>>,
    p2pkh: Option<Vec<u8>>,
    p2sh: Option<Vec<u8>>,
}

impl IvkItemCache {
    fn from_uivk(uivk: &UnifiedIncomingViewingKey) -> Self {
        #[cfg(feature = "orchard")]
        let orchard = uivk.orchard().as_ref().map(|k| k.to_bytes().to_vec());
        #[cfg(not(feature = "orchard"))]
        let orchard = None;

        let sapling = uivk.sapling().as_ref().map(|k| k.to_bytes().to_vec());

        #[cfg(feature = "transparent-inputs")]
        let (p2pkh, p2sh) = (
            uivk.p2pkh().map(|k| k.serialize()),
            uivk.p2sh().map(|k| k.to_bytes()),
        );
        #[cfg(not(feature = "transparent-inputs"))]
        let (p2pkh, p2sh) = (None, None);

        IvkItemCache {
            orchard,
            sapling,
            p2pkh,
            p2sh,
        }
    }
}

pub(crate) fn seed_matches_derived_account<P: consensus::Parameters>(
    params: &P,
    seed: &SecretVec<u8>,
    seed_fingerprint: &SeedFingerprint,
    account_index: zip32::AccountId,
    uivk: &UnifiedIncomingViewingKey,
) -> Result<bool, SqliteClientError> {
    let seed_fingerprint_match =
        &SeedFingerprint::from_seed(seed.expose_secret()).ok_or_else(|| {
            SqliteClientError::BadAccountData(
                "Seed must be between 32 and 252 bytes in length.".to_owned(),
            )
        })? == seed_fingerprint;

    // `UnifiedIncomingViewingKey`s are not comparable with `Eq`, but Unified Address
    // components are, so we derive corresponding addresses for each key and use
    // those to check whether any components match. The addresses are not given out, so we use
    // the epoch in which an address has a receiver for each component.
    let uivk_match = {
        let usk = UnifiedSpendingKey::from_seed(params, &seed.expose_secret()[..], account_index)
            .map_err(|_| SqliteClientError::KeyDerivationError(account_index))?;

        let (seed_addr, _) = usk
            .to_unified_full_viewing_key()
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))?;
        let (uivk_addr, _) =
            uivk.default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))?;

        #[cfg(not(feature = "orchard"))]
        let orchard_match = false;
        #[cfg(feature = "orchard")]
        let orchard_match = seed_addr
            .orchard()
            .zip(uivk_addr.orchard())
            .map(|(a, b)| a == b)
            == Some(true);

        let sapling_match = seed_addr
            .sapling()
            .zip(uivk_addr.sapling())
            .map(|(a, b)| a == b)
            == Some(true);

        let p2pkh_match = seed_addr
            .transparent()
            .zip(uivk_addr.transparent())
            .map(|(a, b)| a == b)
            == Some(true);

        orchard_match || sapling_match || p2pkh_match
    };

    if seed_fingerprint_match != uivk_match {
        // If these mismatch, it suggests database corruption.
        Err(SqliteClientError::CorruptedData(format!(
            "Seed fingerprint match: {seed_fingerprint_match}, uivk match: {uivk_match}"
        )))
    } else {
        Ok(seed_fingerprint_match && uivk_match)
    }
}

/// Returns whether `index` is the account index that `zcashd` uses for its legacy account, which
/// is the greatest ZIP 32 account index.
fn is_zcashd_legacy_account_index(index: zip32::AccountId) -> bool {
    index.next().is_none()
}

/// Returns the ZIP 32 account index for a new account of the seed with fingerprint `seed_id`: one
/// more than the greatest index that the wallet has for the seed, or zero if it has none.
///
/// This function disregards an account at the index that `zcashd` uses for its legacy account, and
/// never returns that index.
///
/// Returns [`SqliteClientError::Zip32AccountIndexOutOfRange`] if no index is left to return, or if
/// the database has an invalid index for the seed.
pub(crate) fn next_zip32_account_index(
    conn: &rusqlite::Connection,
    seed_id: &SeedFingerprint,
) -> Result<zip32::AccountId, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT hd_account_index FROM accounts WHERE hd_seed_fingerprint = :hd_seed",
    )?;
    let existing_indices = stmt
        .query_and_then([seed_id.to_bytes()], |row| {
            zip32::AccountId::try_from(row.get::<_, u32>(0)?)
                .map_err(|_| SqliteClientError::Zip32AccountIndexOutOfRange)
        })?
        .collect::<Result<Vec<_>, _>>()?;

    existing_indices
        .into_iter()
        .filter(|index| !is_zcashd_legacy_account_index(*index))
        .max()
        .map_or(Some(zip32::AccountId::ZERO), |greatest| {
            greatest
                .next()
                .filter(|index| !is_zcashd_legacy_account_index(*index))
        })
        .ok_or(SqliteClientError::Zip32AccountIndexOutOfRange)
}

pub(crate) fn add_account<P: consensus::Parameters + zip315::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_name: &str,
    kind: &AccountSource,
    viewing_key: ViewingKey,
    birthday: &AccountBirthday,
    #[cfg(feature = "transparent-inputs")] gap_limits: &GapLimits,
) -> Result<Account, SqliteClientError> {
    let uivk = viewing_key.uivk();
    let check_birthday = |account_birthday| {
        if let Some(key_birthday) = uivk.birthday_height()
            && account_birthday > key_birthday
        {
            return Err(SqliteClientError::AccountBirthdayAfterKeyBirthday {
                account_birthday,
                key_birthday,
            });
        }
        Ok(())
    };
    check_birthday(birthday.height())?;

    // Check whether any IVK component collides with an existing account.
    if let Some(existing_account) = get_account_for_uivk(conn, params, &uivk)? {
        // The policy of a policy account determines its viewing key and its receivers, so an
        // import of another viewing key cannot change them.
        #[cfg(feature = "transparent-inputs")]
        if transparent::threshold_policy::is_policy_account(conn, existing_account.internal_id())? {
            return Err(SqliteClientError::AccountCollision(existing_account.id()));
        }
        // Upgrading the key leaves the account's scan start unchanged.
        check_birthday(existing_account.birthday())?;
        match (&viewing_key, existing_account.ufvk()) {
            (ViewingKey::Full { ufvk: new_ufvk, .. }, _) => {
                // FVK import over an existing account. The upgrade function
                // validates that the new FVK strictly adds capability.
                let account =
                    upgrade_account_ufvk(conn, params, &existing_account, kind, new_ufvk, &uivk)?;
                // A new item can change the default diversifier index and the receivers of the
                // default address.
                record_default_address(
                    conn,
                    params,
                    #[cfg(feature = "transparent-inputs")]
                    gap_limits,
                    &account,
                )?;
                #[cfg(feature = "transparent-inputs")]
                transparent::reconcile_and_extend_gaps(
                    conn,
                    params,
                    gap_limits,
                    transparent::observations::ReconcileScope::AllAddresses,
                )?;
                return Ok(account);
            }
            (ViewingKey::Incoming(_), Some(_)) => {
                // IVK-over-FVK: the existing account already has full viewing
                // capability. Importing a lower-capability key is not permitted.
                return Err(SqliteClientError::AccountCollision(existing_account.id()));
            }
            (ViewingKey::Incoming(_), None) => {
                // IVK-over-IVK: the upgrade function validates that the new
                // UIVK strictly adds capability, or holds only items that the
                // account knows and a known export of its post-quantum list.
                let account = upgrade_account_uivk(conn, params, &existing_account, &uivk)?;
                // The new UIVK may extend the post-quantum P2SH list; the stored receivers
                // must agree with it at every index that both hold.
                #[cfg(feature = "transparent-inputs")]
                transparent::pq::store_uivk_receivers(conn, params, account.internal_id(), &uivk)?;
                // A new item can change the default diversifier index and the receivers of the
                // default address.
                record_default_address(
                    conn,
                    params,
                    #[cfg(feature = "transparent-inputs")]
                    gap_limits,
                    &account,
                )?;
                #[cfg(feature = "transparent-inputs")]
                transparent::reconcile_and_extend_gaps(
                    conn,
                    params,
                    gap_limits,
                    transparent::observations::ReconcileScope::AllAddresses,
                )?;
                return Ok(account);
            }
        }
    }

    let account_uuid = AccountUuid(Uuid::new_v4());

    let (derivation, spending_key_available, key_source) = match kind {
        AccountSource::Derived {
            derivation,
            key_source,
        } => (Some(derivation), true, key_source),
        AccountSource::Imported {
            purpose: AccountPurpose::Spending { derivation },
            key_source,
        } => (derivation.as_ref(), true, key_source),
        AccountSource::Imported {
            purpose: AccountPurpose::ViewOnly,
            key_source,
        } => (None, false, key_source),
    };

    let ivk_cache = IvkItemCache::from_uivk(&uivk);

    let birthday_sapling_tree_size = Some(birthday.sapling_frontier().tree_size());
    #[cfg(feature = "orchard")]
    let birthday_orchard_tree_size = Some(birthday.orchard_frontier().tree_size());
    #[cfg(not(feature = "orchard"))]
    let birthday_orchard_tree_size: Option<u64> = None;
    #[cfg(feature = "orchard")]
    let birthday_ironwood_tree_size = Some(
        birthday
            .prior_chain_state()
            .final_ironwood_tree()
            .tree_size(),
    );
    #[cfg(not(feature = "orchard"))]
    let birthday_ironwood_tree_size: Option<u64> = None;

    #[cfg(feature = "zcashd-compat")]
    let zcashd_legacy_address_index =
        encode_legacy_account_index(derivation.and_then(|d| d.legacy_address_index()));
    #[cfg(not(feature = "zcashd-compat"))]
    let zcashd_legacy_address_index: i64 = LEGACY_ADDRESS_INDEX_NULL;

    let ufvk_encoded = viewing_key
        .ufvk()
        .map(|ufvk| ufvk.encode(params))
        .transpose()?;
    let account_id = conn
        .query_row(
            r#"
            INSERT INTO accounts (
                name,
                uuid,
                account_kind, hd_seed_fingerprint, hd_account_index,
                zcashd_legacy_address_index,
                key_source,
                ufvk, uivk,
                orchard_ivk_item_cache, sapling_ivk_item_cache, p2pkh_ivk_item_cache,
                p2sh_ivk_item_cache,
                birthday_height, birthday_sapling_tree_size, birthday_orchard_tree_size,
                birthday_ironwood_tree_size,
                recover_until_height,
                has_spend_key
            )
            VALUES (
                :account_name,
                :uuid,
                :account_kind, :hd_seed_fingerprint, :hd_account_index,
                :zcashd_legacy_address_index,
                :key_source,
                :ufvk, :uivk,
                :orchard_ivk_item_cache, :sapling_ivk_item_cache, :p2pkh_ivk_item_cache,
                :p2sh_ivk_item_cache,
                :birthday_height, :birthday_sapling_tree_size, :birthday_orchard_tree_size,
                :birthday_ironwood_tree_size,
                :recover_until_height,
                :has_spend_key
            )
            RETURNING id
            "#,
            named_params![
                ":account_name": account_name,
                ":uuid": account_uuid.0,
                ":account_kind": account_kind_code(kind),
                ":hd_seed_fingerprint": derivation.map(|d| d.seed_fingerprint().to_bytes()),
                ":hd_account_index": derivation.map(|d| u32::from(d.account_index())),
                ":zcashd_legacy_address_index": zcashd_legacy_address_index,
                ":key_source": key_source,
                ":ufvk": ufvk_encoded,
                ":uivk": uivk.encode(params)?,
                ":orchard_ivk_item_cache": ivk_cache.orchard,
                ":sapling_ivk_item_cache": ivk_cache.sapling,
                ":p2pkh_ivk_item_cache": ivk_cache.p2pkh,
                ":p2sh_ivk_item_cache": ivk_cache.p2sh,
                ":birthday_height": u32::from(birthday.height()),
                ":birthday_sapling_tree_size": birthday_sapling_tree_size,
                ":birthday_orchard_tree_size": birthday_orchard_tree_size,
                ":birthday_ironwood_tree_size": birthday_ironwood_tree_size,
                ":recover_until_height": birthday.recover_until().map(u32::from),
                ":has_spend_key": i64::from(spending_key_available),
            ],
            |row| row.get(0).map(AccountRef),
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, s)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                // An account conflict occurred. This should already have been caught by
                // the IVK collision check above, but in case it wasn't, make a best
                // effort to determine the AccountRef of the pre-existing row and provide
                // that to our caller.
                if let Ok(colliding_uuid) = conn.query_row(
                    "SELECT uuid FROM accounts WHERE ufvk = ?",
                    params![ufvk_encoded],
                    |row| Ok(AccountUuid(row.get(0)?)),
                ) {
                    return SqliteClientError::AccountCollision(colliding_uuid);
                }

                SqliteClientError::from(rusqlite::Error::SqliteFailure(f, s))
            }
            _ => SqliteClientError::from(e),
        })?;

    let account = Account {
        id: account_id,
        name: Some(account_name.to_owned()),
        uuid: account_uuid,
        kind: kind.clone(),
        viewing_key,
        birthday: birthday.height(),
    };

    // Bring the wallet's note commitment tree, scan queue, and birthday metadata into a state
    // consistent with the new account's birthday by rewinding to the chain state prior to the
    // birthday height. The new account is the only entry in `reset_account_birthdays`;
    // existing accounts retain their own birthdays.
    //
    // This handles two concerns that the previous manual implementation couldn't address
    // safely together:
    //   - Note commitment tree data above the pruning floor is removed so that subsequent
    //     re-scanning cannot conflict with stale tree state from prior scans.
    //   - The scan queue above `birthday.height() - 1` is overwritten with a `Historic`
    //     rescan range so that blocks that must be re-scanned for the new account's notes
    //     are queued.
    match rewind_to_chain_state(
        conn,
        params,
        #[cfg(feature = "transparent-inputs")]
        gap_limits,
        birthday.prior_chain_state(),
        std::iter::once(account_uuid).collect(),
    ) {
        Ok(()) => {}
        Err(RewindError::DataSource(e)) => return Err(e),
        Err(RewindError::RewindBeyondBirthdays(_)) => {
            // Cannot occur: `reset_account_birthdays` is non-empty (it contains the new
            // account), so `rewind_to_chain_state`'s contract specifies that this variant is
            // not returned.
            unreachable!(
                "rewind_to_chain_state cannot return RewindBeyondBirthdays with a non-empty \
                 reset_account_birthdays set"
            );
        }
        // `RewindError` is `#[non_exhaustive]`, so a variant introduced by a future
        // `zcash_client_backend` release has no specific handling here until this crate is
        // updated. Fail the account addition rather than proceeding on an unknown outcome.
        Err(e) => {
            return Err(SqliteClientError::BackendError(BackendError::Rewind(
                Box::new(e),
            )));
        }
    }

    // The ignored range always starts at Sapling activation
    let sapling_activation_height = params
        .activation_height(NetworkUpgrade::Sapling)
        // Fall back to the genesis block in regtest mode.
        .unwrap_or_else(|| BlockHeight::from(0));

    // Add the ignored range up to the birthday height.
    if sapling_activation_height < birthday.height() {
        let ignored_range = sapling_activation_height..birthday.height();

        replace_queue_entries::<SqliteClientError>(
            conn,
            &ignored_range,
            Some(ScanRange::from_parts(
                ignored_range.clone(),
                ScanPriority::Ignored,
            ))
            .into_iter(),
            false,
        )?;
    };

    // A policy account has no default address, and the caller stores the receivers of the policy
    // at the key indices equal to their children.
    if account.viewing_key.is_monitoring_only() {
        return Ok(account);
    }

    // Always derive the default Unified Address for the account. If the account's viewing
    // key has fewer components than the wallet supports (most likely due to this being an
    // imported viewing key), derive an address containing the common subset of receivers.
    record_default_address(
        conn,
        params,
        #[cfg(feature = "transparent-inputs")]
        gap_limits,
        &account,
    )?;

    // Store the post-quantum P2SH receivers that the viewing key carries.
    #[cfg(feature = "transparent-inputs")]
    transparent::pq::store_uivk_receivers(conn, params, account_id, &uivk)?;

    // Check every address the wallet now holds against transparent involvement it observed
    // before this account existed. The gap generation above reconciles the windows it derives,
    // but the addresses pre-generated below the default address index are outside any such
    // window, and an account added to a wallet with existing history is exactly the case in
    // which those addresses may already have been paid.
    #[cfg(feature = "transparent-inputs")]
    transparent::reconcile_and_extend_gaps(
        conn,
        params,
        gap_limits,
        transparent::observations::ReconcileScope::AllAddresses,
    )?;

    Ok(account)
}

pub(crate) fn set_account_name(
    conn: &rusqlite::Transaction,
    account_uuid: AccountUuid,
    name: &str,
) -> Result<(), SqliteClientError> {
    let rows_updated = conn.execute(
        "UPDATE accounts SET name = :name WHERE uuid = :account_uuid",
        named_params![
            ":name": name,
            ":account_uuid": account_uuid.0,
        ],
    )?;

    if rows_updated == 0 {
        Err(SqliteClientError::AccountUnknown)
    } else {
        Ok(())
    }
}

/// Makes an account a spending account.
///
/// Preconditions: the application has access to the spending key of the account. If `source` is
/// [`AccountSource::Derived`], its derivation gives the viewing key of the account.
///
/// Inputs:
/// - `account_uuid`: the account.
/// - `source`: the source that the account would have if the wallet imported it now.
///
/// Outputs: `true` if the account is now a spending account, and `false` if the function did not
/// change it. Returns one of these errors:
/// - [`SqliteClientError::AccountCollision`], if another account has the same derivation.
/// - [`SqliteClientError::DbError`], if a statement fails.
///
/// Side effects:
/// - If `source` is [`AccountSource::Derived`], the account becomes a derived account with the
///   derivation of `source`.
/// - If `source` is [`AccountSource::Imported`] with a spending purpose, updates the purpose of the
///   account. Records the derivation of `source` if the account has no derivation, and otherwise
///   keeps the one that the account has.
/// - Does not change the account if `source` is view-only. Does not change a ZIP 48 account or a
///   policy account, which are always view-only.
pub(crate) fn make_account_spending(
    conn: &rusqlite::Transaction,
    account_uuid: AccountUuid,
    source: &AccountSource,
) -> Result<bool, SqliteClientError> {
    let (is_derived, derivation) = match source {
        AccountSource::Derived { derivation, .. } => (true, Some(derivation)),
        AccountSource::Imported {
            purpose: AccountPurpose::Spending { derivation },
            ..
        } => (false, derivation.as_ref()),
        AccountSource::Imported {
            purpose: AccountPurpose::ViewOnly,
            ..
        } => return Ok(false),
    };
    let seed_fingerprint = derivation.map(|d| d.seed_fingerprint().to_bytes());
    let account_index = derivation.map(|d| u32::from(d.account_index()));
    #[cfg(feature = "zcashd-compat")]
    let legacy_address_index =
        encode_legacy_account_index(derivation.and_then(|d| d.legacy_address_index()));
    #[cfg(not(feature = "zcashd-compat"))]
    let legacy_address_index: i64 = LEGACY_ADDRESS_INDEX_NULL;

    // The right-hand sides use the values that the row has before the update.
    conn.execute(
        "UPDATE accounts
         SET has_spend_key = 1,
             account_kind = IIF(:is_derived, :derived_kind, account_kind),
             hd_seed_fingerprint = IIF(
                 :is_derived OR hd_seed_fingerprint IS NULL,
                 :hd_seed_fingerprint,
                 hd_seed_fingerprint
             ),
             hd_account_index = IIF(
                 :is_derived OR hd_seed_fingerprint IS NULL,
                 :hd_account_index,
                 hd_account_index
             ),
             zcashd_legacy_address_index = IIF(
                 :is_derived OR hd_seed_fingerprint IS NULL,
                 :zcashd_legacy_address_index,
                 zcashd_legacy_address_index
             )
         WHERE uuid = :account_uuid
         AND id NOT IN (SELECT account_id FROM zip48_account_descriptors)
         AND id NOT IN (SELECT account_id FROM threshold_policy_accounts)",
        named_params![
            ":is_derived": is_derived,
            ":derived_kind": account_kind_code(source),
            ":hd_seed_fingerprint": seed_fingerprint,
            ":hd_account_index": account_index,
            ":zcashd_legacy_address_index": legacy_address_index,
            ":account_uuid": account_uuid.0,
        ],
    )
    .map(|updated| updated > 0)
    .map_err(|e| {
        if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation)
            && let Ok(other) = conn.query_row(
                "SELECT uuid FROM accounts
                 WHERE hd_seed_fingerprint = :hd_seed_fingerprint
                 AND hd_account_index = :hd_account_index
                 AND zcashd_legacy_address_index = :zcashd_legacy_address_index",
                named_params![
                    ":hd_seed_fingerprint": seed_fingerprint,
                    ":hd_account_index": account_index,
                    ":zcashd_legacy_address_index": legacy_address_index,
                ],
                |row| row.get(0).map(AccountUuid),
            )
        {
            SqliteClientError::AccountCollision(other)
        } else {
            e.into()
        }
    })
}

pub(crate) fn delete_account(
    conn: &rusqlite::Transaction,
    account_uuid: AccountUuid,
) -> Result<(), SqliteClientError> {
    // Update all `sent_notes` records where `to_account_id` refers to the account to be deleted to
    // have the `to_address` field set instead to the address at which the output was received.
    let mut to_account_tx = conn.prepare(
        r#"
        SELECT
            sn.id AS sent_note_id,
            COALESCE(addresses.address, addresses.cached_transparent_receiver_address) AS to_address
        FROM sent_notes sn
        JOIN v_received_outputs ro ON ro.sent_note_id = sn.id
        JOIN addresses ON addresses.id = ro.address_id
        JOIN accounts ta ON ta.id = sn.to_account_id
        WHERE ta.uuid = :account_uuid
        "#,
    )?;

    let mut update_sent_note = conn.prepare(
        r#"
        UPDATE sent_notes
        SET to_address = :to_address, to_account_id = NULL
        WHERE id = :sent_note_id
        "#,
    )?;

    let mut rows = to_account_tx.query(named_params![
        ":account_uuid": account_uuid.0,
    ])?;

    while let Some(row) = rows.next()? {
        if let Some(address) = row.get::<_, Option<String>>("to_address")? {
            update_sent_note.execute(named_params![
                ":sent_note_id": row.get::<_, i64>("sent_note_id")?,
                ":to_address": address
            ])?;
        }
    }

    // Delete all transaction information that is solely linked to this account. This
    // effectively reverts the wallet state for this account to the time before its
    // viewing keys and transparent addresses had been used to scan for information.
    conn.execute(
        r#"
        WITH account_transactions AS (
            SELECT ro.transaction_id
            FROM v_received_outputs ro
            JOIN accounts a ON a.id = ro.account_id
            WHERE a.uuid = :account_uuid
            UNION
            SELECT ros.transaction_id
            FROM v_received_output_spends ros
            JOIN accounts sa ON sa.id = ros.account_id
            WHERE sa.uuid = :account_uuid
        ),
        non_account_transactions AS (
            SELECT ro.transaction_id
            FROM v_received_outputs ro
            JOIN accounts a ON a.id = ro.account_id
            WHERE a.uuid != :account_uuid
            UNION
            SELECT ros.transaction_id
            FROM v_received_output_spends ros
            JOIN accounts sa ON sa.id = ros.account_id
            WHERE sa.uuid != :account_uuid
        )
        DELETE FROM transactions WHERE id_tx IN (
            SELECT transaction_id FROM account_transactions
            EXCEPT
            SELECT transaction_id FROM non_account_transactions
        )
        "#,
        named_params![
            ":account_uuid": account_uuid.0,
        ],
    )?;

    // At this point, the only information remaining about the account is its entry in the
    // accounts table and its addresses; delete them. Any in-progress pool migration for this
    // account is removed by the `ON DELETE CASCADE` on the `account_id` of
    // `orchard_ironwood_migrations` and `sapling_ironwood_migrations` (their own child rows cascade
    // from them in turn).
    conn.execute(
        "DELETE FROM accounts WHERE uuid = :account_uuid",
        named_params![
            ":account_uuid": account_uuid.0,
        ],
    )?;

    Ok(())
}

/// Returns `true` if `address` (an encoded transparent receiver address) is already recorded
/// in the `addresses` table, whether as a derived account receiver or as a prior standalone
/// import.
///
/// A transparent receiver appears at most once in `addresses`, enforced by the UNIQUE index on
/// `cached_transparent_receiver_address`. Callers that would otherwise insert a fresh row for a
/// receiver can use this to detect an existing row and avoid violating that constraint.
#[cfg(feature = "transparent-key-import")]
pub(crate) fn transparent_receiver_address_exists(
    conn: &rusqlite::Connection,
    address: &str,
) -> Result<bool, SqliteClientError> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM addresses WHERE cached_transparent_receiver_address = :address",
            named_params![":address": address],
            |_row| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Returns the row id of an address-only standalone import of the given receiver address in
/// the given account — a [`KeyScope::Foreign`] row with neither imported-material column set —
/// if one exists.
#[cfg(feature = "transparent-key-import")]
fn standalone_address_only_row(
    conn: &rusqlite::Transaction,
    account_id: AccountRef,
    addr_str: &str,
) -> Result<Option<i64>, SqliteClientError> {
    Ok(conn
        .query_row(
            "SELECT id FROM addresses
             WHERE account_id = :account_id
             AND cached_transparent_receiver_address = :address
             AND key_scope = :key_scope
             AND imported_transparent_receiver_pubkey IS NULL
             AND imported_transparent_receiver_script IS NULL",
            named_params![
                ":account_id": account_id.0,
                ":address": addr_str,
                ":key_scope": KeyScope::Foreign.encode(),
            ],
            |row| row.get(0),
        )
        .optional()?)
}

/// Imports a standalone transparent receiver into the given account by its address alone,
/// without any associated key material.
///
/// Returns the number of address rows inserted: `1` when a new receiver row was added, or `0`
/// when nothing was inserted because the receiver address was already present in the wallet.
#[cfg(feature = "transparent-key-import")]
pub(crate) fn import_standalone_transparent_address<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account_uuid: AccountUuid,
    address: ::transparent::address::TransparentAddress,
) -> Result<usize, SqliteClientError> {
    use ::transparent::address::TransparentAddress;

    // Resolve the account up front so an unknown account is reported explicitly, rather than
    // inferred from a zero-row INSERT below.
    let account_id = get_account_ref(conn, account_uuid)?;

    let addr_str = address.encode(params);

    // The only identity an address-only import carries is the address itself, so the
    // cross-account conflict check is on the receiver address of existing standalone imports
    // (of any kind — a standalone import with key material subsumes an address-only one).
    let existing_import_account = conn
        .query_row(
            "SELECT accounts.uuid AS account_uuid
             FROM addresses
             JOIN accounts ON accounts.id = addresses.account_id
             WHERE cached_transparent_receiver_address = :address
             AND key_scope = :key_scope",
            named_params![
                ":address": addr_str,
                ":key_scope": KeyScope::Foreign.encode(),
            ],
            |row| row.get::<_, Uuid>("account_uuid"),
        )
        .optional()?;

    if let Some(current) = existing_import_account {
        if current == account_uuid.expose_uuid() {
            // The address has already been imported; nothing to do.
            return Ok(0);
        } else {
            return Err(SqliteClientError::StandaloneImportConflict(current));
        }
    }

    // If this transparent receiver is already recorded as a derived address, the existing
    // representation already covers it. See `import_standalone_transparent_pubkey_inner` for
    // details of this resolution.
    if transparent_receiver_address_exists(conn, &addr_str)? {
        return Ok(0);
    }

    let receiver_flags = match address {
        TransparentAddress::PublicKeyHash(_) => ReceiverFlags::P2PKH,
        TransparentAddress::ScriptHash(_) => ReceiverFlags::P2SH,
    };

    let rows_affected = conn.execute(
        r#"
        INSERT INTO addresses (
          account_id, key_scope, address, cached_transparent_receiver_address, receiver_flags
        )
        VALUES (
          :account_id, :key_scope, :address, :address, :receiver_flags
        )
        "#,
        named_params![
            ":account_id": account_id.0,
            ":key_scope": KeyScope::Foreign.encode(),
            ":address": addr_str,
            ":receiver_flags": receiver_flags.bits(),
        ],
    )?;

    reconcile_imported_receivers(conn, params, gap_limits, &[address])?;

    // The account is known (resolved above) and the receiver is not already recorded (checked
    // above), so exactly one row is inserted.
    Ok(rows_affected)
}

/// Checks receivers that have just been imported against transparent involvement the wallet
/// already observed, so that a transaction naming one of them is recognized on import.
#[cfg(feature = "transparent-key-import")]
fn reconcile_imported_receivers<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    addresses: &[::transparent::address::TransparentAddress],
) -> Result<(), SqliteClientError> {
    transparent::reconcile_and_extend_gaps(
        conn,
        params,
        gap_limits,
        transparent::observations::ReconcileScope::Addresses(addresses),
    )
}

/// Imports a standalone transparent P2PKH receiver by its pubkey into the given account.
///
/// Returns the number of address rows inserted: `1` when a new receiver row was added, or `0`
/// when nothing was inserted because the receiver address was already present in the wallet.
#[cfg(feature = "transparent-key-import")]
pub(crate) fn import_standalone_transparent_pubkey<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account_uuid: AccountUuid,
    pubkey: secp256k1::PublicKey,
) -> Result<usize, SqliteClientError> {
    // Resolve the account up front so an unknown account is reported explicitly, rather than
    // inferred from a zero-row INSERT.
    let account_id = get_account_ref(conn, account_uuid)?;
    let inserted =
        import_standalone_transparent_pubkey_inner(conn, params, account_uuid, account_id, pubkey)?;
    reconcile_imported_receivers(
        conn,
        params,
        gap_limits,
        &[TransparentAddress::from_pubkey(&pubkey)],
    )?;
    Ok(inserted)
}

/// Imports a batch of standalone transparent P2PKH receivers by their pubkeys into the given
/// account, resolving the account a single time for the whole batch (rather than once per
/// pubkey). Returns the total number of address rows inserted.
#[cfg(feature = "transparent-key-import")]
pub(crate) fn import_standalone_transparent_pubkeys<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account_uuid: AccountUuid,
    pubkeys: &[secp256k1::PublicKey],
) -> Result<usize, SqliteClientError> {
    let account_id = get_account_ref(conn, account_uuid)?;
    let mut inserted = 0;
    for pubkey in pubkeys {
        inserted += import_standalone_transparent_pubkey_inner(
            conn,
            params,
            account_uuid,
            account_id,
            *pubkey,
        )?;
    }

    // Reconciled once for the whole batch: the check is keyed by address, so a batch costs one
    // pass over the receivers rather than one pass per receiver.
    let addresses = pubkeys
        .iter()
        .map(TransparentAddress::from_pubkey)
        .collect::<Vec<_>>();
    reconcile_imported_receivers(conn, params, gap_limits, &addresses)?;

    Ok(inserted)
}

/// Imports a single standalone transparent P2PKH receiver into the account identified by both
/// `account_uuid` (for the cross-account conflict check) and its already-resolved `account_id`.
///
/// Returns the number of address rows inserted (`1` when a new receiver row was added, `0` when
/// nothing was inserted because the receiver address was already present).
#[cfg(feature = "transparent-key-import")]
fn import_standalone_transparent_pubkey_inner<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_uuid: AccountUuid,
    account_id: AccountRef,
    pubkey: secp256k1::PublicKey,
) -> Result<usize, SqliteClientError> {
    let existing_import_account = conn
        .query_row(
            "SELECT accounts.uuid AS account_uuid
             FROM addresses
             JOIN accounts ON accounts.id = addresses.account_id
             WHERE imported_transparent_receiver_pubkey = :imported_transparent_receiver_pubkey",
            named_params![
                ":imported_transparent_receiver_pubkey": pubkey.serialize()
            ],
            |row| row.get::<_, Uuid>("account_uuid"),
        )
        .optional()?;

    if let Some(current) = existing_import_account {
        if current == account_uuid.expose_uuid() {
            // The key has already been imported; nothing to do.
            return Ok(0);
        } else {
            return Err(SqliteClientError::StandaloneImportConflict(current));
        }
    }

    let addr_str = TransparentAddress::from_pubkey(&pubkey).encode(params);

    // If the receiver was previously imported into this account by its address alone (a
    // Foreign-scope row with no key material), upgrade the existing row in place with the
    // pubkey, preserving the row id and hence any attached outputs and exposure state.
    if let Some(row_id) = standalone_address_only_row(conn, account_id, &addr_str)? {
        conn.execute(
            "UPDATE addresses
             SET imported_transparent_receiver_pubkey = :imported_transparent_receiver_pubkey
             WHERE id = :id",
            named_params![
                ":imported_transparent_receiver_pubkey": pubkey.serialize(),
                ":id": row_id,
            ],
        )?;
        return Ok(0);
    }

    // If this transparent receiver is already recorded (for example it was derived as an
    // account receiver, so its row carries a NULL `imported_transparent_receiver_pubkey` and is
    // therefore not matched by the pubkey lookup above), do not insert a second row for the same
    // `cached_transparent_receiver_address`: the UNIQUE index on that column forbids it, and the
    // existing representation already covers the address. This is the import-direction
    // counterpart of the resolution in `store_address_range`, which upgrades an imported receiver
    // in place when the same address is later derived.
    if transparent_receiver_address_exists(conn, &addr_str)? {
        return Ok(0);
    }

    let rows_affected = conn.execute(
        r#"
        INSERT INTO addresses (
          account_id, key_scope, address, cached_transparent_receiver_address,
          receiver_flags, imported_transparent_receiver_pubkey
        )
        VALUES (
          :account_id, :key_scope, :address, :address,
          :receiver_flags, :imported_transparent_receiver_pubkey
        )
        "#,
        named_params![
            ":account_id": account_id.0,
            ":key_scope": KeyScope::Foreign.encode(),
            ":address": addr_str,
            ":receiver_flags": ReceiverFlags::P2PKH.bits(),
            ":imported_transparent_receiver_pubkey": pubkey.serialize()
        ],
    )?;

    // The account is known (resolved above) and the receiver is not already recorded (checked
    // above), so exactly one row is inserted.
    Ok(rows_affected)
}

#[cfg(feature = "transparent-key-import")]
pub(crate) fn import_standalone_transparent_script<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    gap_limits: &GapLimits,
    account_uuid: AccountUuid,
    redeem_script: zcash_script::script::Redeem,
) -> Result<(), SqliteClientError> {
    // Resolve the account up front so an unknown account is reported explicitly, rather than
    // inferred from a zero-row INSERT below.
    let account_id = get_account_ref(conn, account_uuid)?;

    // `sh` refuses a redeem script too large for a P2SH spend to push.
    let script_pubkey = sh(&redeem_script).map_err(|e| {
        SqliteClientError::BadAccountData(format!("Redeem script is not usable for P2SH: {e}"))
    })?;
    let rs_bytes = redeem_script.to_bytes();

    // Do not import script types which do not have a supported spend flow.
    match zcash_script::solver::standard(&redeem_script) {
        Some(zcash_script::solver::ScriptKind::MultiSig { .. }) => (),
        _ => {
            return Err(SqliteClientError::BadAccountData(
                "Redeem script is not a supported P2SH script kind".to_owned(),
            ));
        }
    }

    // `sh()` always produces a valid P2SH scriptPubKey, so `from_script_pubkey`
    // should always succeed here. This is a defensive check.
    let addr = TransparentAddress::from_script_pubkey(&script_pubkey).ok_or_else(|| {
        SqliteClientError::CorruptedData(
            "Could not derive P2SH address from redeem script".to_owned(),
        )
    })?;

    let existing_import_account = conn
        .query_row(
            "SELECT accounts.uuid AS account_uuid
             FROM addresses
             JOIN accounts ON accounts.id = addresses.account_id
             WHERE imported_transparent_receiver_script = :imported_transparent_receiver_script",
            named_params![
                ":imported_transparent_receiver_script": &rs_bytes[..]
            ],
            |row| row.get::<_, Uuid>("account_uuid"),
        )
        .optional()?;

    if let Some(current) = existing_import_account {
        if current == account_uuid.expose_uuid() {
            // The key has already been imported; nothing to do.
            return Ok(());
        } else {
            return Err(SqliteClientError::StandaloneImportConflict(current));
        }
    }

    let addr_str = addr.encode(params);

    // If the receiver was previously imported into this account by its address alone (a
    // Foreign-scope row with no key material), upgrade the existing row in place with the
    // redeem script, preserving the row id and hence any attached outputs and exposure state.
    if let Some(row_id) = standalone_address_only_row(conn, account_id, &addr_str)? {
        conn.execute(
            "UPDATE addresses
             SET imported_transparent_receiver_script = :imported_transparent_receiver_script
             WHERE id = :id",
            named_params![
                ":imported_transparent_receiver_script": &rs_bytes[..],
                ":id": row_id,
            ],
        )?;
        reconcile_imported_receivers(conn, params, gap_limits, &[addr])?;
        return Ok(());
    }

    conn.execute(
        r#"
        INSERT INTO addresses (
          account_id, key_scope, address, cached_transparent_receiver_address,
          receiver_flags, imported_transparent_receiver_script
        )
        VALUES (
          :account_id, :key_scope, :address, :address,
          :receiver_flags, :imported_transparent_receiver_script
        )
        "#,
        named_params![
            ":account_id": account_id.0,
            ":key_scope": KeyScope::Foreign.encode(),
            ":address": addr_str,
            ":receiver_flags": ReceiverFlags::P2SH.bits(),
            ":imported_transparent_receiver_script": &rs_bytes[..]
        ],
    )?;

    reconcile_imported_receivers(conn, params, gap_limits, &[addr])?;

    Ok(())
}

/// Returns the receiver requirements of `request` for `account`, if they require a
/// post-quantum P2SH receiver.
///
/// The post-quantum receivers of an account are the rows that the wallet stores, which a signer
/// may have provisioned after the wallet imported the account's UIVK, so the wallet does not
/// check a [`UnifiedAddressRequest::Custom`] request against the UIVK.
#[cfg(feature = "transparent-inputs")]
pub(crate) fn pq_requirements(
    account: &Account,
    request: UnifiedAddressRequest,
) -> Option<ReceiverRequirements> {
    let requirements = match request {
        UnifiedAddressRequest::Custom(requirements) => Some(requirements),
        UnifiedAddressRequest::AllAvailableKeys(_) => {
            account.uivk().receiver_requirements(request).ok()
        }
    };
    requirements.filter(|requirements| requirements.zip273() == Require)
}

/// Gives out the post-quantum-only Unified Address at `diversifier_index`, from the receivers
/// that the wallet stores for `account`.
///
/// Preconditions: `requirements` require a post-quantum P2SH receiver.
///
/// Inputs: `params`: the network parameters used to encode the address. `account`,
/// `diversifier_index`: the account and the diversifier index. `requirements`: the receiver
/// requirements of the request.
///
/// Outputs: `Ok(None)` if `diversifier_index` is not a post-quantum key index. Otherwise the
/// result of [`transparent::pq::expose_stored_address`] at the key index equal to
/// `diversifier_index`, or an [`AddressGenerationError::ReceiverTypeNotSupported`] error for
/// [`Typecode::ORCHARD`] if `requirements` require an Orchard receiver, because the wallet
/// gives out post-quantum-only addresses.
///
/// Side effects: those of [`transparent::pq::expose_stored_address`].
///
/// [`Typecode::ORCHARD`]: zcash_address::unified::Typecode::ORCHARD
#[cfg(feature = "transparent-inputs")]
pub(crate) fn expose_stored_pq_address<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account: &Account,
    diversifier_index: DiversifierIndex,
    requirements: ReceiverRequirements,
) -> Result<Option<UnifiedAddress>, SqliteClientError> {
    if requirements.orchard() == Require {
        return Err(SqliteClientError::AddressGeneration(
            AddressGenerationError::ReceiverTypeNotSupported(
                zcash_address::unified::Typecode::ORCHARD,
            ),
        ));
    }
    match u32::try_from(diversifier_index)
        .ok()
        .and_then(PqKeyIndex::from_u32)
    {
        Some(key_index) => {
            transparent::pq::expose_stored_address(conn, params, account, key_index).map(Some)
        }
        None => Ok(None),
    }
}

pub(crate) fn get_next_available_address<P: consensus::Parameters, C: Clock>(
    conn: &rusqlite::Transaction,
    params: &P,
    clock: &C,
    account_uuid: AccountUuid,
    request: UnifiedAddressRequest,
    #[cfg(feature = "transparent-inputs")] gap_limits: &GapLimits,
) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, SqliteClientError> {
    let account: Account = match get_account(conn, params, account_uuid)? {
        Some(account) => account,
        None => {
            return Ok(None);
        }
    };

    #[cfg(feature = "transparent-inputs")]
    transparent::threshold_policy::check_issuance(conn, &account)?;

    #[cfg(feature = "transparent-inputs")]
    if let Some(req) = pq_requirements(&account, request) {
        // `ReceiverRequirements::with_zip273` admits only an Orchard receiver beside a
        // post-quantum receiver. The wallet issues post-quantum-only addresses, so it rejects a
        // request that requires an Orchard receiver and satisfies one that allows it.
        if req.orchard() == Require {
            return Err(SqliteClientError::AddressGeneration(
                AddressGenerationError::ReceiverTypeNotSupported(
                    zcash_address::unified::Typecode::ORCHARD,
                ),
            ));
        }
        let (ua, key_index) = transparent::pq::issue_address(conn, params, gap_limits, &account)?;
        return Ok(Some((ua, DiversifierIndex::from(key_index.to_u32()))));
    }

    // This will also ensure that the provided request can be satisfied by the account's UIVK
    let requirements = account.uivk().receiver_requirements(request)?;

    let (addr, diversifier_index) = if account.uivk().derives_at_transparent_index(&requirements) {
        #[cfg(not(feature = "transparent-inputs"))]
        {
            return Err(SqliteClientError::AddressGeneration(
                AddressGenerationError::ReceiverTypeNotSupported(
                    zcash_address::unified::Typecode::P2PKH,
                ),
            ));
        }

        // The address is derived at a transparent child index, so return the first un-exposed
        // address from within the transparent gap limit.
        #[cfg(feature = "transparent-inputs")]
        {
            // The count only bounds the selection, so a gap limit that exceeds `usize` may
            // saturate without changing the result.
            let max_selected = usize::try_from(gap_limits.external().get()).unwrap_or(usize::MAX);

            // Select the indices of the issue window that are available for use as diversifier
            // indices; this also derives and stores the addresses of the window.
            let (window, addrs) = transparent::select_addrs_to_reserve(
                conn,
                params,
                gap_limits,
                account.internal_id(),
                TransparentKeyScope::EXTERNAL,
                max_selected,
            )?;

            // Find the first index that generates an address conforming to the request.
            addrs
                .iter()
                .find_map(|(_, _, address_index, _, _)| {
                    let j = DiversifierIndex::from(*address_index);
                    account.uivk().address(j, request).ok().map(|ua| (ua, j))
                })
                .ok_or(SqliteClientError::ReachedGapLimit(
                    TransparentKeyScope::EXTERNAL,
                    window.last().index().saturating_add(1),
                ))?
        }
    } else {
        // compute a base diversifier index from the timestamp
        let mut j = DiversifierIndex::from(
            clock
                .now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("system time is valid")
                .as_secs()
                .saturating_add(MIN_SHIELDED_DIVERSIFIER_OFFSET),
        );

        let mut find_collision = conn.prepare(
            "SELECT exposed_at_height
             FROM addresses
             WHERE account_id = :account_id
             AND key_scope = :key_scope
             AND diversifier_index_be = :diversifier_index_be",
        )?;

        // search the diversifier space for a diversifier index that creates a valid address
        // satisfying the request and is currently not used in an exposed address
        loop {
            let found_addr = account.uivk().find_address(j, request)?;
            let collision = find_collision
                .query_row(
                    named_params! {
                        ":account_id": account.internal_id().0,
                        ":key_scope": KeyScope::EXTERNAL.encode(),
                        ":diversifier_index_be": &encode_diversifier_index_be(found_addr.1)
                    },
                    |row| row.get::<_, Option<u32>>(0),
                )
                .optional()?
                .flatten();

            if collision.is_none() {
                break found_addr;
            } else {
                j.increment().map_err(|_| {
                    SqliteClientError::AddressGeneration(
                        AddressGenerationError::DiversifierSpaceExhausted,
                    )
                })?;
            }
        }
    };

    let chain_tip_height = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    upsert_address_and_reconcile(
        conn,
        params,
        account.internal_id(),
        diversifier_index,
        &addr,
        Some(chain_tip_height),
        true,
        #[cfg(feature = "transparent-inputs")]
        gap_limits,
    )?;

    Ok(Some((addr, diversifier_index)))
}

/// Returns the exposed addresses of an account, in order of exposure height and then of
/// diversifier index.
///
/// Preconditions: None.
///
/// Inputs: `account_uuid`: the account.
///
/// Outputs: the exposed addresses, including post-quantum-only addresses, and, with the
/// `transparent-inputs` feature, the transparent receiver that the wallet tracks at the index
/// of an exposed Unified Address that omits it. The wallet lists once an address that both an
/// exposed external row and an exposed post-quantum row hold. Returns
/// [`SqliteClientError::CorruptedData`] if a row holds invalid data, and
/// [`SqliteClientError::DbError`] if the query fails.
///
/// Side effects: None.
pub(crate) fn list_addresses<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
) -> Result<Vec<AddressInfo>, SqliteClientError> {
    let mut addrs = vec![];

    // A post-quantum row and the external row at the same index hold the same address when the
    // account's UIVK carries only a post-quantum list. The wallet exposes both rows when it
    // issues the address from the post-quantum row and also shows the address at that
    // diversifier index. Such an address is listed once, from the external row.
    let mut stmt_addrs = conn.prepare(
        "SELECT address, diversifier_index_be, key_scope, cached_transparent_receiver_address
         FROM addresses
         JOIN accounts ON accounts.id = addresses.account_id
         WHERE accounts.uuid = :account_uuid
         AND exposed_at_height IS NOT NULL
         AND NOT (
             addresses.key_scope = :pq_key_scope
             AND EXISTS (
                 SELECT 1
                 FROM addresses ext
                 WHERE ext.account_id = addresses.account_id
                 AND ext.key_scope = :external_key_scope
                 AND ext.address = addresses.address
                 AND ext.exposed_at_height IS NOT NULL
             )
         )
         ORDER BY exposed_at_height ASC, diversifier_index_be ASC",
    )?;

    let mut rows = stmt_addrs.query(named_params![
        ":account_uuid": account_uuid.0,
        ":pq_key_scope": KeyScope::PqExternal.encode(),
        ":external_key_scope": KeyScope::EXTERNAL.encode(),
    ])?;

    while let Some(row) = rows.next()? {
        let addr_str: String = row.get(0)?;
        let di_vec: Option<Vec<u8>> = row.get(1)?;
        let _scope = KeyScope::decode(row.get(2)?)?;

        let addr = Address::decode(params, &addr_str).ok_or_else(|| {
            SqliteClientError::CorruptedData("Not a valid Zcash recipient address".to_owned())
        })?;

        // Sapling and Unified addresses always have external scope.
        #[cfg(feature = "transparent-inputs")]
        let transparent_key_scope = matches!(addr, Address::Transparent(_) | Address::Tex(_))
            .then(|| _scope.into())
            .flatten();

        let diversifier_index = decode_diversifier_index_be(di_vec)?;
        let addr_source = match diversifier_index {
            Some(di) => Ok::<_, SqliteClientError>(AddressSource::Derived {
                diversifier_index: di,
                #[cfg(feature = "transparent-inputs")]
                transparent_key_scope,
            }),
            #[cfg(feature = "transparent-key-import")]
            None => Ok::<_, SqliteClientError>(AddressSource::Standalone),
            #[cfg(not(feature = "transparent-key-import"))]
            None => Err(SqliteClientError::CorruptedData(
                "diversifier index may not be null".to_string(),
            )),
        }?;

        // A unified address can omit the transparent receiver that the wallet tracks at its
        // index. List that receiver as its own transparent address.
        #[cfg(feature = "transparent-inputs")]
        let omitted_taddr = match (&addr, diversifier_index, row.get::<_, Option<String>>(3)?) {
            (Address::Unified(ua), Some(di), Some(cached_taddr)) if !ua.has_transparent() => {
                let taddr = TransparentAddress::decode(params, &cached_taddr)?;
                // `from_parts` accepts a transparent key scope on a transparent address, so this
                // is always `Some`.
                AddressInfo::from_parts(
                    Address::Transparent(taddr),
                    AddressSource::Derived {
                        diversifier_index: di,
                        transparent_key_scope: _scope.into(),
                    },
                )
            }
            _ => None,
        };

        addrs.push(AddressInfo::from_parts(addr, addr_source).ok_or(
            SqliteClientError::CorruptedData(
                "transparent key scope information present for shielded address".to_string(),
            ),
        )?);
        #[cfg(feature = "transparent-inputs")]
        addrs.extend(omitted_taddr);
    }

    Ok(addrs)
}

/// Returns the wallet account that controls the given address, if any.
///
/// This is the SQLite-optimized implementation of
/// [`zcash_client_backend::data_api::WalletRead::find_account_for_address`].
///
/// Every call first tries a fast exact-match SQL query against the `addresses` table (see
/// [`find_account_by_exact_address`]). If that misses, the lookup is delegated to an
/// address-kind-specific fallback:
///
/// - For Unified Addresses, each account's [`UnifiedIncomingViewingKey`] is asked whether it
///   derived one of the UA's receivers, via
///   [`UnifiedIncomingViewingKey::decrypt_diversifiers`]. This finds every UA that any wallet
///   account could have produced, whether or not it was previously exposed.
/// - For Sapling addresses, each account's Sapling incoming viewing key derives the address
///   that has the same diversifier as the given address. The account controls the given
///   address if the two addresses are equal. This finds every Sapling address that any
///   wallet account could have produced, whether or not it was previously exposed.
/// - For transparent addresses, no fallback is needed: the exact-match query already covers
///   both standalone transparent rows and transparent receivers cached on stored UAs.
/// - A TEX address is looked up as the P2PKH address that has the same public key hash.
///
/// [`UnifiedIncomingViewingKey`]: zcash_keys::keys::UnifiedIncomingViewingKey
/// [`UnifiedIncomingViewingKey::decrypt_diversifiers`]: zcash_keys::keys::UnifiedIncomingViewingKey::decrypt_diversifiers
pub(crate) fn find_account_for_address<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    address: &Address,
) -> Result<Option<AccountUuid>, FindAccountForAddressError<SqliteClientError>> {
    let addr_str = address.encode(params);
    // For a UA the transparent receiver (if any) may match the cached column. The wallet
    // stores the P2PKH address that a TEX address holds, never the TEX address. For other
    // non-UA addresses the same string serves both roles (the
    // `cached_transparent_receiver_address` column only ever holds transparent addresses,
    // so a Sapling query against it simply never matches).
    let taddr_str = match address {
        Address::Unified(ua) => ua
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .map(|t| t.encode(params)),
        Address::Tex(pubkey_hash) => Some(
            ::transparent::address::TransparentAddress::PublicKeyHash(*pubkey_hash).encode(params),
        ),
        _ => Some(addr_str.clone()),
    };

    if let Some(acc) =
        find_account_by_exact_address(conn, &addr_str, taddr_str.as_deref()).map_err(E::Backend)?
    {
        return Ok(Some(acc));
    }

    match address {
        Address::Unified(ua) => find_account_by_viewing_key(conn, params, |uivk| {
            !uivk.decrypt_diversifiers(ua).is_empty()
        }),
        Address::Sapling(sapling_address) => find_account_by_viewing_key(conn, params, |uivk| {
            uivk.sapling().as_ref().is_some_and(|sapling_ivk| {
                sapling_ivk.address(*sapling_address.diversifier()) == Some(**sapling_address)
            })
        }),
        // For transparent addresses the exact-match query above is complete: the
        // `transparent_index_consistency` CHECK constraint and every INSERT path into the
        // `addresses` table guarantee that any stored UA with a transparent receiver also
        // has `cached_transparent_receiver_address` populated. When the `transparent-inputs`
        // feature is disabled the wallet cannot receive transparent funds, so a miss here
        // correctly resolves to no account.
        _ => Ok(None),
    }
}

/// Looks for an account whose stored addresses contain an exact match for the given address
/// string or for its transparent-receiver sub-string.
///
/// Returns `Some(account)` if a row's `address` column equals `addr_str`, or a row's
/// `cached_transparent_receiver_address` column equals `taddr_str`.
fn find_account_by_exact_address(
    conn: &Connection,
    addr_str: &str,
    taddr_str: Option<&str>,
) -> Result<Option<AccountUuid>, SqliteClientError> {
    conn.query_row(
        "SELECT accounts.uuid
         FROM addresses
         JOIN accounts ON accounts.id = addresses.account_id
         WHERE address = :addr_str
            OR cached_transparent_receiver_address = :taddr_str
         LIMIT 1",
        named_params![
            ":addr_str": addr_str,
            ":taddr_str": taddr_str,
        ],
        |row| row.get::<_, Uuid>(0),
    )
    .optional()
    .map(|opt| opt.map(AccountUuid::from_uuid))
    .map_err(SqliteClientError::from)
}

/// Finds the account whose viewing key derives an address.
///
/// - Preconditions: none.
/// - Inputs: the wallet database connection, the network parameters, and `derives_address`.
///   `derives_address` takes the unified incoming viewing key of an account. It returns
///   `true` if that key derives the address.
/// - Outputs: `Ok(Some(account))` if `derives_address` returns `true` for exactly one
///   account. `Ok(None)` if it returns `true` for no account.
///   `Err(FindAccountForAddressError::UnifiedAddressConflict)` if it returns `true` for
///   more than one account. `Err(FindAccountForAddressError::Backend(_))` if a database
///   read fails.
/// - Side effects: reads every account from the database.
fn find_account_by_viewing_key<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
    derives_address: impl Fn(&UnifiedIncomingViewingKey) -> bool,
) -> Result<Option<AccountUuid>, FindAccountForAddressError<SqliteClientError>> {
    let mut found_acc_id: Option<AccountUuid> = None;
    for acc_id in get_account_ids(conn).map_err(|e| E::Backend(e.into()))? {
        let Some(account) = get_account(conn, params, acc_id).map_err(E::Backend)? else {
            continue;
        };
        if derives_address(&account.uivk()) {
            match found_acc_id {
                None => found_acc_id = Some(acc_id),
                Some(prev) if prev == acc_id => {}
                Some(_) => return Err(E::UnifiedAddressConflict),
            }
        }
    }

    Ok(found_acc_id)
}

/// Returns the most recently exposed Unified Address of an account that conforms to a request.
///
/// Preconditions: None.
///
/// Inputs:
/// - `account_uuid`: the account.
/// - `address_filter`: the request that the address conforms to.
///
/// Outputs: `Some((address, diversifier_index))`, or `None` if no exposed address of the
/// account conforms to the request. The wallet selects among the exposed addresses of the
/// external key scope and the post-quantum-only addresses that it issued. The selected address
/// is the one exposed at the greatest height, with the greatest diversifier index among those
/// exposed at that height. The diversifier index of a post-quantum-only address is its key
/// index. Returns [`SqliteClientError::AccountUnknown`] if the account is unknown,
/// [`SqliteClientError::BadAccountData`] if the account's UIVK cannot satisfy the request,
/// [`SqliteClientError::CorruptedData`] if the selected row holds invalid data, and
/// [`SqliteClientError::DbError`] if a query fails. With the `transparent-inputs` feature, the
/// wallet does not check a request that requires a post-quantum P2SH receiver against the
/// UIVK.
///
/// Returns `None` for an account that stores the policy of a [ZIP 48] threshold wallet. The
/// wallet issues no address of such an account, but it marks an address of the account as
/// exposed when it observes a payment to the address. [ZIP 48] does not permit the wallet to
/// give out an address because of such a payment.
///
/// Side effects: None.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
pub(crate) fn get_last_generated_address_matching<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
    address_filter: UnifiedAddressRequest,
) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, SqliteClientError> {
    let account: Account =
        get_account(conn, params, account_uuid)?.ok_or(SqliteClientError::AccountUnknown)?;

    if account.viewing_key.is_monitoring_only() {
        return Ok(None);
    }

    // The wallet issues post-quantum P2SH addresses from its stored receivers, which a signer
    // may have provisioned after the wallet imported the account's UIVK, so the wallet does not
    // check a post-quantum request against the UIVK.
    let requirements = match address_filter {
        #[cfg(feature = "transparent-inputs")]
        UnifiedAddressRequest::Custom(req) if req.zip273() == Require => req,
        _ => account
            .uivk()
            .receiver_requirements(address_filter)
            .map_err(|_| {
                SqliteClientError::BadAccountData(
                    "Could not generate UnifiedAddressRequest for UIVK".to_string(),
                )
            })?,
    };
    let (require_flags, require_any_flags) = ReceiverFlags::required(requirements);
    // A new address of some epochs omits the Sapling receiver, but an address that the wallet
    // gave out in an earlier epoch still matches the request.
    let permitted_flags = match address_filter {
        UnifiedAddressRequest::AllAvailableKeys(epoch) if epoch.omits_sapling_receiver() => {
            ReceiverFlags::SAPLING
        }
        UnifiedAddressRequest::AllAvailableKeys(_) | UnifiedAddressRequest::Custom(_) => {
            ReceiverFlags::UNKNOWN
        }
    };
    let omit_flags = ReceiverFlags::omitted(requirements).difference(permitted_flags);
    Ok(select_last_exposed_address(
        conn,
        params,
        account.internal_id(),
        (require_flags, require_any_flags),
        omit_flags,
        None,
    )?
    .map(|exposed| (exposed.address, exposed.diversifier_index)))
}

/// An address that the wallet has exposed.
struct ExposedAddress {
    address: UnifiedAddress,
    diversifier_index: DiversifierIndex,
    exposed_at_height: BlockHeight,
}

/// Returns the most recently exposed Unified Address of an account that has given receiver types.
///
/// Preconditions: None.
///
/// Inputs:
/// - `account_id`: the account.
/// - `(require_flags, require_any_flags)`: the receiver types that the address must all have, and
///   the receiver types of which the address must have at least one, as
///   [`ReceiverFlags::required`] returns them.
/// - `omit_flags`: the receiver types that the address must not have.
/// - `max_exposed_height`: the greatest height at which the wallet may have exposed the address,
///   or `None` for no limit.
///
/// Outputs: the address exposed at the greatest height, with the greatest diversifier index among
/// those exposed at that height, or `None` if no exposed address conforms. Returns
/// [`SqliteClientError::CorruptedData`] if the selected row holds invalid data, and
/// [`SqliteClientError::DbError`] if the query fails.
///
/// Side effects: None.
fn select_last_exposed_address<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_id: AccountRef,
    (require_flags, require_any_flags): (ReceiverFlags, ReceiverFlags),
    omit_flags: ReceiverFlags,
    max_exposed_height: Option<BlockHeight>,
) -> Result<Option<ExposedAddress>, SqliteClientError> {
    // This returns the most recently exposed address (the address that was exposed at the
    // greatest block height, using the largest diversifier index to break ties) that conforms
    // to the specified requirements. A row of the post-quantum key scope holds a
    // post-quantum-only address, so the conditions on the receiver flags hold for such a row
    // only if a post-quantum-only address satisfies the request.
    let addr: Option<(String, Option<Vec<u8>>, u32)> = conn
        .query_row(
            "SELECT address, diversifier_index_be, exposed_at_height
             FROM addresses
             WHERE account_id = :account_id
             AND key_scope IN (:external_key_scope, :pq_key_scope)
             AND (receiver_flags & :require_flags) = :require_flags
             AND (:require_any_flags = 0 OR (receiver_flags & :require_any_flags) != 0)
             AND (receiver_flags & :omit_flags) = 0
             AND exposed_at_height IS NOT NULL
             AND (:max_exposed_height IS NULL OR exposed_at_height <= :max_exposed_height)
             ORDER BY exposed_at_height DESC, diversifier_index_be DESC
             LIMIT 1",
            named_params![
                ":account_id": account_id.0,
                ":external_key_scope": KeyScope::EXTERNAL.encode(),
                ":pq_key_scope": KeyScope::PqExternal.encode(),
                ":max_exposed_height": max_exposed_height.map(u32::from),
                ":require_flags": require_flags.bits(),
                ":require_any_flags": require_any_flags.bits(),
                ":omit_flags": omit_flags.bits(),
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    addr.map(|(addr_str, di_vec, exposed_at_height)| {
        let diversifier_index = decode_diversifier_index_be(di_vec)?.ok_or_else(|| {
            SqliteClientError::CorruptedData(
                "Addresses in an external key scope must have a diversifier index".to_owned(),
            )
        })?;
        Address::decode(params, &addr_str)
            .ok_or_else(|| {
                SqliteClientError::CorruptedData("Not a valid Zcash recipient address".to_owned())
            })
            .and_then(|addr| match addr {
                Address::Unified(ua) => Ok(*ua),
                _ => Err(SqliteClientError::CorruptedData(format!(
                    "Addresses table contains {addr_str} which is not a unified address",
                ))),
            })
            .map(|address| ExposedAddress {
                address,
                diversifier_index,
                exposed_at_height: BlockHeight::from(exposed_at_height),
            })
    })
    .transpose()
}

/// Returns the Unified Address that the wallet exposed for an account at an external diversifier
/// index.
///
/// Preconditions: None.
///
/// Inputs:
/// - `account_id`: the account.
/// - `diversifier_index`: the diversifier index.
/// - `max_exposed_height`: the greatest height at which the wallet may have exposed the address.
///
/// Outputs: the address, as the wallet recorded it, or `None` if the wallet has exposed no address
/// at the index at or below `max_exposed_height`. Returns [`SqliteClientError::CorruptedData`] if
/// the row holds an invalid Unified Address, and [`SqliteClientError::DbError`] if the query fails.
///
/// Side effects: None.
fn exposed_external_address<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_id: AccountRef,
    diversifier_index: DiversifierIndex,
    max_exposed_height: BlockHeight,
) -> Result<Option<ExposedAddress>, SqliteClientError> {
    conn.query_row(
        "SELECT address, exposed_at_height
         FROM addresses
         WHERE account_id = :account_id
         AND key_scope = :key_scope
         AND diversifier_index_be = :diversifier_index_be
         AND exposed_at_height <= :max_exposed_height",
        named_params![
            ":account_id": account_id.0,
            ":key_scope": KeyScope::EXTERNAL.encode(),
            ":diversifier_index_be": encode_diversifier_index_be(diversifier_index),
            ":max_exposed_height": u32::from(max_exposed_height),
        ],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?)),
    )
    .optional()?
    .map(|(address, exposed_at_height)| {
        Ok(ExposedAddress {
            address: UnifiedAddress::decode(params, &address)
                .map_err(|e| SqliteClientError::CorruptedData(e.to_string()))?,
            diversifier_index,
            exposed_at_height: BlockHeight::from(exposed_at_height),
        })
    })
    .transpose()
}

/// Returns `Ok(None)` for an error that reports that a key has no address of the requested form,
/// either at any diversifier index or at the given index.
fn if_satisfiable<T>(
    result: Result<T, AddressGenerationError>,
) -> Result<Option<T>, SqliteClientError> {
    match result {
        Ok(address) => Ok(Some(address)),
        Err(
            AddressGenerationError::NoSatisfiableReceiver
            | AddressGenerationError::InvalidSaplingDiversifierIndex(_),
        ) => Ok(None),
        Err(e) => Err(SqliteClientError::AddressGeneration(e)),
    }
}

/// Implements [`WalletRead::get_default_address`].
///
/// [`WalletRead::get_default_address`]: zcash_client_backend::data_api::WalletRead::get_default_address
pub(crate) fn get_default_address<P: consensus::Parameters + zip315::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
    height: BlockHeight,
) -> Result<Option<Address>, SqliteClientError> {
    let account =
        get_account(conn, params, account_uuid)?.ok_or(SqliteClientError::AccountUnknown)?;
    let default_address = account.uivk().default_address_at_height(params, height);
    Ok(if_satisfiable(default_address)?.map(|(address, _)| address))
}

/// Implements [`WalletRead::get_last_generated_address`].
///
/// [`WalletRead::get_last_generated_address`]: zcash_client_backend::data_api::WalletRead::get_last_generated_address
pub(crate) fn get_last_generated_address<P: consensus::Parameters + zip315::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
    height: BlockHeight,
) -> Result<Option<Address>, SqliteClientError> {
    let account =
        get_account(conn, params, account_uuid)?.ok_or(SqliteClientError::AccountUnknown)?;
    // An observed payment marks an address of a policy account as exposed.
    if account.viewing_key.is_monitoring_only() {
        return Ok(None);
    }
    let uivk = account.uivk();
    let Some(epoch) = params.epoch(height) else {
        return Ok(None);
    };

    // The recorded address at the default index can lack receivers of the default address, if the
    // viewing key gained an item after the wallet exposed the address.
    let default_index = if_satisfiable(uivk.default_address_at_height(params, height))?
        .map(|(_, diversifier_index)| diversifier_index);
    let exposed_default = default_index
        .map(|j| exposed_external_address(conn, params, account.internal_id(), j, height))
        .transpose()?
        .flatten();

    // An epoch in which the key has no default Unified Address gives no requirements.
    let last_exposed = Epoch::ALL
        .iter()
        .filter_map(|e| uivk.to_receiver_requirements(*e).ok())
        .map(|requirements| {
            select_last_exposed_address(
                conn,
                params,
                account.internal_id(),
                ReceiverFlags::required(requirements),
                ReceiverFlags::omitted(requirements),
                Some(height),
            )
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .chain(exposed_default)
        .max_by_key(|exposed| (exposed.exposed_at_height, exposed.diversifier_index));

    last_exposed
        .map(|exposed| {
            let derived = uivk.address_in_epoch(exposed.diversifier_index, epoch);
            // The wallet can issue a post-quantum P2SH receiver that the UIVK lacks. Such an
            // address has the same form in every epoch that has Unified Addresses.
            let is_receiver_derivable = matches!(
                &derived,
                Ok(Address::Unified(ua)) if ua.zip273() == exposed.address.zip273()
            );
            if exposed.address.has_zip273()
                && epoch.has_unified_addresses()
                && !is_receiver_derivable
            {
                Ok(Some(Address::from(exposed.address)))
            } else {
                if_satisfiable(derived)
            }
        })
        .transpose()
        .map(Option::flatten)
}

/// Returns whether `address` is the default-type address of `uivk` at diversifier index `j` in
/// some epoch.
pub(crate) fn is_default_type_address(
    uivk: &UnifiedIncomingViewingKey,
    j: DiversifierIndex,
    address: &UnifiedAddress,
) -> bool {
    Epoch::ALL.iter().any(|epoch| {
        uivk.address(j, UnifiedAddressRequest::AllAvailableKeys(*epoch))
            .is_ok_and(|default_type| &default_type == address)
    })
}

/// Records the default address of an account, and the transparent addresses of the account that
/// the wallet must watch.
///
/// Account creation, an upgrade of the viewing key of an account, and the migration that repairs
/// earlier upgrades call this function.
///
/// Preconditions: the `accounts` row of the account holds the viewing key of `account`. The
/// caller then calls `transparent::reconcile_and_extend_gaps` in the same transaction, to
/// compare the new addresses with the transactions that the wallet already stores.
///
/// Inputs:
/// - `gap_limits`: the gap limits of the wallet.
/// - `account`: the account with its current viewing key.
///
/// Outputs: `Ok(())`. Returns [`SqliteClientError::AddressGeneration`] if the viewing key has no
/// default Unified Address, and [`SqliteClientError::DbError`] if a statement fails.
///
/// Side effects:
/// - The wallet stores the external transparent addresses up to the default diversifier index, and
///   the addresses in the gap limit of each transparent key scope. An existing row without a
///   transparent receiver gets the receiver, and a row of a standalone import becomes a row of
///   this account, as `transparent::store_address_range` describes.
/// - If the wallet has not exposed an address at the default diversifier index, the wallet records
///   the default address there as exposed at the account birthday. The address has the receivers of
///   the epoch at the birthday, or of [`Epoch::Zip252`] if Unified Addresses did not exist then.
///   An address that the wallet has already exposed at the index keeps its encoding and its
///   exposure height.
pub(crate) fn record_default_address<P: consensus::Parameters + zip315::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    #[cfg(feature = "transparent-inputs")] gap_limits: &GapLimits,
    account: &Account,
) -> Result<(), SqliteClientError> {
    let account_id = account.internal_id();
    let birthday_epoch = params
        .epoch(account.birthday())
        .filter(Epoch::has_unified_addresses)
        .unwrap_or(Epoch::Zip252);
    let request = UnifiedAddressRequest::AllAvailableKeys(birthday_epoch);
    let (address, diversifier_index) = account.default_address(request)?;

    #[cfg(feature = "transparent-inputs")]
    if let Ok(default_index) = NonHardenedChildIndex::try_from(diversifier_index) {
        let earlier_indices = default_index
            .index()
            .checked_sub(1)
            .and_then(NonHardenedChildIndex::from_index)
            .map(|last| {
                (
                    UnifiedAddressRequest::ALLOW_ALL,
                    NonHardenedChildIndex::ZERO..=last,
                )
            });
        let ranges = earlier_indices
            .into_iter()
            .chain([(request, default_index..=default_index)]);
        for (request, range) in ranges {
            transparent::generate_address_range(
                conn,
                params,
                account_id,
                TransparentKeyScope::EXTERNAL,
                request,
                range,
                false,
            )?;
        }
    }

    let is_exposed = conn
        .query_row(
            "SELECT exposed_at_height IS NOT NULL
             FROM addresses
             WHERE account_id = :account_id
             AND key_scope = :key_scope
             AND diversifier_index_be = :diversifier_index_be",
            named_params![
                ":account_id": account_id.0,
                ":key_scope": KeyScope::EXTERNAL.encode(),
                ":diversifier_index_be": encode_diversifier_index_be(diversifier_index),
            ],
            |row| row.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false);
    if !is_exposed {
        upsert_address(
            conn,
            params,
            account_id,
            diversifier_index,
            &address,
            Some(account.birthday()),
            true,
        )?;
    }

    // Pre-generate transparent addresses up to the gap limits for the external, internal,
    // and ephemeral key scopes.
    #[cfg(feature = "transparent-inputs")]
    for key_scope in [
        TransparentKeyScope::EXTERNAL,
        TransparentKeyScope::INTERNAL,
        TransparentKeyScope::EPHEMERAL,
    ] {
        transparent::generate_gap_addresses(
            conn,
            params,
            gap_limits,
            account_id,
            key_scope,
            UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
            false,
        )?;
    }

    Ok(())
}

/// Adds the given external address and diversifier index to the addresses table.
///
/// Returns the primary key identifier for the newly-inserted address.
///
/// ## Parameters
/// - `account_id`: The account that the address was generated for.
/// - `diversifier_index`: The diversifier index used to generate the address.
/// - `address`: The unified address itself.
/// - `exposed_at_height`: The block height at the earliest time that the address may have been
///   exposed to a user, assuming a single generator of addresses.
/// - `force_update_address`: If this argument is set to `true`, an address has already been
///   inserted for the given account and diversifier index, and the `exposed_at_height` column
///   is currently `NULL` (i.e. the address at this diversifier index has not yet been exposed)
///   then the value of the `address` column will be replaced with the provided address.
pub(crate) fn upsert_address<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_id: AccountRef,
    diversifier_index: DiversifierIndex,
    address: &UnifiedAddress,
    exposed_at_height: Option<BlockHeight>,
    force_update_address: bool,
) -> Result<AddressRef, SqliteClientError> {
    // the diversifier index is stored in big-endian order to allow sorting
    let di_be = encode_diversifier_index_be(diversifier_index);

    // If a force-update was requested, check whether an address has previously been exposed for
    // this diversifier index. If so, and if that address differs from the given address, return an
    // error.
    if force_update_address {
        let previously_exposed_as = conn
            .query_row(
                "SELECT address, exposed_at_height
                 FROM addresses
                 WHERE account_id = :account_id
                 AND diversifier_index_be = :diversifier_index_be
                 AND key_scope = :key_scope",
                named_params![
                    ":account_id": account_id.0,
                    ":diversifier_index_be": di_be,
                    ":key_scope": KeyScope::EXTERNAL.encode(),
                ],
                |row| {
                    let address = row.get::<_, String>("address")?;
                    let exposed_at = row.get::<_, Option<u32>>("exposed_at_height")?;
                    Ok(exposed_at.map(|_| address))
                },
            )
            .optional()?
            .flatten()
            .map(|addr_str| UnifiedAddress::decode(params, &addr_str))
            .transpose()
            .map_err(|e| SqliteClientError::CorruptedData(e.to_string()))?;

        match previously_exposed_as {
            Some(addr) if &addr != address => {
                return Err(SqliteClientError::DiversifierIndexReuse(
                    diversifier_index,
                    Box::new(addr),
                ));
            }
            _ => (),
        }
    }

    let mut stmt = conn.prepare_cached(
        "INSERT INTO addresses (
            account_id,
            diversifier_index_be,
            key_scope,
            address,
            transparent_child_index,
            cached_transparent_receiver_address,
            exposed_at_height,
            receiver_flags
        )
        VALUES (
            :account_id,
            :diversifier_index_be,
            :key_scope,
            :address,
            :transparent_child_index,
            :cached_transparent_receiver_address,
            :exposed_at_height,
            :receiver_flags
        )
        ON CONFLICT (account_id, diversifier_index_be, key_scope) DO UPDATE
        SET exposed_at_height = COALESCE(
                MIN(exposed_at_height, :exposed_at_height),
                exposed_at_height,
                :exposed_at_height
            ),
            address = IIF(
                exposed_at_height IS NULL AND :force_update_address,
                :address,
                address
            ),
            receiver_flags = IIF(
                exposed_at_height IS NULL AND :force_update_address,
                :receiver_flags,
                receiver_flags
            )
        RETURNING id",
    )?;

    #[cfg(feature = "transparent-inputs")]
    let (transparent_child_index, cached_taddr) = {
        let idx = NonHardenedChildIndex::try_from(diversifier_index)
            .ok()
            .map(|i| i.index());

        // This upholds the `transparent_index_consistency` check on the `addresses` table.
        match (
            idx,
            address.transparent().and_then(TransparentReceiver::legacy),
        ) {
            (Some(idx), Some(r)) => Ok((Some(idx), Some(r.encode(params)))),
            (_, None) => Ok((None, None)),
            (None, Some(addr)) => Err(SqliteClientError::AddressNotRecognized((*addr).into())),
        }
    }?;

    #[cfg(not(feature = "transparent-inputs"))]
    let (transparent_child_index, cached_taddr): (Option<u32>, Option<String>) = (None, None);

    stmt.query_row(
        named_params![
            ":account_id": account_id.0,
            // the diversifier index is stored in big-endian order to allow sorting
            ":diversifier_index_be": &di_be,
            ":key_scope": KeyScope::EXTERNAL.encode(),
            ":address": &address.encode(params),
            ":transparent_child_index": transparent_child_index,
            ":cached_transparent_receiver_address": &cached_taddr,
            ":exposed_at_height": exposed_at_height.map(u32::from),
            ":force_update_address": force_update_address,
            ":receiver_flags": ReceiverFlags::from(address).bits()
        ],
        |row| row.get(0).map(AddressRef),
    )
    .map_err(SqliteClientError::from)
}

/// Records an external address and reconciles a newly added transparent receiver against stored
/// observations.
#[allow(clippy::too_many_arguments)]
pub(crate) fn upsert_address_and_reconcile<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    account_id: AccountRef,
    diversifier_index: DiversifierIndex,
    address: &UnifiedAddress,
    exposed_at_height: Option<BlockHeight>,
    force_update_address: bool,
    #[cfg(feature = "transparent-inputs")] gap_limits: &GapLimits,
) -> Result<AddressRef, SqliteClientError> {
    #[cfg(feature = "transparent-inputs")]
    let new_receiver = match address.transparent().and_then(TransparentReceiver::legacy) {
        Some(receiver) => {
            let encoded = receiver.encode(params);
            find_account_by_exact_address(conn, &encoded, Some(&encoded))?
                .is_none()
                .then_some(receiver)
        }
        None => None,
    };

    let address_ref = upsert_address(
        conn,
        params,
        account_id,
        diversifier_index,
        address,
        exposed_at_height,
        force_update_address,
    )?;

    #[cfg(feature = "transparent-inputs")]
    if let Some(receiver) = new_receiver {
        transparent::reconcile_and_extend_gaps(
            conn,
            params,
            gap_limits,
            transparent::observations::ReconcileScope::Addresses(std::slice::from_ref(receiver)),
        )?;
    }

    Ok(address_ref)
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn involved_accounts(
    conn: &rusqlite::Connection,
    tx_refs: impl IntoIterator<Item = TxRef>,
) -> Result<HashSet<(AccountRef, AccountUuid, Option<TransparentKeyScope>)>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT account_id, accounts.uuid, key_scope
         FROM v_address_uses
         JOIN accounts ON accounts.id = v_address_uses.account_id
         WHERE transaction_id IN rarray(:tx_refs_ptr)",
    )?;

    let tx_refs_values: Vec<Value> = tx_refs.into_iter().map(|r| Value::Integer(r.0)).collect();
    let tx_refs_ptr = Rc::new(tx_refs_values);
    let result = stmt
        .query_and_then(
            named_params! {
                ":tx_refs_ptr": &tx_refs_ptr
            },
            |row| {
                Ok::<_, SqliteClientError>((
                    row.get("account_id").map(AccountRef)?,
                    AccountUuid(row.get("uuid")?),
                    KeyScope::decode(row.get("key_scope")?)?.as_transparent(),
                ))
            },
        )?
        .collect::<Result<HashSet<_>, _>>()?;

    Ok(result)
}

/// Returns the [`UnifiedFullViewingKey`]s for the wallet.
pub(crate) fn get_unified_full_viewing_keys<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
) -> Result<HashMap<AccountUuid, UnifiedFullViewingKey>, SqliteClientError> {
    // Fetch the UnifiedFullViewingKeys we are tracking
    let mut stmt_fetch_accounts = conn.prepare("SELECT uuid, ufvk FROM accounts")?;

    let rows = stmt_fetch_accounts.query_map([], |row| {
        let ufvk_str: Option<String> = row.get(1)?;
        if let Some(ufvk_str) = ufvk_str {
            let ufvk = UnifiedFullViewingKey::decode(params, &ufvk_str)
                .map_err(|e| SqliteClientError::CorruptedData(e.to_string()));
            Ok(Some((AccountUuid(row.get(0)?), ufvk)))
        } else {
            Ok(None)
        }
    })?;

    let mut res: HashMap<AccountUuid, UnifiedFullViewingKey> = HashMap::new();
    for row in rows {
        if let Some((account_id, ufvkr)) = row? {
            res.insert(account_id, ufvkr?);
        }
    }

    Ok(res)
}

fn parse_account_row<P: consensus::Parameters>(
    row: &rusqlite::Row<'_>,
    params: &P,
) -> Result<Account, SqliteClientError> {
    let account_id = AccountRef(row.get("id")?);
    let account_name = row.get("name")?;
    let account_uuid = AccountUuid(row.get("uuid")?);
    let kind = parse_account_source(
        row.get("account_kind")?,
        row.get("hd_seed_fingerprint")?,
        row.get("hd_account_index")?,
        #[cfg(feature = "zcashd-compat")]
        row.get("zcashd_legacy_address_index")?,
        row.get("has_spend_key")?,
        row.get("key_source")?,
    )?;

    let ufvk_str: Option<String> = row.get("ufvk")?;
    let viewing_key = if let Some(ufvk_str) = ufvk_str {
        ViewingKey::stored(
            UnifiedFullViewingKey::decode(params, &ufvk_str).map_err(|e| {
                SqliteClientError::CorruptedData(format!(
                    "Could not decode unified full viewing key for account {}: {}",
                    account_uuid.0, e
                ))
            })?,
        )?
    } else {
        let uivk_str: String = row.get("uivk")?;
        ViewingKey::incoming(
            UnifiedIncomingViewingKey::decode(params, &uivk_str).map_err(|e| {
                SqliteClientError::CorruptedData(format!(
                    "Could not decode unified incoming viewing key for account {}: {}",
                    account_uuid.0, e
                ))
            })?,
        )?
    };

    let birthday = BlockHeight::from(row.get::<_, u32>("birthday_height")?);

    Ok(Account {
        id: account_id,
        name: account_name,
        uuid: account_uuid,
        kind,
        viewing_key,
        birthday,
    })
}

pub(crate) fn get_account<P: Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
) -> Result<Option<Account>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        r#"
        SELECT id, name, uuid, account_kind,
               hd_seed_fingerprint, hd_account_index, zcashd_legacy_address_index, key_source,
               ufvk, uivk, has_spend_key, birthday_height
        FROM accounts
        WHERE uuid = :account_uuid
        "#,
    )?;

    let mut rows = stmt.query_and_then::<_, SqliteClientError, _, _>(
        named_params![":account_uuid": account_uuid.0],
        |row| parse_account_row(row, params),
    )?;

    rows.next().transpose()
}

/// Returns the outputs in which the given account can receive change.
///
/// Returns [`SqliteClientError::AccountUnknown`] if the account does not exist.
pub(crate) fn get_change_receivers<P: Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
) -> Result<ChangeReceivers, SqliteClientError> {
    let account =
        get_account(conn, params, account_uuid)?.ok_or(SqliteClientError::AccountUnknown)?;
    Ok(ChangeReceivers::from_uivk(&account.uivk()))
}

pub(crate) fn get_account_internal<P: Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_id: AccountRef,
) -> Result<Option<Account>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        r#"
        SELECT id, name, uuid, account_kind,
               hd_seed_fingerprint, hd_account_index, zcashd_legacy_address_index, key_source,
               ufvk, uivk, has_spend_key, birthday_height
        FROM accounts
        WHERE id = :account_id
        "#,
    )?;

    let mut rows = stmt.query_and_then::<_, SqliteClientError, _, _>(
        named_params![":account_id": account_id.0],
        |row| parse_account_row(row, params),
    )?;

    rows.next().transpose()
}

/// Returns the account that the given [`UnifiedFullViewingKey`] identifies, if any.
///
/// A key that holds a threshold policy identifies the policy account that stores one of the
/// receivers of the key. The range of children in the key and its index mapping do not matter, so
/// a key that the wallet exported before an extension of the policy still identifies the account.
/// Any other key identifies the account that [`get_account_for_uivk`] returns for its UIVK.
pub(crate) fn get_account_for_ufvk<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    ufvk: &UnifiedFullViewingKey,
) -> Result<Option<Account>, SqliteClientError> {
    let uivk = ufvk
        .to_unified_incoming_viewing_key()
        .map_err(SqliteClientError::UnsupportedViewingKey)?;

    #[cfg(feature = "transparent-inputs")]
    if ufvk.zip273().is_some_and(|item| item.policy().is_some())
        && let Some(receivers) = uivk.zip273()
        && let Some(account_id) =
            transparent::threshold_policy::account_for_receivers(conn, receivers.receivers())?
    {
        return get_account_internal(conn, params, account_id);
    }

    get_account_for_uivk(conn, params, &uivk)
}

/// Returns the account that the given [`UnifiedIncomingViewingKey`] identifies, if any.
///
/// The Orchard, Sapling and transparent items of a UIVK identify its account, whatever its list
/// of post-quantum P2SH receivers holds. If no account matches those items, the receiver that the
/// UIVK authorizes at diversifier index 0 identifies the account that stores the receiver at key
/// index 0. The position of a receiver in the list does not identify an account, because
/// [ZIP 316] lets each export of an account order the list differently and add an index mapping. A
/// UIVK that authorizes no address at index 0 matches no account in this way.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316
pub(crate) fn get_account_for_uivk<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    uivk: &UnifiedIncomingViewingKey,
) -> Result<Option<Account>, SqliteClientError> {
    let ivk_cache = IvkItemCache::from_uivk(uivk);

    let mut stmt = conn.prepare(
        "SELECT id, name, uuid, account_kind,
                hd_seed_fingerprint, hd_account_index, zcashd_legacy_address_index, key_source,
                ufvk, uivk, has_spend_key, birthday_height
         FROM accounts
         WHERE orchard_ivk_item_cache = :orchard_ivk_item_cache
            OR sapling_ivk_item_cache = :sapling_ivk_item_cache
            OR p2pkh_ivk_item_cache = :p2pkh_ivk_item_cache
            OR p2sh_ivk_item_cache = :p2sh_ivk_item_cache",
    )?;

    let accounts = stmt
        .query_and_then::<_, SqliteClientError, _, _>(
            named_params![
                ":orchard_ivk_item_cache": ivk_cache.orchard,
                ":sapling_ivk_item_cache": ivk_cache.sapling,
                ":p2pkh_ivk_item_cache": ivk_cache.p2pkh,
                ":p2sh_ivk_item_cache": ivk_cache.p2sh,
            ],
            |row| parse_account_row(row, params),
        )?
        .collect::<Result<Vec<_>, _>>()?;

    if accounts.len() > 1 {
        return Err(SqliteClientError::CorruptedData(
            "Multiple account records matched the provided UIVK".to_owned(),
        ));
    }
    if let Some(account) = accounts.into_iter().next() {
        return Ok(Some(account));
    }

    // Only a wallet with the `transparent-inputs` feature stores post-quantum P2SH receivers.
    #[cfg(feature = "transparent-inputs")]
    if let Some(first_receiver) = uivk.zip273_receiver_at(DiversifierIndex::new())
        && let Some(account_id) =
            transparent::pq::account_for_first_receiver(conn, &first_receiver)?
    {
        return get_account_internal(conn, params, account_id);
    }

    Ok(None)
}

/// Sets the source of an account after an import added items to its viewing key.
///
/// An application must have the spending keys of all outputs that an account can detect, or of
/// none of them ([`zcash_client_backend::data_api::Account`]). The source of the import says which
/// of the two applies to the wider viewing key.
///
/// Preconditions: the account has the viewing key that the caller imported.
///
/// Inputs:
/// - `existing_account`: the account before the import.
/// - `source`: the source that the caller supplied for the import.
///
/// Outputs: `Ok(())`, or the errors of [`make_account_spending`].
///
/// Side effects:
/// - Does not change the source of an account that was [`AccountSource::Derived`]. The
///   application has the seed, which gives every spending key of the account.
/// - Otherwise, if `source` is view-only, makes the account view-only and removes its derivation.
///   As an exception, does not change a spending account that records its ZIP 32 derivation from
///   a seed. The derivation of a single legacy Sapling address of `zcashd` does not count,
///   because its key cannot spend the funds of the added items.
/// - Otherwise, those of [`make_account_spending`].
fn set_source_after_upgrade(
    conn: &rusqlite::Transaction,
    existing_account: &Account,
    source: &AccountSource,
) -> Result<(), SqliteClientError> {
    #[cfg(feature = "zcashd-compat")]
    let gives_every_key = |d: &Zip32Derivation| d.legacy_address_index().is_none();
    #[cfg(not(feature = "zcashd-compat"))]
    let gives_every_key = |_: &Zip32Derivation| true;

    match (existing_account.source(), source) {
        (AccountSource::Derived { .. }, _) => Ok(()),
        (
            AccountSource::Imported { .. },
            AccountSource::Imported {
                purpose: AccountPurpose::ViewOnly,
                ..
            },
        ) => {
            if existing_account
                .source()
                .key_derivation()
                .is_some_and(gives_every_key)
            {
                return Ok(());
            }
            conn.execute(
                "UPDATE accounts
                 SET has_spend_key = 0,
                     hd_seed_fingerprint = NULL,
                     hd_account_index = NULL,
                     zcashd_legacy_address_index = :legacy_address_index_null
                 WHERE id = :account_id",
                named_params![
                    ":legacy_address_index_null": LEGACY_ADDRESS_INDEX_NULL,
                    ":account_id": existing_account.internal_id().0,
                ],
            )?;
            Ok(())
        }
        (AccountSource::Imported { .. }, _) => {
            make_account_spending(conn, existing_account.id(), source).map(|_| ())
        }
    }
}

/// Adds items to the viewing key of an existing account.
///
/// Preconditions: None.
///
/// Inputs:
/// - `existing_account`: the account.
/// - `source`: the source that the caller supplied for the import of `ufvk`.
/// - `ufvk`: the new full viewing key.
/// - `uivk`: the incoming viewing key derived from `ufvk`.
///
/// Outputs: the account after the change, or one of these errors:
/// - [`SqliteClientError::AccountCollision`], if `ufvk` does not contain every item of the
///   viewing key of the account, if it adds no item, if the account is a ZIP 48 account, or if
///   another account has the derivation in `source`.
/// - [`SqliteClientError::UnifiedEncoding`], if a key has no encoding.
/// - [`SqliteClientError::DbError`], if a statement fails.
///
/// Side effects: updates the viewing keys of the account and the columns derived from them, and
/// has the side effects of [`set_source_after_upgrade`].
fn upgrade_account_ufvk<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    existing_account: &Account,
    source: &AccountSource,
    ufvk: &UnifiedFullViewingKey,
    uivk: &UnifiedIncomingViewingKey,
) -> Result<Account, SqliteClientError> {
    let existing_uivk = existing_account.uivk();

    // The new FVK must subsume the existing account's IVK items.
    if !ufvk.subsumes_uivk(&existing_uivk) {
        return Err(SqliteClientError::AccountCollision(existing_account.id()));
    }

    // If the existing account already has a UFVK that subsumes the new one,
    // this is a duplicate import (no new capability).
    if existing_account
        .ufvk()
        .is_some_and(|efvk| efvk.subsumes_ufvk(ufvk))
    {
        return Err(SqliteClientError::AccountCollision(existing_account.id()));
    }

    let account_id = existing_account.internal_id();
    let ufvk_encoded = ufvk.encode(params)?;
    let uivk_encoded = uivk.encode(params)?;
    let ivk_cache = IvkItemCache::from_uivk(uivk);

    // The viewing key of a ZIP 48 account is fixed by its descriptor, so it is never upgraded.
    let rows_affected = conn.execute(
        "UPDATE accounts
         SET ufvk = :ufvk,
             uivk = :uivk,
             orchard_ivk_item_cache = :orchard_ivk,
             sapling_ivk_item_cache = :sapling_ivk,
             p2pkh_ivk_item_cache = :p2pkh_ivk,
             p2sh_ivk_item_cache = :p2sh_ivk
         WHERE id = :id
         AND NOT EXISTS (SELECT 1 FROM zip48_account_descriptors WHERE account_id = :id)",
        named_params![
            ":ufvk": ufvk_encoded,
            ":uivk": uivk_encoded,
            ":orchard_ivk": ivk_cache.orchard,
            ":sapling_ivk": ivk_cache.sapling,
            ":p2pkh_ivk": ivk_cache.p2pkh,
            ":p2sh_ivk": ivk_cache.p2sh,
            ":id": account_id.0,
        ],
    )?;
    if rows_affected != 1 {
        return Err(SqliteClientError::AccountCollision(existing_account.id()));
    }

    set_source_after_upgrade(conn, existing_account, source)?;

    // Reload and return the updated account.
    let mut stmt = conn.prepare_cached(
        "SELECT id, name, uuid, account_kind,
                hd_seed_fingerprint, hd_account_index, zcashd_legacy_address_index, key_source,
                ufvk, uivk, has_spend_key, birthday_height
         FROM accounts
         WHERE id = :account_id",
    )?;
    stmt.query_row(named_params![":account_id": account_id.0], |row| {
        Ok(parse_account_row(row, params))
    })?
}

/// Upgrades an existing IVK-only account with a UIVK that adds new items,
/// updating the UIVK encoding and IVK cache columns.
///
/// The "Append-only re-exports" rule of [ZIP 273] applies to the lists of post-quantum P2SH
/// receivers. If `uivk` holds a list, and the account knows the list and every other item of
/// `uivk`, the import is accepted and the account is returned unchanged. If `uivk` adds an item
/// beside a shorter prefix of the known list, the account keeps the known list.
///
/// Otherwise, returns [`SqliteClientError::AccountCollision`] if the new UIVK does not
/// strictly add capability over the existing UIVK, which includes a list that changes a known
/// entry.
///
/// [ZIP 273]: https://zips.z.cash/zip-0273
fn upgrade_account_uivk<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    existing_account: &Account,
    uivk: &UnifiedIncomingViewingKey,
) -> Result<Account, SqliteClientError> {
    let existing_uivk = existing_account.uivk();

    // Every item of the new UIVK is known, and its list is a known export.
    if uivk.has_zip273() && existing_uivk.subsumes(uivk) {
        return Ok(existing_account.clone());
    }

    // The new UIVK adds an item, or disagrees with the existing one. Keep the longer list.
    let uivk = match (uivk.zip273(), existing_uivk.zip273()) {
        (Some(imported), Some(known)) if imported != known && imported.is_prefix_of(known) => {
            uivk.clone().with_zip273_receivers(known.clone(), None)?
        }
        _ => uivk.clone(),
    };

    // The new UIVK must strictly add items: it must subsume the existing,
    // but not be identical to it.
    if !uivk.subsumes(&existing_uivk) || uivk == existing_uivk {
        return Err(SqliteClientError::AccountCollision(existing_account.id()));
    }

    let account_id = existing_account.internal_id();
    let uivk_encoded = uivk.encode(params)?;

    let ivk_cache = IvkItemCache::from_uivk(&uivk);

    let rows_affected = conn.execute(
        "UPDATE accounts
         SET uivk = :uivk,
             orchard_ivk_item_cache = :orchard_ivk,
             sapling_ivk_item_cache = :sapling_ivk,
             p2pkh_ivk_item_cache = :p2pkh_ivk,
             p2sh_ivk_item_cache = :p2sh_ivk
         WHERE id = :id AND ufvk IS NULL",
        named_params![
            ":uivk": uivk_encoded,
            ":orchard_ivk": ivk_cache.orchard,
            ":sapling_ivk": ivk_cache.sapling,
            ":p2pkh_ivk": ivk_cache.p2pkh,
            ":p2sh_ivk": ivk_cache.p2sh,
            ":id": account_id.0,
        ],
    )?;
    if rows_affected != 1 {
        return Err(SqliteClientError::CorruptedData(
            "UIVK upgrade failed: account already has a UFVK".to_owned(),
        ));
    }

    // Reload and return the updated account.
    let mut stmt = conn.prepare_cached(
        "SELECT id, name, uuid, account_kind,
                hd_seed_fingerprint, hd_account_index, zcashd_legacy_address_index, key_source,
                ufvk, uivk, has_spend_key, birthday_height
         FROM accounts
         WHERE id = :account_id",
    )?;
    stmt.query_row(named_params![":account_id": account_id.0], |row| {
        Ok(parse_account_row(row, params))
    })?
}

/// Replaces the viewing key of a policy account.
///
/// Preconditions: `ufvk` holds the policy that the policy tables store for the account after the
/// caller's transaction.
///
/// Inputs:
/// - `account_id`: the policy account.
/// - `ufvk`: the new full viewing key. The function derives the incoming viewing key from it.
///
/// Outputs: `Ok(())`, or one of these errors:
/// - [`SqliteClientError::UnsupportedViewingKey`], if `zcash_keys` cannot derive the incoming
///   viewing key.
/// - [`SqliteClientError::UnifiedEncoding`], if a key has no encoding, for example because it is
///   too long.
/// - [`SqliteClientError::AccountUnknown`], if the wallet has no such account.
/// - [`SqliteClientError::DbError`], if the statement fails.
///
/// Side effects: updates the `ufvk` and `uivk` columns of the account. The other columns that
/// depend on the viewing key hold no value for a policy account.
#[cfg(feature = "transparent-inputs")]
pub(crate) fn replace_policy_viewing_key<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_id: AccountRef,
    ufvk: &UnifiedFullViewingKey,
) -> Result<(), SqliteClientError> {
    let uivk = ufvk
        .to_unified_incoming_viewing_key()
        .map_err(SqliteClientError::UnsupportedViewingKey)?;
    let rows_updated = conn.execute(
        "UPDATE accounts SET ufvk = :ufvk, uivk = :uivk WHERE id = :account_id",
        named_params![
            ":ufvk": ufvk.encode(params)?,
            ":uivk": uivk.encode(params)?,
            ":account_id": account_id.0,
        ],
    )?;
    if rows_updated == 1 {
        Ok(())
    } else {
        Err(SqliteClientError::AccountUnknown)
    }
}

/// Returns the account id corresponding to a given [`SeedFingerprint`]
/// and [`zip32::AccountId`], if any.
pub(crate) fn get_derived_account<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    seed_fp: &SeedFingerprint,
    account_index: zip32::AccountId,
    #[cfg(feature = "zcashd-compat")] legacy_address_index: Option<zcashd::LegacyAddressIndex>,
) -> Result<Option<Account>, SqliteClientError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT id, name, key_source, uuid, ufvk, birthday_height, zcashd_legacy_address_index
         FROM accounts
         WHERE hd_seed_fingerprint = :hd_seed_fingerprint
         AND hd_account_index = :hd_account_index
         AND (
             :zcashd_legacy_address_index = {LEGACY_ADDRESS_INDEX_NULL}
             OR zcashd_legacy_address_index = :zcashd_legacy_address_index
         )",
    ))?;

    #[cfg(not(feature = "zcashd-compat"))]
    let legacy_address_index: i64 = LEGACY_ADDRESS_INDEX_NULL;
    #[cfg(feature = "zcashd-compat")]
    let legacy_address_index = encode_legacy_account_index(legacy_address_index);

    let mut accounts = stmt.query_and_then::<_, SqliteClientError, _, _>(
        named_params![
            ":hd_seed_fingerprint": seed_fp.to_bytes(),
            ":hd_account_index": u32::from(account_index),
            ":zcashd_legacy_address_index": legacy_address_index
        ],
        |row| {
            let account_id = AccountRef(row.get("id")?);
            let account_name = row.get("name")?;
            let key_source = row.get("key_source")?;
            let account_uuid = AccountUuid(row.get("uuid")?);
            let ufvk = match row.get::<_, Option<String>>("ufvk")? {
                None => Err(SqliteClientError::CorruptedData(format!(
                    "Missing unified full viewing key for derived account {}",
                    account_uuid.0,
                ))),
                Some(ufvk_str) => UnifiedFullViewingKey::decode(params, &ufvk_str).map_err(|e| {
                    SqliteClientError::CorruptedData(format!(
                        "Could not decode unified full viewing key for account {}: {}",
                        account_uuid.0, e
                    ))
                }),
            }?;
            let birthday = BlockHeight::from(row.get::<_, u32>("birthday_height")?);
            #[cfg(feature = "zcashd-compat")]
            let legacy_idx = decode_legacy_account_index(row.get("zcashd_legacy_address_index")?)?;

            Ok(Account {
                id: account_id,
                name: account_name,
                uuid: account_uuid,
                kind: AccountSource::Derived {
                    derivation: Zip32Derivation::new(
                        *seed_fp,
                        account_index,
                        #[cfg(feature = "zcashd-compat")]
                        legacy_idx,
                    ),
                    key_source,
                },
                viewing_key: ViewingKey::full(ufvk)?,
                birthday,
            })
        },
    )?;

    accounts.next().transpose()
}

pub(crate) trait ProgressEstimator {
    fn sapling_scan_progress<P: consensus::Parameters>(
        &self,
        conn: &rusqlite::Connection,
        params: &P,
        birthday_height: BlockHeight,
        recover_until_height: Option<BlockHeight>,
        chain_tip_height: BlockHeight,
    ) -> Result<Option<Progress>, SqliteClientError>;

    #[cfg(feature = "orchard")]
    fn orchard_scan_progress<P: consensus::Parameters>(
        &self,
        conn: &rusqlite::Connection,
        params: &P,
        birthday_height: BlockHeight,
        recover_until_height: Option<BlockHeight>,
        chain_tip_height: BlockHeight,
    ) -> Result<Option<Progress>, SqliteClientError>;

    #[cfg(feature = "orchard")]
    fn ironwood_scan_progress<P: consensus::Parameters>(
        &self,
        conn: &rusqlite::Connection,
        params: &P,
        birthday_height: BlockHeight,
        recover_until_height: Option<BlockHeight>,
        chain_tip_height: BlockHeight,
    ) -> Result<Option<Progress>, SqliteClientError>;
}

#[derive(Debug)]
pub(crate) struct SubtreeProgressEstimator;

fn estimate_tree_size<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    shielded_protocol: ShieldedPool,
    pool_activation_height: BlockHeight,
    chain_tip_height: BlockHeight,
) -> Result<Option<u64>, SqliteClientError> {
    let TableConstants {
        table_prefix,
        shard_height,
        ..
    } = table_constants::<SqliteClientError>(shielded_protocol)?;

    // Estimate the size of the tree by linear extrapolation from available
    // data closest to the chain tip.
    //
    // - If we have scanned blocks within the incomplete subtree, and we know
    //   the tree size for the end of the most recent scanned range, then we
    //   extrapolate from the start of the incomplete subtree:
    //
    //         subtree
    //         /     \
    //       /         \
    //     /             \
    //   /                 \
    //   |<--------->|  |
    //     | scanned |  tip
    //           last_scanned
    //
    //
    //             subtree
    //             /     \
    //           /         \
    //         /             \
    //       /                 \
    //       |<------->|    |
    //   |   scanned   |    tip
    //             last_scanned
    //
    // - If we don't have scanned blocks within the incomplete subtree, or we
    //   don't know the tree size, then we extrapolate from the block-width of
    //   the last complete subtree.
    //
    // This avoids having a sharp discontinuity in the progress percentages
    // shown to users, and gets more accurate the closer to the chain tip we
    // have scanned.
    //
    // TODO: it would be nice to be able to reliably have the size of the
    // commitment tree at the chain tip without having to have scanned that
    // block.

    // Get the tree size at the last scanned height, if known.
    let last_scanned = block_max_scanned(conn, params)?.and_then(|last_scanned| {
        match shielded_protocol {
            ShieldedPool::Sapling => last_scanned.sapling_tree_size(),
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard => last_scanned.orchard_tree_size(),
            #[cfg(not(feature = "orchard"))]
            ShieldedPool::Orchard => None,
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood => last_scanned.ironwood_tree_size(),
            #[cfg(not(feature = "orchard"))]
            ShieldedPool::Ironwood => None,
        }
        .map(|tree_size| (last_scanned.block_height(), u64::from(tree_size)))
    });

    // Get the last completed subtree.
    let last_completed_subtree = conn
        .query_row(
            &format!(
                "SELECT shard_index, subtree_end_height
                 FROM {table_prefix}_tree_shards
                 WHERE subtree_end_height IS NOT NULL
                 ORDER BY shard_index DESC
                 LIMIT 1"
            ),
            [],
            |row| {
                Ok((
                    incrementalmerkletree::Address::from_parts(
                        incrementalmerkletree::Level::new(shard_height),
                        row.get(0)?,
                    ),
                    BlockHeight::from_u32(row.get(1)?),
                ))
            },
        )
        // `None` if we have no subtree roots yet.
        .optional()?;

    let result = if let Some((last_completed_subtree, last_completed_subtree_end)) =
        last_completed_subtree
    {
        // If we know the tree size at the last scanned height, and that
        // height is within the incomplete subtree, extrapolate.
        let tip_tree_size = last_scanned.and_then(|(last_scanned, last_scanned_tree_size)| {
            (last_scanned > last_completed_subtree_end)
                .then(|| {
                    let scanned_notes = last_scanned_tree_size
                        .saturating_sub(u64::from(last_completed_subtree.position_range_end()));
                    let scanned_range = u64::from(last_scanned - last_completed_subtree_end);
                    let unscanned_range = u64::from(chain_tip_height - last_scanned);

                    (scanned_notes * unscanned_range)
                        .checked_div(scanned_range)
                        .map(|extrapolated_unscanned_notes| {
                            last_scanned_tree_size + extrapolated_unscanned_notes
                        })
                })
                .flatten()
        });

        if let Some(tree_size) = tip_tree_size {
            Some(tree_size)
        } else if let Some(second_to_last_completed_subtree_end) = last_completed_subtree
            .index()
            .checked_sub(1)
            .and_then(|subtree_index| {
                conn.query_row(
                    &format!(
                        "SELECT subtree_end_height
                         FROM {table_prefix}_tree_shards
                         WHERE shard_index = :shard_index"
                    ),
                    named_params! {":shard_index": subtree_index},
                    |row| Ok(row.get::<_, Option<_>>(0)?.map(BlockHeight::from_u32)),
                )
                .transpose()
            })
            .transpose()?
        {
            let notes_in_complete_subtrees = u64::from(last_completed_subtree.position_range_end());

            let subtree_notes = 1 << shard_height;
            let subtree_range =
                u64::from(last_completed_subtree_end - second_to_last_completed_subtree_end);
            let unscanned_range = u64::from(chain_tip_height - last_completed_subtree_end);

            (subtree_notes * unscanned_range)
                .checked_div(subtree_range)
                .map(|extrapolated_incomplete_subtree_notes| {
                    notes_in_complete_subtrees + extrapolated_incomplete_subtree_notes
                })
        } else {
            // There's only one completed subtree; its start height must
            // be the activation height for this shielded protocol.
            let subtree_notes = 1 << shard_height;

            // The subtree includes notes from both the activation block and its end block.
            let subtree_range = u64::from(last_completed_subtree_end - pool_activation_height) + 1;
            let unscanned_range = u64::from(chain_tip_height - last_completed_subtree_end);

            (subtree_notes * unscanned_range)
                .checked_div(subtree_range)
                .map(|extrapolated_incomplete_subtree_notes| {
                    subtree_notes + extrapolated_incomplete_subtree_notes
                })
        }
    } else {
        // If there are no completed subtrees, but we have scanned some blocks, we can still
        // interpolate based upon the tree size as of the last scanned block. Here, since we
        // don't have any subtree data to draw on, we will interpolate based on the number of
        // blocks since the pool activation height
        last_scanned.and_then(|(last_scanned_height, last_scanned_tree_size)| {
            // The tree includes notes from both the activation block and the last scanned block.
            let subtree_range = u64::from(last_scanned_height - pool_activation_height) + 1;
            let unscanned_range = u64::from(chain_tip_height - last_scanned_height);

            (last_scanned_tree_size * unscanned_range)
                .checked_div(subtree_range)
                .map(|extrapolated_incomplete_subtree_notes| {
                    last_scanned_tree_size + extrapolated_incomplete_subtree_notes
                })
        })
    };

    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn subtree_scan_progress<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    shielded_protocol: ShieldedPool,
    pool_activation_height: BlockHeight,
    min_birthday_height: BlockHeight,
    recover_until_height: Option<BlockHeight>,
    chain_tip_height: BlockHeight,
) -> Result<Option<Progress>, SqliteClientError> {
    let TableConstants {
        table_prefix,
        output_count_col,
        shard_height,
        ..
    } = table_constants::<SqliteClientError>(shielded_protocol)?;

    // Each query against the `blocks` table that contributes to scan-progress accounting
    // must exclude heights that fall within a `scan_queue` range whose priority indicates
    // the range is pending re-scan. Without this filter, blocks whose tree state was
    // recorded by a previous scan but whose enclosing range was subsequently re-queued
    // (e.g., by `rewind_to_chain_state`) would be counted as scanned, over-reporting
    // progress against a tree-size denominator that no longer reflects the wallet's
    // actual scanned state.
    let scanned_priority = priority_code(&ScanPriority::Scanned);
    let unscanned_filter = "AND NOT EXISTS (
            SELECT 1 FROM scan_queue
            WHERE block_range_start <= blocks.height
              AND blocks.height < block_range_end
              AND priority > :scanned_priority
        )";

    let mut stmt_scanned_count_until = conn.prepare_cached(&format!(
        "SELECT SUM({output_count_col})
        FROM blocks
        WHERE :start_height <= height AND height < :end_height
        {unscanned_filter}",
    ))?;
    let mut stmt_scanned_count_from = conn.prepare_cached(&format!(
        "SELECT SUM({output_count_col})
        FROM blocks
        WHERE :start_height <= height
        {unscanned_filter}",
    ))?;
    let mut stmt_start_tree_size = conn.prepare_cached(&format!(
        "SELECT MAX({table_prefix}_commitment_tree_size - {output_count_col})
        FROM blocks
        WHERE height <= :start_height
        {unscanned_filter}",
    ))?;
    let mut stmt_start_tree_size_at = conn.prepare_cached(&format!(
        "SELECT {table_prefix}_commitment_tree_size - {output_count_col}
        FROM blocks
        WHERE height = :start_height
        {unscanned_filter}",
    ))?;

    let mut stmt_end_tree_size_at = conn.prepare_cached(&format!(
        "SELECT {table_prefix}_commitment_tree_size
        FROM blocks
        WHERE height = :end_height
        {unscanned_filter}",
    ))?;

    // In case we didn't have information about the tree size at the birthday height,
    // get the tree size from a nearby subtree. It's fine for this to be approximate;
    // it just alters the magnitude of recovery progress a bit.
    let mut get_tree_size_near = |as_of: BlockHeight| {
        let size_from_blocks = stmt_start_tree_size
            .query_row(
                named_params![
                    ":start_height": u32::from(as_of),
                    ":scanned_priority": scanned_priority,
                ],
                |row| row.get::<_, Option<u64>>(0),
            )
            .optional()?
            .flatten();

        let size_from_subtree_roots = || {
            conn.query_row(
                &format!(
                    "SELECT MIN(shard_index)
                             FROM {table_prefix}_tree_shards
                             WHERE subtree_end_height >= :start_height
                             OR subtree_end_height IS NULL",
                ),
                named_params! {
                    ":start_height": u32::from(as_of),
                },
                |row| {
                    let min_tree_size = row
                        .get::<_, Option<u64>>(0)?
                        .map(|min_idx| min_idx << shard_height);
                    Ok(min_tree_size)
                },
            )
            .optional()
            .map(|opt| opt.flatten())
        };

        match size_from_blocks {
            Some(size) => Ok(Some(size)),
            None => size_from_subtree_roots(),
        }
    };

    // The pool's note commitment tree is empty at the start of each block up to and including
    // the pool's activation block. The `blocks` rows for these heights can lack a tree size.
    let empty_tree_size =
        |start_height: BlockHeight| (start_height <= pool_activation_height).then_some(0);

    // Get the starting note commitment tree size from the wallet birthday, or failing that
    // from the blocks table.
    // Accounts can share a birthday, and the size can be unknown for some of them.
    let recorded_birthday_size = conn.query_row(
        &format!(
            "SELECT MAX(birthday_{table_prefix}_tree_size)
                     FROM accounts
                     WHERE birthday_height = :birthday_height",
        ),
        named_params![":birthday_height": u32::from(min_birthday_height)],
        |row| row.get::<_, Option<u64>>(0),
    )?;
    let birthday_size = match empty_tree_size(min_birthday_height).or(recorded_birthday_size) {
        Some(tree_size) => Some(tree_size),
        // If we don't have an explicit birthday tree size, find something nearby.
        None => get_tree_size_near(min_birthday_height)?,
    };

    // If we've scanned the block at the chain tip, we know how many notes are currently in the
    // tree.
    let tip_tree_size = match conn
        .query_row(
            &format!(
                "SELECT {table_prefix}_commitment_tree_size
                    FROM blocks
                    WHERE height = :height
                    {unscanned_filter}",
            ),
            named_params! {
                ":height": u32::from(chain_tip_height),
                ":scanned_priority": scanned_priority,
            },
            |row| row.get::<_, Option<u64>>(0),
        )
        .optional()?
        .flatten()
    {
        Some(tree_size) => Some(tree_size),
        None => estimate_tree_size(
            conn,
            params,
            shielded_protocol,
            pool_activation_height,
            chain_tip_height,
        )?,
    };

    // Get the note commitment tree size as of the start of the recover-until height.
    // The outer option indicates whether or not we have recover-until height information;
    // the inner option indicates whether or not we were able to obtain a tree size given
    // the recover-until height.
    let recover_until_size: Option<Option<u64>> = recover_until_height
        .map(|recover_until_height| {
            let size_from_blocks = stmt_start_tree_size_at
                .query_row(
                    named_params![
                        ":start_height": u32::from(recover_until_height),
                        ":scanned_priority": scanned_priority,
                    ],
                    |row| row.get::<_, Option<u64>>(0),
                )
                .optional()?
                .flatten();

            // The tree size at the end of the preceding block is the same size.
            let size_from_preceding_block = stmt_end_tree_size_at
                .query_row(
                    named_params![
                        ":end_height": u32::from(recover_until_height - 1),
                        ":scanned_priority": scanned_priority,
                    ],
                    |row| row.get::<_, Option<u64>>(0),
                )
                .optional()?
                .flatten();

            match empty_tree_size(recover_until_height)
                .or(size_from_blocks)
                .or(size_from_preceding_block)
            {
                // We know the tree size as of the start of the recover-until height.
                Some(size) => Ok::<_, SqliteClientError>(Some(size)),

                // If the recover-until height is equal to the chain tip height,
                // then this is almost certainly a newly-recovered wallet, and all
                // progress can count as recovery progress. Approximate the size
                // of the tree at the start of the block as equal to the size of
                // the tree at the end of the block; the scan progress will show
                // as 0/0 which is fine.
                None if recover_until_height == chain_tip_height => Ok(tip_tree_size),

                // Linearly extrapolate a tree size between the nearest two bounds
                // we have.
                // TODO: Use a closer lower bound if available.
                None => {
                    // The tree does not grow before the pool activates.
                    let growth_start = min_birthday_height.max(pool_activation_height);
                    Ok(birthday_size
                        .zip(tip_tree_size)
                        .and_then(|(lower_size, upper_size)| {
                            let total_notes = upper_size.saturating_sub(lower_size);
                            // `upper_size` includes the notes of the chain tip block.
                            let total_range = (u64::from(chain_tip_height) + 1)
                                .saturating_sub(u64::from(growth_start));
                            let recovery_range = u64::from(recover_until_height)
                                .saturating_sub(u64::from(growth_start));

                            (total_notes * recovery_range).checked_div(total_range).map(
                                |extrapolated_recovery_notes| {
                                    (lower_size + extrapolated_recovery_notes).min(upper_size)
                                },
                            )
                        }))
                }
            }
        })
        .transpose()?;

    // Count the total outputs scanned so far on the birthday side of the recover-until height.
    let recovered_count = recover_until_height
        .map(|end_height| {
            stmt_scanned_count_until.query_row(
                named_params! {
                    ":start_height": u32::from(min_birthday_height),
                    ":end_height": u32::from(end_height),
                    ":scanned_priority": scanned_priority,
                },
                |row| row.get::<_, Option<u64>>(0),
            )
        })
        .transpose()?;

    let recover = recovered_count
        .zip(recover_until_size)
        .map(|(recovered, end_size)| {
            birthday_size.zip(end_size).map(|(start_size, end_size)| {
                Ratio::new(recovered.unwrap_or(0), end_size.saturating_sub(start_size))
            })
        })
        // If none of the wallet's accounts have a recover-until height, then there
        // is no recovery phase for the wallet, and therefore the denominator in the
        // resulting ratio (the number of notes in the recovery range) is zero.
        .unwrap_or_else(|| Some(Ratio::new(0, 0)));

    let scan = {
        // Count the total outputs scanned so far on the chain tip side of the
        // recover-until height.
        let scanned_count = stmt_scanned_count_from.query_row(
            named_params![
                ":start_height": u32::from(recover_until_height.unwrap_or(min_birthday_height)),
                ":scanned_priority": scanned_priority,
            ],
            |row| row.get::<_, Option<u64>>(0),
        )?;

        recover_until_size
            .unwrap_or(birthday_size)
            .zip(tip_tree_size)
            .map(|(start_size, tip_tree_size)| {
                Ratio::new(
                    scanned_count.unwrap_or(0),
                    tip_tree_size.saturating_sub(start_size),
                )
            })
    };

    Ok(scan.map(|scan| Progress::new(scan, recover)))
}

impl ProgressEstimator for SubtreeProgressEstimator {
    #[tracing::instrument(skip(conn, params))]
    fn sapling_scan_progress<P: consensus::Parameters>(
        &self,
        conn: &rusqlite::Connection,
        params: &P,
        birthday_height: BlockHeight,
        recover_until_height: Option<BlockHeight>,
        chain_tip_height: BlockHeight,
    ) -> Result<Option<Progress>, SqliteClientError> {
        let sapling_activation_height = match params.activation_height(NetworkUpgrade::Sapling) {
            Some(h) => h,
            None => return Ok(None),
        };

        subtree_scan_progress(
            conn,
            params,
            ShieldedPool::Sapling,
            sapling_activation_height,
            birthday_height,
            recover_until_height,
            chain_tip_height,
        )
    }

    #[cfg(feature = "orchard")]
    #[tracing::instrument(skip(conn, params))]
    fn orchard_scan_progress<P: consensus::Parameters>(
        &self,
        conn: &rusqlite::Connection,
        params: &P,
        birthday_height: BlockHeight,
        recover_until_height: Option<BlockHeight>,
        chain_tip_height: BlockHeight,
    ) -> Result<Option<Progress>, SqliteClientError> {
        let nu5_activation_height = match params.activation_height(NetworkUpgrade::Nu5) {
            Some(h) => h,
            None => return Ok(None),
        };

        subtree_scan_progress(
            conn,
            params,
            ShieldedPool::Orchard,
            nu5_activation_height,
            birthday_height,
            recover_until_height,
            chain_tip_height,
        )
    }

    #[cfg(feature = "orchard")]
    #[tracing::instrument(skip(conn, params))]
    fn ironwood_scan_progress<P: consensus::Parameters>(
        &self,
        conn: &rusqlite::Connection,
        params: &P,
        birthday_height: BlockHeight,
        recover_until_height: Option<BlockHeight>,
        chain_tip_height: BlockHeight,
    ) -> Result<Option<Progress>, SqliteClientError> {
        let nu6_3_activation_height = match params.activation_height(NetworkUpgrade::Nu6_3) {
            Some(h) => h,
            None => return Ok(None),
        };

        subtree_scan_progress(
            conn,
            params,
            ShieldedPool::Ironwood,
            nu6_3_activation_height,
            birthday_height,
            recover_until_height,
            chain_tip_height,
        )
    }
}

/// Returns the sum of the progress in two pools, for which the cost to scan a note is the same.
///
/// - Preconditions: None.
/// - Inputs: `a` and `b` are the progress in each pool.
/// - Outputs: the sum of the notes scanned and of the notes expected, for scanning and for
///   recovery. If only one input has recovery progress, the result has that recovery progress.
/// - Side effects: None.
fn combine_progress(a: Progress, b: Progress) -> Progress {
    let add_ratios = |a: Ratio<u64>, b: Ratio<u64>| {
        Ratio::new(
            a.numerator() + b.numerator(),
            a.denominator() + b.denominator(),
        )
    };
    let scan = add_ratios(a.scan(), b.scan());
    let recovery = a
        .recovery()
        .zip(b.recovery())
        .map(|(a, b)| add_ratios(a, b))
        .or(a.recovery())
        .or(b.recovery());
    Progress::new(scan, recovery)
}

fn next_subtree_index<H: HashSer, const SHARD_HEIGHT: u8>(
    tx: &rusqlite::Transaction,
    table_prefix: &'static str,
) -> Result<u64, SqliteClientError> {
    let shard_store = SqliteShardStore::<_, H, SHARD_HEIGHT>::from_connection(tx, table_prefix)?;

    // The last shard will be incomplete, and we want the next range to overlap with
    // the last complete shard, so return the index of the second-to-last shard root.
    let roots = shard_store
        .get_shard_roots()
        .map_err(ShardTreeError::Storage)?;
    Ok(roots
        .iter()
        .rev()
        .nth(1)
        .map(|addr| addr.index())
        .unwrap_or(0))
}

/// Returns wallet balances, heights, and subtree indices without scan progress.
///
/// See [`crate::WalletDb::get_wallet_snapshot`].
#[tracing::instrument(skip(tx, params))]
pub(crate) fn get_wallet_snapshot<P: consensus::Parameters>(
    tx: &rusqlite::Transaction,
    params: &P,
    confirmations_policy: ConfirmationsPolicy,
) -> Result<Option<crate::WalletSnapshot<AccountUuid>>, SqliteClientError> {
    let chain_tip_height = match chain_tip_height(tx)? {
        Some(h) => h,
        None => {
            return Ok(None);
        }
    };

    let birthday_height = match wallet_birthday(tx)? {
        Some(h) => h,
        None => {
            return Ok(None);
        }
    };

    let fully_scanned_height = block_fully_scanned(tx, params)?.map(|m| m.block_height());
    let target_height = TargetHeight::from(chain_tip_height + 1);
    let anchor_height = get_anchor_height(tx, target_height, confirmations_policy.trusted())?;

    let mut stmt_accounts = tx.prepare_cached("SELECT uuid FROM accounts")?;
    let mut account_balances = stmt_accounts
        .query([])?
        .and_then(|row| {
            Ok::<_, SqliteClientError>((AccountUuid(row.get::<_, Uuid>(0)?), AccountBalance::ZERO))
        })
        .collect::<Result<HashMap<AccountUuid, AccountBalance>, _>>()?;

    #[allow(clippy::too_many_arguments)]
    fn with_pool_balances<P: consensus::Parameters, F>(
        tx: &rusqlite::Transaction,
        params: &P,
        target_height: TargetHeight,
        anchor_height: Option<BlockHeight>,
        confirmations_policy: ConfirmationsPolicy,
        account_balances: &mut HashMap<AccountUuid, AccountBalance>,
        protocol: ShieldedPool,
        with_pool_balance: F,
    ) -> Result<(), SqliteClientError>
    where
        F: Fn(
            &mut AccountBalance,
            Zatoshis,
            Zatoshis,
            Zatoshis,
            Zatoshis,
            Zatoshis,
        ) -> Result<(), SqliteClientError>,
    {
        let TableConstants {
            table_prefix,
            shard_height,
            ..
        } = table_constants::<SqliteClientError>(protocol)?;
        let trusted_height =
            target_height.saturating_sub(u32::from(confirmations_policy.trusted()));

        let anchor_conditions = common::AnchorConditions::read(
            tx,
            target_height,
            confirmations_policy,
            anchor_height,
            protocol,
        )?;

        let mut stmt_select_notes = tx.prepare_cached(&format!(
            "SELECT accounts.uuid, rn.id, rn.value, rn.is_change, rn.recipient_key_scope,
                    {} AS spendable_at_anchor,
                    t.mined_height,
                    IFNULL(t.trust_status, 0) AS trust_status,
                    MAX(tt.mined_height) AS max_shielding_input_height,
                    MIN(IFNULL(tt.trust_status, 0)) AS min_shielding_input_trust,
                    rn.lock_expiry_height
             FROM {table_prefix}_received_notes rn
             INNER JOIN accounts ON accounts.id = rn.account_id
             INNER JOIN transactions t ON t.id_tx = rn.transaction_id
             LEFT OUTER JOIN {table_prefix}_tree_shards shard
                ON shard.shard_index = rn.commitment_tree_position >> {shard_height}
             LEFT OUTER JOIN transparent_received_output_spends ros
                ON ros.transaction_id = t.id_tx
             LEFT OUTER JOIN transparent_received_outputs tro
                ON tro.id = ros.transparent_received_output_id
                AND tro.account_id = accounts.id
             LEFT OUTER JOIN transactions tt
                ON tt.id_tx = tro.transaction_id
             WHERE ({}) -- the transaction is unexpired
             AND rn.id NOT IN ({}) -- and the received note is unspent
             GROUP BY rn.id",
            common::note_spendable_at_anchor_condition(),
            common::tx_unexpired_condition(params, "t"),
            common::spent_notes_clause(params, table_prefix),
        ))?;

        let uneconomic_threshold = zip317::marginal_fee(params, target_height.into());

        let mut rows = stmt_select_notes.query(named_params![
            ":target_height": u32::from(target_height),
            ":anchor_height": anchor_height.map(u32::from),
            ":prunable_window_scanned": anchor_conditions.prunable_window_scanned,
            ":anchor_available": anchor_conditions.anchor_available,
        ])?;
        while let Some(row) = rows.next()? {
            let account = AccountUuid(row.get::<_, Uuid>("uuid")?);

            let value_raw = row.get::<_, i64>("value")?;
            let value = Zatoshis::from_nonnegative_i64(value_raw).map_err(|_| {
                SqliteClientError::CorruptedData(format!(
                    "Negative received note value: {value_raw}"
                ))
            })?;

            let is_change = row.get::<_, bool>("is_change")?;

            let recipient_key_scope = row
                .get::<_, Option<i64>>("recipient_key_scope")?
                .map(KeyScope::decode)
                .transpose()?;

            let received_height = row
                .get::<_, Option<u32>>("mined_height")?
                .map(BlockHeight::from);

            let tx_trusted = row.get::<_, bool>("trust_status")?;

            let max_shielding_input_height = row
                .get::<_, Option<u32>>("max_shielding_input_height")?
                .map(BlockHeight::from);

            let tx_shielding_inputs_trusted = row.get::<_, bool>("min_shielding_input_trust")?;

            let is_locked = locking::is_locked_at(
                row.get::<_, Option<u32>>("lock_expiry_height")?,
                target_height,
            );

            let spendable_at_anchor = row
                .get::<_, Option<bool>>("spendable_at_anchor")?
                .unwrap_or(false);

            let confirmations_met = confirmations_policy.confirmations_until_spendable(
                target_height,
                SpendPurpose::Payment,
                PoolType::Shielded(protocol),
                recipient_key_scope.and_then(|k| zip32::Scope::try_from(k).ok()),
                received_height,
                tx_trusted,
                false,
                max_shielding_input_height,
                tx_shielding_inputs_trusted,
            ) == 0;
            let is_spendable = spendable_at_anchor && confirmations_met;

            let is_pending_change =
                is_change && received_height.iter().all(|h| h > &trusted_height);

            let (
                spendable_value,
                locked_value,
                change_pending_confirmation,
                value_pending_spendability,
                uneconomic_value,
            ) = {
                let zero = Zatoshis::ZERO;
                if value <= uneconomic_threshold {
                    (zero, zero, zero, zero, value)
                } else if is_spendable && is_locked {
                    // Only notes that would otherwise be spendable are counted as locked; a
                    // locked note that is still pending confirmations is deliberately reported
                    // in the pending buckets below, since locking only matters once the note
                    // would enter selection. This mirrors the transparent balance computation.
                    (zero, value, zero, zero, zero)
                } else if is_spendable {
                    (value, zero, zero, zero, zero)
                } else if is_pending_change {
                    (zero, zero, value, zero, zero)
                } else {
                    (zero, zero, zero, value, zero)
                }
            };

            if let Some(balances) = account_balances.get_mut(&account) {
                with_pool_balance(
                    balances,
                    spendable_value,
                    locked_value,
                    change_pending_confirmation,
                    value_pending_spendability,
                    uneconomic_value,
                )?;
            }
        }
        Ok(())
    }

    #[cfg(feature = "orchard")]
    {
        let orchard_trace = tracing::info_span!("orchard_balances").entered();
        with_pool_balances(
            tx,
            params,
            target_height,
            anchor_height,
            confirmations_policy,
            &mut account_balances,
            ShieldedPool::Orchard,
            |balances,
             spendable_value,
             locked_value,
             change_pending_confirmation,
             value_pending_spendability,
             uneconomic_value| {
                balances.with_orchard_balance_mut::<_, SqliteClientError>(|bal| {
                    bal.add_spendable_value(spendable_value)?;
                    bal.add_locked_value(locked_value)?;
                    bal.add_pending_change_value(change_pending_confirmation)?;
                    bal.add_pending_spendable_value(value_pending_spendability)?;
                    bal.add_uneconomic_value(uneconomic_value)?;
                    Ok(())
                })
            },
        )?;
        drop(orchard_trace);
    }

    #[cfg(feature = "orchard")]
    {
        let ironwood_trace = tracing::info_span!("ironwood_balances").entered();
        with_pool_balances(
            tx,
            params,
            target_height,
            anchor_height,
            confirmations_policy,
            &mut account_balances,
            ShieldedPool::Ironwood,
            |balances,
             spendable_value,
             locked_value,
             change_pending_confirmation,
             value_pending_spendability,
             uneconomic_value| {
                balances.with_ironwood_balance_mut::<_, SqliteClientError>(|bal| {
                    bal.add_spendable_value(spendable_value)?;
                    bal.add_locked_value(locked_value)?;
                    bal.add_pending_change_value(change_pending_confirmation)?;
                    bal.add_pending_spendable_value(value_pending_spendability)?;
                    bal.add_uneconomic_value(uneconomic_value)?;
                    Ok(())
                })
            },
        )?;
        drop(ironwood_trace);
    }

    let sapling_trace = tracing::info_span!("sapling_balances").entered();
    with_pool_balances(
        tx,
        params,
        target_height,
        anchor_height,
        confirmations_policy,
        &mut account_balances,
        ShieldedPool::Sapling,
        |balances,
         spendable_value,
         locked_value,
         change_pending_confirmation,
         value_pending_spendability,
         uneconomic_value| {
            balances.with_sapling_balance_mut::<_, SqliteClientError>(|bal| {
                bal.add_spendable_value(spendable_value)?;
                bal.add_locked_value(locked_value)?;
                bal.add_pending_change_value(change_pending_confirmation)?;
                bal.add_pending_spendable_value(value_pending_spendability)?;
                bal.add_uneconomic_value(uneconomic_value)?;
                Ok(())
            })
        },
    )?;
    drop(sapling_trace);

    #[cfg(feature = "transparent-inputs")]
    transparent::add_transparent_account_balances(
        tx,
        params,
        target_height,
        confirmations_policy,
        &mut account_balances,
    )?;

    // The approach used here for shielded subtree indexing was a quick hack
    // that has not yet been replaced. TODO: Make less hacky.
    // https://github.com/zcash/librustzcash/issues/1249
    let next_sapling_subtree_index = next_subtree_index::<::sapling::Node, SAPLING_SHARD_HEIGHT>(
        tx,
        crate::SAPLING_TABLES_PREFIX,
    )?;

    #[cfg(feature = "orchard")]
    let next_orchard_subtree_index = next_subtree_index::<
        ::orchard::tree::MerkleHashOrchard,
        ORCHARD_SHARD_HEIGHT,
    >(tx, crate::ORCHARD_TABLES_PREFIX)?;

    #[cfg(feature = "orchard")]
    let next_ironwood_subtree_index = next_subtree_index::<
        ::orchard::tree::MerkleHashOrchard,
        ORCHARD_SHARD_HEIGHT,
    >(tx, crate::IRONWOOD_TABLES_PREFIX)?;

    Ok(Some(crate::WalletSnapshot::new(
        account_balances,
        chain_tip_height,
        fully_scanned_height.unwrap_or(birthday_height - 1),
        next_sapling_subtree_index,
        #[cfg(feature = "orchard")]
        next_orchard_subtree_index,
        #[cfg(feature = "orchard")]
        next_ironwood_subtree_index,
    )))
}

/// Returns the spendable balance for the account at the specified height.
///
/// This may be used to obtain a balance that ignores notes that have been detected so recently
/// that they are not yet spendable, or for which it is not yet possible to construct witnesses.
///
/// Progress is computed before the balance snapshot so a missing progress estimate still
/// short-circuits with `Ok(None)`.
#[tracing::instrument(skip(tx, params, progress))]
pub(crate) fn get_wallet_summary<P: consensus::Parameters>(
    tx: &rusqlite::Transaction,
    params: &P,
    confirmations_policy: ConfirmationsPolicy,
    progress: &impl ProgressEstimator,
) -> Result<Option<WalletSummary<AccountUuid>>, SqliteClientError> {
    let chain_tip_height = match chain_tip_height(tx)? {
        Some(h) => h,
        None => {
            return Ok(None);
        }
    };

    let birthday_height = match wallet_birthday(tx)? {
        Some(h) => h,
        None => {
            return Ok(None);
        }
    };

    let recover_until_height = recover_until_height(tx)?;

    let sapling_progress = progress.sapling_scan_progress(
        tx,
        params,
        birthday_height,
        recover_until_height,
        chain_tip_height,
    )?;

    #[cfg(feature = "orchard")]
    let orchard_progress = progress.orchard_scan_progress(
        tx,
        params,
        birthday_height,
        recover_until_height,
        chain_tip_height,
    )?;
    #[cfg(not(feature = "orchard"))]
    let orchard_progress: Option<Progress> = None;

    #[cfg(feature = "orchard")]
    let ironwood_progress = progress.ironwood_scan_progress(
        tx,
        params,
        birthday_height,
        recover_until_height,
        chain_tip_height,
    )?;
    #[cfg(not(feature = "orchard"))]
    let ironwood_progress: Option<Progress> = None;

    let progress = [sapling_progress, orchard_progress, ironwood_progress]
        .into_iter()
        .flatten()
        .reduce(combine_progress);

    let progress = match progress {
        Some(p) => p,
        None => return Ok(None),
    };

    Ok(get_wallet_snapshot(tx, params, confirmations_policy)?
        .map(|snapshot| snapshot.into_wallet_summary(progress)))
}

/// Returns the memo for a received note, if the note is known to the wallet.
pub(crate) fn get_received_memo(
    conn: &rusqlite::Connection,
    note_id: NoteId,
) -> Result<Option<Memo>, SqliteClientError> {
    let TableConstants {
        table_prefix,
        output_index_col,
        ..
    } = table_constants::<SqliteClientError>(note_id.protocol())?;

    let memo_bytes = conn
        .query_row(
            &format!(
                "SELECT memo FROM {table_prefix}_received_notes
                JOIN transactions ON transactions.id_tx = {table_prefix}_received_notes.transaction_id
                WHERE transactions.txid = :txid
                AND {table_prefix}_received_notes.{output_index_col} = :output_index"
            ),
            named_params![
                ":txid": note_id.txid().as_ref(),
                ":output_index": note_id.output_index()
            ],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten();

    let memo = memo_bytes
        .map(|b| MemoBytes::from_bytes(&b).and_then(Memo::try_from))
        .transpose()?;

    Ok(memo)
}

/// Parses stored transaction bytes, or returns `None` if they do not parse.
///
/// The consensus branch ID a transaction is parsed under does not affect the parse: versions
/// before v5 do not encode it, and v5 onward carry their own, so a placeholder suffices and no
/// height needs to be resolved for an unmined transaction with no expiry height.
///
/// Bytes that do not parse are data the wallet cannot act on. No caller may fail on them: the
/// paths that read them run inside migrations, which cannot be reverted, so an error there would
/// leave the wallet unable to open. Every path that reads stored bytes back agrees on skipping
/// them.
///
/// A failure here is permanent for that row: `queue_tx_retrieval` records enhancement intent
/// only for a transaction whose data the wallet lacks, and a row with unusable bytes still has
/// `raw` set, so no re-fetch is ever recorded for it.
pub(crate) fn parse_stored(raw: &[u8]) -> Option<Transaction> {
    Transaction::read(raw, BranchId::Sprout).ok()
}

fn parse_tx<P: consensus::Parameters>(
    params: &P,
    tx_bytes: &[u8],
    block_height: Option<BlockHeight>,
    expiry_height: Option<BlockHeight>,
    fallback_height: Option<BlockHeight>,
) -> Result<(BlockHeight, Transaction), SqliteClientError> {
    // We need to provide a consensus branch ID so that pre-v5 `Transaction` structs
    // (which don't commit directly to one) can store it internally.
    // - If the transaction is mined, we use the block height to get the correct one.
    // - If the transaction is unmined and has a cached non-zero expiry height, we use
    //   that (relying on the invariant that a transaction can't be mined across a network
    //   upgrade boundary, so the expiry height must be in the same epoch).
    // - Otherwise, we use a placeholder for the initial transaction parse (as the
    //   consensus branch ID is not used there), and then either use its non-zero expiry
    //   height, or fall back to the caller-supplied fallback height (typically the
    //   wallet's view of the chain tip).
    //
    // The transaction is always read from `tx_bytes` under the selected branch ID, never
    // rebuilt from its parts, so that the result is exactly the transaction the bytes
    // encode. Versions from v5 onward keep the branch ID they commit to, whatever the
    // selected one.
    let nonzero = |height: &BlockHeight| *height > BlockHeight::from(0);
    let height = match block_height.or_else(|| expiry_height.filter(nonzero)) {
        Some(height) => height,
        None => Some(Transaction::read(tx_bytes, BranchId::Sprout)?.expiry_height())
            .filter(nonzero)
            .or(fallback_height)
            .ok_or_else(|| {
                SqliteClientError::CorruptedData(
                    "Consensus branch ID not known, cannot parse this transaction until it is mined"
                        .to_string(),
                )
            })?,
    };

    Transaction::read(tx_bytes, BranchId::for_height(params, height))
        .map(|t| (height, t))
        .map_err(SqliteClientError::from)
}

/// Looks up a transaction by its [`TxId`].
///
/// Returns the decoded transaction, along with the block height that was used in its decoding.
/// This is either the block height at which the transaction was mined, or the expiry height if the
/// wallet created the transaction but the transaction has not yet been mined from the perspective
/// of the wallet.
pub(crate) fn get_transaction<P: Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    txid: TxId,
) -> Result<Option<(BlockHeight, Transaction)>, SqliteClientError> {
    conn.query_row(
        "SELECT raw, mined_height, expiry_height FROM transactions
        WHERE txid = ?",
        [txid.as_ref()],
        |row| {
            let h: Option<u32> = row.get(1)?;
            let expiry: Option<u32> = row.get(2)?;
            Ok((
                row.get::<_, Option<Vec<u8>>>(0)?,
                h.map(BlockHeight::from),
                expiry.map(BlockHeight::from),
            ))
        },
    )
    .optional()?
    .and_then(|(t_opt, b, e)| {
        t_opt
            .as_ref()
            .map(|t| parse_tx(params, t, b, e, chain_tip_height(conn)?))
    })
    .transpose()
}

/// Returns the memo for a sent note, if the sent note is known to the wallet.
pub(crate) fn get_sent_memo(
    conn: &rusqlite::Connection,
    note_id: NoteId,
) -> Result<Option<Memo>, SqliteClientError> {
    let memo_bytes: Option<Vec<_>> = conn
        .query_row(
            "SELECT memo FROM sent_notes
            JOIN transactions ON transactions.id_tx = sent_notes.transaction_id
            WHERE transactions.txid = :txid
            AND sent_notes.output_pool = :pool_code
            AND sent_notes.output_index = :output_index",
            named_params![
                ":txid": note_id.txid().as_ref(),
                ":pool_code": pool_code(PoolType::Shielded(note_id.protocol())),
                ":output_index": note_id.output_index()
            ],
            |row| row.get(0),
        )
        .optional()?
        .flatten();

    memo_bytes
        .map(|b| {
            MemoBytes::from_bytes(&b)
                .and_then(Memo::try_from)
                .map_err(SqliteClientError::from)
        })
        .transpose()
}

/// Returns the minimum birthday height for accounts in the wallet.
//
// TODO ORCHARD: we should consider whether we want to permit protocol-restricted accounts; if so,
// we would then want this method to take a protocol identifier to be able to learn the wallet's
// "Orchard birthday" which might be different from the overall wallet birthday.
pub(crate) fn wallet_birthday(
    conn: &rusqlite::Connection,
) -> Result<Option<BlockHeight>, rusqlite::Error> {
    conn.query_row(
        "SELECT MIN(birthday_height) AS wallet_birthday FROM accounts",
        [],
        |row| {
            row.get::<_, Option<u32>>(0)
                .map(|opt| opt.map(BlockHeight::from))
        },
    )
}

/// Returns the maximum `recover_until` height for accounts in the wallet.
pub(crate) fn wallet_recover_until(
    conn: &rusqlite::Connection,
) -> Result<Option<BlockHeight>, rusqlite::Error> {
    conn.query_row(
        "SELECT MAX(recover_until_height) AS wallet_recover_until FROM accounts",
        [],
        |row| {
            row.get::<_, Option<u32>>(0)
                .map(|opt| opt.map(BlockHeight::from))
        },
    )
}

pub(crate) fn account_birthday(
    conn: &rusqlite::Connection,
    account_uuid: AccountUuid,
) -> Result<BlockHeight, SqliteClientError> {
    conn.query_row(
        "SELECT birthday_height
         FROM accounts
         WHERE uuid = :account_uuid",
        named_params![":account_uuid": account_uuid.0],
        |row| row.get::<_, u32>(0).map(BlockHeight::from),
    )
    .optional()
    .map_err(SqliteClientError::from)
    .and_then(|opt| opt.ok_or(SqliteClientError::AccountUnknown))
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn account_birthday_internal(
    conn: &rusqlite::Connection,
    account_ref: AccountRef,
) -> Result<BlockHeight, SqliteClientError> {
    conn.query_row(
        "SELECT birthday_height
         FROM accounts
         WHERE id = :account_ref",
        named_params![":account_ref": account_ref.0],
        |row| row.get::<_, u32>(0).map(BlockHeight::from),
    )
    .optional()
    .map_err(SqliteClientError::from)
    .and_then(|opt| opt.ok_or(SqliteClientError::AccountUnknown))
}

/// Returns the maximum recover-until height for accounts in the wallet.
pub(crate) fn recover_until_height(
    conn: &rusqlite::Connection,
) -> Result<Option<BlockHeight>, rusqlite::Error> {
    conn.query_row(
        "SELECT MAX(recover_until_height) FROM accounts",
        [],
        |row| {
            row.get::<_, Option<u32>>(0)
                .map(|opt| opt.map(BlockHeight::from))
        },
    )
}

/// Returns the minimum and maximum heights for blocks stored in the wallet database.
pub(crate) fn block_height_extrema(
    conn: &rusqlite::Connection,
) -> Result<Option<RangeInclusive<BlockHeight>>, rusqlite::Error> {
    conn.query_row("SELECT MIN(height), MAX(height) FROM blocks", [], |row| {
        let min_height: Option<u32> = row.get(0)?;
        let max_height: Option<u32> = row.get(1)?;
        Ok(min_height
            .zip(max_height)
            .map(|(min, max)| RangeInclusive::new(min.into(), max.into())))
    })
}

pub(crate) fn get_account_ref(
    conn: &rusqlite::Connection,
    account_uuid: AccountUuid,
) -> Result<AccountRef, SqliteClientError> {
    conn.query_row(
        "SELECT id FROM accounts WHERE uuid = :account_uuid",
        named_params! {":account_uuid": account_uuid.0},
        |row| row.get("id").map(AccountRef),
    )
    .optional()?
    .ok_or(SqliteClientError::AccountUnknown)
}

/// Returns whether an anchor is computable at `height` for spends from the given pool.
///
/// An anchor is computable exactly at the heights whose note commitment tree checkpoints the
/// wallet retains, so this is answered from the pool's checkpoints table.
pub(crate) fn anchor_computable(
    conn: &rusqlite::Connection,
    protocol: ShieldedPool,
    height: BlockHeight,
) -> Result<bool, SqliteClientError> {
    let TableConstants { table_prefix, .. } =
        common::table_constants::<SqliteClientError>(protocol)?;
    conn.query_row(
        &format!(
            "SELECT EXISTS (
                 SELECT 1 FROM {table_prefix}_tree_checkpoints WHERE checkpoint_id = :height
             )"
        ),
        named_params![":height": u32::from(height)],
        |row| row.get(0),
    )
    .map_err(SqliteClientError::from)
}

/// Returns the maximum height of blocks in the chain which may be scanned.
pub(crate) fn chain_tip_height(
    conn: &rusqlite::Connection,
) -> Result<Option<BlockHeight>, rusqlite::Error> {
    conn.query_row("SELECT MAX(block_range_end) FROM scan_queue", [], |row| {
        let max_height: Option<u32> = row.get(0)?;

        // Scan ranges are end-exclusive, so we subtract 1 from `max_height` to obtain the
        // height of the last known chain tip;
        Ok(max_height.map(|h| BlockHeight::from(h.saturating_sub(1))))
    })
}

pub(crate) fn mempool_height(
    conn: &rusqlite::Connection,
) -> Result<Option<TargetHeight>, rusqlite::Error> {
    Ok(chain_tip_height(conn)?.map(|h| TargetHeight::from(h + 1)))
}

/// Returns the anchor height for a transaction targeting `target_height`.
///
/// The anchor is the tree state at the policy depth `target_height - min_confirmations`. It is
/// identified by the highest checkpoint at or below that depth. Every scanned height within
/// `PRUNING_DEPTH` of the chain tip is checkpointed, so when the depth lies in that window and
/// every block up to it has been scanned, that checkpoint is at the depth itself. Returns `None`
/// when no tree holds such a checkpoint, when the trees disagree on it, or when any block
/// between it and the policy depth is unscanned.
/// The wallet then has no anchor; it never substitutes an older tree state, which would reveal
/// on chain how far behind the tip the wallet was when it spent.
pub(crate) fn get_anchor_height(
    conn: &rusqlite::Connection,
    target_height: TargetHeight,
    min_confirmations: NonZeroU32,
) -> Result<Option<BlockHeight>, SqliteClientError> {
    let policy_depth = target_height.saturating_sub(u32::from(min_confirmations));

    let sapling = max_checkpoint_at_or_below(conn, crate::SAPLING_TABLES_PREFIX, policy_depth)?;
    #[cfg(feature = "orchard")]
    let orchard = max_checkpoint_at_or_below(conn, crate::ORCHARD_TABLES_PREFIX, policy_depth)?;
    #[cfg(feature = "orchard")]
    let ironwood = max_checkpoint_at_or_below(conn, crate::IRONWOOD_TABLES_PREFIX, policy_depth)?;
    #[cfg(not(feature = "orchard"))]
    let (orchard, ironwood): (Option<BlockHeight>, Option<BlockHeight>) = (None, None);

    let mut present = [sapling, orchard, ironwood].into_iter().flatten();
    let Some(anchor_height) = present.next() else {
        return Ok(None);
    };
    if present.any(|h| h != anchor_height) {
        return Ok(None);
    }

    let state_reaches_policy_depth =
        scanning::range_fully_scanned(conn, (anchor_height + 1)..=policy_depth)?;
    Ok(state_reaches_policy_depth.then_some(anchor_height))
}

pub(crate) fn get_target_and_anchor_heights(
    conn: &rusqlite::Connection,
    min_confirmations: NonZeroU32,
) -> Result<Option<(TargetHeight, BlockHeight)>, SqliteClientError> {
    match mempool_height(conn)? {
        Some(target_height) => {
            let anchor_height = get_anchor_height(conn, target_height, min_confirmations)?;

            Ok(anchor_height.map(|h| (target_height, h)))
        }
        None => Ok(None),
    }
}

/// A row of block metadata as selected by [`block_metadata`] and [`block_max_scanned`]: the block
/// height and hash, the Sapling commitment tree size and legacy Sapling tree, and the Orchard and
/// Ironwood commitment tree sizes.
type BlockMetadataRow = (
    BlockHeight,
    Vec<u8>,
    Option<u32>,
    Vec<u8>,
    Option<u32>,
    Option<u32>,
);

fn parse_block_metadata<P: consensus::Parameters>(
    _params: &P,
    row: BlockMetadataRow,
) -> Result<BlockMetadata, SqliteClientError> {
    let (
        block_height,
        hash_data,
        sapling_tree_size_opt,
        sapling_tree,
        _orchard_tree_size_opt,
        _ironwood_tree_size_opt,
    ) = row;
    let sapling_tree_size = sapling_tree_size_opt.map_or_else(|| {
        if sapling_tree == BLOCK_SAPLING_FRONTIER_ABSENT {
            Err(SqliteClientError::CorruptedData("One of either the Sapling tree size or the legacy Sapling commitment tree must be present.".to_owned()))
        } else {
            // parse the legacy commitment tree data
            read_commitment_tree::<
                ::sapling::Node,
                _,
                { ::sapling::NOTE_COMMITMENT_TREE_DEPTH },
            >(Cursor::new(sapling_tree))
            .map(|tree| tree.size().try_into().unwrap())
            .map_err(SqliteClientError::from)
        }
    }, Ok)?;

    let block_hash = BlockHash::try_from_slice(&hash_data).ok_or_else(|| {
        SqliteClientError::from(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid block hash length: {}", hash_data.len()),
        ))
    })?;

    Ok(BlockMetadata::from_parts(
        block_height,
        block_hash,
        Some(sapling_tree_size),
        #[cfg(feature = "orchard")]
        if _params
            .activation_height(NetworkUpgrade::Nu5)
            .is_some_and(|nu5_activation| block_height >= nu5_activation)
        {
            _orchard_tree_size_opt
        } else {
            Some(0)
        },
        #[cfg(feature = "orchard")]
        if _params
            .activation_height(NetworkUpgrade::Nu6_3)
            .is_some_and(|nu6_3_activation| block_height >= nu6_3_activation)
        {
            _ironwood_tree_size_opt
        } else {
            Some(0)
        },
    ))
}

#[tracing::instrument(skip(conn, params))]
pub(crate) fn block_metadata<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    block_height: BlockHeight,
) -> Result<Option<BlockMetadata>, SqliteClientError> {
    conn.query_row(
        "SELECT height, hash, sapling_commitment_tree_size, sapling_tree, orchard_commitment_tree_size, ironwood_commitment_tree_size
        FROM blocks
        WHERE height = :block_height",
        named_params![":block_height": u32::from(block_height)],
        |row| {
            let height: u32 = row.get(0)?;
            let block_hash: Vec<u8> = row.get(1)?;
            let sapling_tree_size: Option<u32> = row.get(2)?;
            let sapling_tree: Vec<u8> = row.get(3)?;
            let orchard_tree_size: Option<u32> = row.get(4)?;
            let ironwood_tree_size: Option<u32> = row.get(5)?;
            Ok((
                BlockHeight::from(height),
                block_hash,
                sapling_tree_size,
                sapling_tree,
                orchard_tree_size,
                ironwood_tree_size,
            ))
        },
    )
    .optional()
    .map_err(SqliteClientError::from)
    .and_then(|meta_row| meta_row.map(|r| parse_block_metadata(params, r)).transpose())
}

/// Returns the height to which the wallet is FULLY scanned (every block from the wallet birthday
/// through it has been scanned), or `None` if no contiguous scanned range reaches down to the
/// birthday (including for a wallet with no accounts). This is the height-only computation behind
/// [`block_fully_scanned`], separated so callers that need no block metadata (and hold no network
/// parameters) can share it rather than replicate it.
pub(crate) fn fully_scanned_height(
    conn: &rusqlite::Connection,
) -> Result<Option<BlockHeight>, rusqlite::Error> {
    let Some(birthday_height) = wallet_birthday(conn)? else {
        return Ok(None);
    };
    // We assume that the only way we get a contiguous range of block heights in the `blocks` table
    // starting with the birthday block, is if all scanning operations have been performed on those
    // blocks. This holds because the `blocks` table is only altered by `WalletDb::put_blocks` via
    // `put_block`, and the effective combination of intra-range linear scanning and the nullifier
    // map ensures that we discover all wallet-related information within the contiguous range.
    //
    // We also assume that every contiguous range of block heights in the `blocks` table has a
    // single matching entry in the `scan_queue` table with priority "Scanned". This requires no
    // bugs in the scan queue update logic, which we have had before. However, a bug here would
    // mean that we return a more conservative fully-scanned height, which likely just causes a
    // performance regression.
    //
    // The fully-scanned height is therefore the last height that falls within the first range in
    // the scan queue with priority "Scanned".
    let calc_fully_scanned_height = |row: &rusqlite::Row| {
        let block_range_start = BlockHeight::from_u32(row.get(0)?);
        let block_range_end = BlockHeight::from_u32(row.get(1)?);

        // If the start of the earliest scanned range is greater than
        // the birthday height, then there is an unscanned range between
        // the wallet birthday and that range, so there is no fully
        // scanned height.
        Ok(if block_range_start <= birthday_height {
            // Scan ranges are end-exclusive.
            Some(block_range_end - 1)
        } else {
            None
        })
    };
    Ok(conn
        .query_row(
            "SELECT block_range_start, block_range_end
            FROM scan_queue
            WHERE priority = :priority
            ORDER BY block_range_start ASC
            LIMIT 1",
            named_params![":priority": priority_code(&ScanPriority::Scanned)],
            calc_fully_scanned_height,
        )
        .optional()?
        .flatten())
}

#[tracing::instrument(skip_all)]
pub(crate) fn block_fully_scanned<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
) -> Result<Option<BlockMetadata>, SqliteClientError> {
    match fully_scanned_height(conn)? {
        Some(height) => block_metadata(conn, params, height),
        None => Ok(None),
    }
}

pub(crate) fn block_max_scanned<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
) -> Result<Option<BlockMetadata>, SqliteClientError> {
    conn.query_row(
        "SELECT blocks.height, hash, sapling_commitment_tree_size, sapling_tree, orchard_commitment_tree_size, ironwood_commitment_tree_size
         FROM blocks
         JOIN (SELECT MAX(height) AS height FROM blocks) blocks_max
         ON blocks.height = blocks_max.height",
        [],
        |row| {
            let height: u32 = row.get(0)?;
            let block_hash: Vec<u8> = row.get(1)?;
            let sapling_tree_size: Option<u32> = row.get(2)?;
            let sapling_tree: Vec<u8> = row.get(3)?;
            let orchard_tree_size: Option<u32> = row.get(4)?;
            let ironwood_tree_size: Option<u32> = row.get(5)?;
            Ok((
                BlockHeight::from(height),
                block_hash,
                sapling_tree_size,
                sapling_tree,
                orchard_tree_size,
                ironwood_tree_size,
            ))
        },
    )
    .optional()
    .map_err(SqliteClientError::from)
    .and_then(|meta_row| meta_row.map(|r| parse_block_metadata(params, r)).transpose())
}

/// Returns the block height at which the specified transaction was mined,
/// if any.
pub(crate) fn get_tx_height(
    conn: &rusqlite::Connection,
    txid: TxId,
) -> Result<Option<BlockHeight>, SqliteClientError> {
    let chain_tip_height = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;

    let tx_height = conn
        .query_row(
            "SELECT mined_height FROM transactions WHERE txid = ?",
            [txid.as_ref()],
            |row| Ok(row.get::<_, Option<u32>>(0)?.map(BlockHeight::from)),
        )
        .optional()
        .map(|opt| opt.flatten())?;

    Ok(tx_height.filter(|h| h <= &chain_tip_height))
}

/// Returns whether the wallet has a record of the transaction `txid`, mined or not, with or without
/// its raw bytes.
pub(crate) fn is_transaction_recorded(
    conn: &rusqlite::Connection,
    txid: TxId,
) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM transactions WHERE txid = ?)",
        [txid.as_ref()],
        |row| row.get(0),
    )
}

/// Returns the block hash for the block at the specified height,
/// if any.
pub(crate) fn get_block_hash(
    conn: &rusqlite::Connection,
    block_height: BlockHeight,
) -> Result<Option<BlockHash>, rusqlite::Error> {
    conn.query_row(
        "SELECT hash FROM blocks WHERE height = ?",
        [u32::from(block_height)],
        |row| {
            let row_data = row.get::<_, Vec<_>>(0)?;
            Ok(BlockHash::from_slice(&row_data))
        },
    )
    .optional()
}

pub(crate) fn get_max_height_hash(
    conn: &rusqlite::Connection,
) -> Result<Option<(BlockHeight, BlockHash)>, rusqlite::Error> {
    conn.query_row(
        "SELECT height, hash FROM blocks ORDER BY height DESC LIMIT 1",
        [],
        |row| {
            let height = row.get::<_, u32>(0).map(BlockHeight::from)?;
            let row_data = row.get::<_, Vec<_>>(1)?;
            Ok((height, BlockHash::from_slice(&row_data)))
        },
    )
    .optional()
}

/// Returns the [`TxRef`] of the stored transaction row, so a caller can attach further
/// per-transaction facts (e.g. its ZIP 318 classification) in the same database transaction.
pub(crate) fn store_transaction_to_be_sent<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    #[cfg(feature = "transparent-inputs")] gap_limits: &GapLimits,
    sent_tx: &SentTransaction<AccountUuid>,
) -> Result<TxRef, SqliteClientError> {
    let tx_ref = put_tx_data(
        conn,
        sent_tx.tx(),
        Some(sent_tx.fee_amount()),
        Some(sent_tx.created()),
        Some(sent_tx.target_height()),
        sent_tx.target_height().into(),
    )?;

    // The wallet created this transaction, so it involves the wallet and its complete data is in
    // hand: both involvement directions are recorded, as for any other transaction the wallet
    // stores. An output paying an address of this wallet that no account has derived yet — the
    // middle hop of a ZIP 320 pair, or an address beyond another account's gap — is recognized
    // when that address is derived.
    #[cfg(feature = "transparent-inputs")]
    transparent::observations::put_observations(
        conn,
        params,
        tx_ref,
        &transparent_address_observations(sent_tx.tx()),
    )?;

    let mut detectable_via_scanning = false;

    // Mark notes as spent.
    //
    // This locks the notes so they aren't selected again by a subsequent call to
    // create_spend_to_address() before this transaction has been mined (at which point the notes
    // get re-marked as spent).
    //
    // Assumes that create_spend_to_address() will never be called in parallel, which is a
    // reasonable assumption for a light client such as a mobile phone.
    if let Some(bundle) = sent_tx.tx().sapling_bundle() {
        for spend in bundle.shielded_spends() {
            detectable_via_scanning |=
                sapling::mark_sapling_note_spent(conn, tx_ref, spend.nullifier())?;
        }
    }
    if let Some(_bundle) = sent_tx.tx().orchard_bundle() {
        #[cfg(feature = "orchard")]
        {
            for action in _bundle.actions() {
                detectable_via_scanning |=
                    orchard::mark_orchard_note_spent(conn, tx_ref, action.nullifier())?;
            }
        }

        #[cfg(not(feature = "orchard"))]
        panic!("Sent a transaction with Orchard Actions without `orchard` enabled?");
    }
    if let Some(_bundle) = sent_tx.tx().ironwood_bundle() {
        #[cfg(feature = "orchard")]
        {
            for action in _bundle.actions() {
                detectable_via_scanning |=
                    orchard::mark_ironwood_note_spent(conn, tx_ref, action.nullifier())?;
            }
        }

        #[cfg(not(feature = "orchard"))]
        panic!("Sent a transaction with Ironwood Actions without `orchard` enabled?");
    }

    #[cfg(feature = "transparent-inputs")]
    for utxo_outpoint in sent_tx.utxos_spent() {
        transparent::mark_transparent_utxo_spent(conn, tx_ref, utxo_outpoint)?;
    }

    // Unlock any notes that were locked for this transaction, since the spend records
    // now prevent them from being selected by subsequent proposals.
    locking::unlock_spent_notes(conn, tx_ref)?;

    for output in sent_tx.outputs() {
        insert_sent_output(conn, params, tx_ref, *sent_tx.funding_account(), output)?;

        match output.recipient() {
            Recipient::External {
                recipient_address: _zaddr,
                output_pool: _pool,
            } => {
                // In the case that a transaction sends to a transparent address belonging to the
                // wallet (such as is the case for gap limit management transactions) then we need
                // to add the received transparent output to our wallet. For shielded outputs sent
                // back to our own addresses, we can expect to detect those by normal scanning so
                // it's not necessary to add them here, and we don't have the note information
                // needed to do so.
                #[cfg(feature = "transparent-inputs")]
                if matches!(_pool, PoolType::Transparent(_)) {
                    let address = Address::try_from_zcash_address(params, _zaddr.clone())
                        .expect("recipient is an understood Zcash address.");
                    if let Some(taddr) = address.to_transparent_address()
                        && transparent::find_account_uuid_for_transparent_address(
                            conn, params, &taddr,
                        )?
                        .is_some()
                    {
                        transparent::put_transparent_output(
                            conn,
                            params,
                            gap_limits,
                            &WalletTransparentOutput::from_parts(
                                OutPoint::new(
                                    sent_tx.tx().txid().into(),
                                    u32::try_from(output.output_index())
                                        .expect("output index fits into a u32"),
                                ),
                                TxOut::new(output.value(), taddr.script().into()),
                                None,
                                None,
                                Some(TransparentKeyScope::EXTERNAL),
                                Some(*sent_tx.funding_account()),
                            )
                            .expect(
                                "can extract a recipient address from an internal address script",
                            ),
                            sent_tx.target_height().into(),
                            true,
                            transparent::GapAdvance::Immediate,
                        )?;
                    }
                }
            }
            Recipient::InternalShielded {
                receiving_account,
                note,
                ..
            } => {
                // An internal shielded output is decryptable by this wallet during ordinary
                // compact-block scanning.
                detectable_via_scanning = true;

                match note.as_ref() {
                    Note::Sapling(note) => {
                        sapling::put_received_note(
                            conn,
                            params,
                            &DecryptedOutput::new(
                                output.output_index(),
                                note.clone(),
                                ShieldedPool::Sapling,
                                *receiving_account,
                                output
                                    .memo()
                                    .map_or_else(MemoBytes::empty, |memo| memo.clone()),
                                TransferType::AccountInternal,
                            ),
                            tx_ref,
                            Some(sent_tx.target_height().into()),
                            None,
                            #[cfg(feature = "transparent-inputs")]
                            gap_limits,
                        )?;
                    }
                    #[cfg(feature = "orchard")]
                    orchard_note @ Note::Orchard { note, pool } => {
                        let shielded_pool = orchard_note.pool();
                        orchard::put_received_note(
                            conn,
                            params,
                            shielded_pool,
                            &DecryptedOutput::new(
                                output.output_index(),
                                (*note, *pool),
                                shielded_pool,
                                *receiving_account,
                                output
                                    .memo()
                                    .map_or_else(MemoBytes::empty, |memo| memo.clone()),
                                TransferType::AccountInternal,
                            ),
                            tx_ref,
                            Some(sent_tx.target_height().into()),
                            None,
                            #[cfg(feature = "transparent-inputs")]
                            gap_limits,
                        )?;
                    }
                }
            }
            #[cfg(feature = "transparent-inputs")]
            Recipient::EphemeralTransparent {
                ephemeral_address,
                outpoint,
                ..
            } => {
                // Check to verify that creation of this output does not result in reuse of
                // an ephemeral address.
                transparent::check_ephemeral_address_reuse(conn, params, ephemeral_address)?;

                // Look up the wallet account that owns the ephemeral address.
                let (recipient_account, _) =
                    transparent::find_account_uuid_for_transparent_address(
                        conn,
                        params,
                        ephemeral_address,
                    )?
                    .ok_or_else(|| {
                        SqliteClientError::CorruptedData(format!(
                            "ephemeral address {} does not belong to any wallet account",
                            ephemeral_address.encode(params),
                        ))
                    })?;

                transparent::put_transparent_output(
                    conn,
                    params,
                    gap_limits,
                    &WalletTransparentOutput::from_parts(
                        outpoint.clone(),
                        TxOut::new(output.value(), ephemeral_address.script().into()),
                        None,
                        Some(recipient_account),
                        Some(TransparentKeyScope::EPHEMERAL),
                        Some(*sent_tx.funding_account()),
                    )
                    .expect("can extract a recipient address from an ephemeral address script"),
                    sent_tx.target_height().into(),
                    true,
                    transparent::GapAdvance::Immediate,
                )?;
            }
            #[cfg(feature = "transparent-inputs")]
            Recipient::InternalTransparent {
                receiving_account,
                recipient_address,
            } => {
                transparent::put_transparent_output(
                    conn,
                    params,
                    gap_limits,
                    &WalletTransparentOutput::from_parts(
                        OutPoint::new(
                            sent_tx.tx().txid().into(),
                            u32::try_from(output.output_index())
                                .expect("output index fits into a u32"),
                        ),
                        TxOut::new(output.value(), recipient_address.script().into()),
                        None,
                        Some(*receiving_account),
                        None,
                        Some(*sent_tx.funding_account()),
                    )
                    .expect("can extract a recipient address from a transparent recipient_address"),
                    sent_tx.target_height().into(),
                    true,
                    transparent::GapAdvance::Immediate,
                )?;
            }
            #[cfg(feature = "transparent-inputs")]
            Recipient::InternalPq {
                receiving_account,
                receiver,
            } => {
                let output_index =
                    u32::try_from(output.output_index()).expect("output index fits into a u32");
                let coin = sent_tx
                    .tx()
                    .transparent_bundle()
                    .and_then(|bundle| bundle.output(output_index))
                    .and_then(|output| output.pq())
                    .ok_or_else(|| {
                        SqliteClientError::CorruptedData(
                            "ZIP 333 change metadata has no corresponding PQ output".to_string(),
                        )
                    })?;
                if transparent::pq::receiver_for_index(conn, *receiving_account, PqKeyIndex::ZERO)?
                    != Some(*receiver)
                {
                    return Err(SqliteClientError::CorruptedData(
                        "ZIP 333 change does not pay the account's first receiver".to_string(),
                    ));
                }
                let outpoint = OutPoint::new(sent_tx.tx().txid().into(), output_index);
                let change = WalletTransparentOutput::from_pq_parts(
                    outpoint,
                    coin.clone(),
                    *receiver,
                    None,
                    Some(*receiving_account),
                    None,
                    Some(*sent_tx.funding_account()),
                )
                .ok_or_else(|| {
                    SqliteClientError::CorruptedData(
                        "ZIP 333 change metadata does not match the output".to_string(),
                    )
                })?;
                transparent::put_transparent_output(
                    conn,
                    params,
                    gap_limits,
                    &change,
                    sent_tx.target_height().into(),
                    true,
                    transparent::GapAdvance::Immediate,
                )?;
            }
        }
    }

    // The bundle is authoritative for which transparent outputs pay a PQ receiver and
    // for their outpoint indices, which follow the legacy outputs.
    #[cfg(feature = "transparent-inputs")]
    if let Some(bundle) = sent_tx.tx().transparent_bundle() {
        let txid = <[u8; 32]>::from(sent_tx.tx().txid());
        let funding_account = Some(*sent_tx.funding_account());
        let observation_height = BlockHeight::from(sent_tx.target_height());
        for (output_index, output) in bundle.outputs_with_index() {
            let Some(coin) = output.pq() else {
                continue;
            };
            let outpoint = OutPoint::new(txid, output_index);
            let output = WalletTransparentOutput::from_pq_coin(
                outpoint,
                coin.clone(),
                None,
                None,
                None,
                funding_account,
            );
            let stored = transparent::put_transparent_output_if_known(
                conn,
                params,
                gap_limits,
                &output,
                observation_height,
                false,
                transparent::GapAdvance::Immediate,
            )?;
            if stored.is_some() {
                transparent::queue_transparent_spend_detection(
                    conn,
                    params,
                    output.recipient(),
                    tx_ref,
                    output_index,
                )?;
            }
        }
    }

    // Query by txid when compact-block scanning cannot observe either a wallet-owned shielded
    // spend or a wallet-owned shielded output. In particular, a transaction funded entirely by
    // transparent inputs and sending shielded funds exclusively to another wallet is not
    // detectable merely because it contains a shielded bundle.
    if !detectable_via_scanning {
        queue_tx_status(conn, sent_tx.tx().txid())?;
    }

    Ok(tx_ref)
}

pub(crate) fn set_transaction_status<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    #[cfg(feature = "transparent-inputs")] gap_limits: &GapLimits,
    txid: TxId,
    status: TransactionStatus,
) -> Result<(), SqliteClientError> {
    let chain_tip = chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;

    match status {
        TransactionStatus::TxidNotRecognized | TransactionStatus::NotInMainChain => {
            conn.execute(
                "UPDATE transactions
                 SET confirmed_unmined_at_height = :chain_tip
                 WHERE txid = :txid
                 AND mined_height IS NULL",
                named_params![
                    ":txid": txid.as_ref(),
                    ":chain_tip": u32::from(chain_tip)
                ],
            )?;

            // Enhancement is complete once the server has reported that it cannot provide the
            // transaction. A status-observation intent remains active until the transaction is
            // confirmed to be terminal.
            delete_retrieval_queue_entry(conn, txid, TxQueryType::Enhancement)?;
            conn.execute(
                &format!(
                    "DELETE FROM tx_retrieval_queue
                 WHERE txid = :txid
                 AND query_type = :status_type
                 AND NOT EXISTS (
                    SELECT 1
                    FROM transactions t
                    WHERE t.txid = :txid
                    AND t.mined_height IS NULL
                    AND (
                        t.expiry_height = 0
                        OR (
                            t.expiry_height > 0
                            AND t.confirmed_unmined_at_height < t.expiry_height
                        )
                        OR (
                            t.expiry_height IS NULL
                            AND t.confirmed_unmined_at_height
                                < t.min_observed_height + :pruning_depth + {}
                        )
                    )
                 )",
                    default_tx_expiry_delta_sql(params, "t.min_observed_height")
                ),
                named_params![
                    ":txid": txid.as_ref(),
                    ":status_type": TxQueryType::Status.code(),
                    ":pruning_depth": PRUNING_DEPTH,
                ],
            )?;
        }
        TransactionStatus::Mined(height) => {
            // The transaction has been mined, so we can set its mined height and associate it with
            // the appropriate block. A status-observation intent is retained but remains dormant
            // while the mined height is known, so that it automatically becomes active if a
            // subsequent chain rewind un-mines the transaction.
            let sql_args = named_params![
                ":txid": txid.as_ref(),
                ":height": u32::from(height)
            ];

            conn.execute(
                "UPDATE transactions
                 SET mined_height = :height,
                     min_observed_height = MIN(
                        min_observed_height,
                        IFNULL(mined_height, :height),
                        :height
                     ),
                     confirmed_unmined_at_height = NULL
                 WHERE txid = :txid",
                sql_args,
            )?;

            conn.execute(
                "UPDATE transactions
                 SET block = blocks.height
                 FROM blocks
                 WHERE txid = :txid
                 AND blocks.height = :height",
                sql_args,
            )?;

            #[cfg(feature = "transparent-inputs")]
            transparent::update_gap_limits(conn, params, gap_limits, txid, height)?;

            delete_retrieval_queue_entry(conn, txid, TxQueryType::Enhancement)?;
        }
    }

    Ok(())
}

/// Returns the minimum checkpoint height that exists in all note commitment trees that contain
/// data. A height qualifies when every tree that has any checkpoints has a checkpoint at that
/// height. Returns `None` when all trees are empty.
fn min_shared_checkpoint_height(
    conn: &rusqlite::Connection,
) -> Result<Option<BlockHeight>, SqliteClientError> {
    Ok(conn
        .query_row(
            "SELECT MIN(checkpoint_id) FROM (
                SELECT checkpoint_id FROM sapling_tree_checkpoints
                UNION
                SELECT checkpoint_id FROM orchard_tree_checkpoints
                UNION
                SELECT checkpoint_id FROM ironwood_tree_checkpoints
             )
             WHERE (checkpoint_id IN (SELECT checkpoint_id FROM sapling_tree_checkpoints)
                    OR NOT EXISTS (SELECT 1 FROM sapling_tree_checkpoints))
             AND (checkpoint_id IN (SELECT checkpoint_id FROM orchard_tree_checkpoints)
                  OR NOT EXISTS (SELECT 1 FROM orchard_tree_checkpoints))
             AND (checkpoint_id IN (SELECT checkpoint_id FROM ironwood_tree_checkpoints)
                  OR NOT EXISTS (SELECT 1 FROM ironwood_tree_checkpoints))",
            [],
            |row| row.get::<_, Option<u32>>(0),
        )
        .optional()?
        .flatten()
        .map(BlockHeight::from))
}

/// Returns a SQL predicate over a candidate `height` column that holds when the note
/// commitment tree for the pool with the given table prefix can be brought into agreement
/// with a truncation of the wallet to that height.
///
/// This is the SQL rendering of the classification performed by [`plan_tree_truncation`]; the
/// two must be kept in agreement. A height qualifies for a pool when one of the following
/// holds:
/// - the pool has a checkpoint at exactly that height ([`TreeTruncation::ToCheckpoint`]);
/// - the pool retains no checkpoint above that height, so its tree holds no state that the
///   truncation must remove ([`TreeTruncation::Unaffected`]);
/// - every checkpoint the pool retains lies above that height, *and* the pool has no notes
///   with recorded witness positions mined at or below it, so the tree can be reset to just
///   its completed subtree roots without destroying any witness that a rescan of the heights
///   above it would not re-create ([`TreeTruncation::ResetToSubtreeRoots`]).
///
/// A height that [`plan_tree_truncation`] would classify as
/// [`TreeTruncation::WouldDestroyWitnesses`] or [`TreeTruncation::DivergedCheckpoints`] for
/// the pool does not qualify.
fn pool_truncation_tolerance_sql(table_prefix: &str) -> String {
    format!(
        "(height IN (SELECT checkpoint_id FROM {table_prefix}_tree_checkpoints)
          OR NOT EXISTS (
              SELECT 1 FROM {table_prefix}_tree_checkpoints WHERE checkpoint_id > height)
          OR (NOT EXISTS (
                  SELECT 1 FROM {table_prefix}_tree_checkpoints WHERE checkpoint_id < height)
              AND NOT EXISTS (
                  SELECT 1 FROM {table_prefix}_received_notes rn
                  JOIN transactions tx ON tx.id_tx = rn.transaction_id
                  WHERE tx.mined_height <= height
                  AND rn.commitment_tree_position IS NOT NULL)))"
    )
}

/// Determine the height at or below the requested height to which the wallet can be
/// truncated, if any.
///
/// A height qualifies when, for every pool, either a checkpoint exists at exactly that height
/// or the pool's note commitment tree can tolerate the truncation without one: because the
/// tree retains no checkpoint above the height (an empty or lagging tree that the truncation
/// leaves untouched), or because every checkpoint it retains lies above the height and no
/// recorded note witness would be destroyed by resetting the tree to its completed subtree
/// roots (a tree whose scanned state postdates the truncation point, e.g. because a
/// post-migration rescan has so far only reached blocks near the chain tip). The per-pool
/// tolerance is [`plan_tree_truncation`]'s
/// classification, rendered in SQL by [`pool_truncation_tolerance_sql`]; the qualifying
/// height must also be present in the `blocks` table. This returns the maximum qualifying
/// height at or below `requested_height`.
///
/// The orchard and ironwood tables exist unconditionally but are empty when the `orchard`
/// feature is not active, in which case their trees qualify at every height.
fn select_truncation_height(
    conn: &rusqlite::Transaction,
    requested_height: BlockHeight,
) -> Result<BlockHeight, SqliteClientError> {
    conn.query_row(
        &format!(
            "SELECT MAX(height) FROM blocks
             WHERE height <= :requested_height
             AND {sapling_tolerance}
             AND {orchard_tolerance}
             AND {ironwood_tolerance}",
            sapling_tolerance = pool_truncation_tolerance_sql(crate::SAPLING_TABLES_PREFIX),
            orchard_tolerance = pool_truncation_tolerance_sql(crate::ORCHARD_TABLES_PREFIX),
            ironwood_tolerance = pool_truncation_tolerance_sql(crate::IRONWOOD_TABLES_PREFIX),
        ),
        named_params! {":requested_height": u32::from(requested_height)},
        |row| row.get::<_, Option<u32>>(0),
    )
    .optional()?
    .flatten()
    .map_or_else(
        || {
            // If no height at or below the requested truncation height qualifies, query for
            // the minimum shared checkpoint height so that we can report a safe rewind height
            // to the caller. (This reports a height that is guaranteed to qualify, but under
            // the per-pool tolerances above it is not necessarily the minimum such height.)
            Err(SqliteClientError::RequestedRewindInvalid {
                safe_rewind_height: min_shared_checkpoint_height(conn)?,
                requested_height,
            })
        },
        |h| Ok(BlockHeight::from(h)),
    )
}

/// Truncates the database to at most the given height.
///
/// If the requested height is greater than or equal to the height of the last scanned
/// block, this function does nothing.
///
/// This should only be executed inside a transactional context.
///
/// Returns the block height to which the database was truncated.
///
/// # Errors
///
/// - [`SqliteClientError::RequestedRewindInvalid`] if there is no height at or below
///   `max_height` at which the wallet's note commitment trees can be consistently truncated
///   (see [`select_truncation_height`]). The error payload reports a safe rewind height, if
///   one could be determined.
/// - [`SqliteClientError::TruncateCommitmentTree`] if truncating one of the wallet's note
///   commitment trees to the resolved checkpoint fails. The error payload identifies the
///   affected shielded pool and the target height.
/// - [`SqliteClientError::DbError`] if an underlying SQLite operation fails.
pub(crate) fn truncate_to_height<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    #[cfg(feature = "transparent-inputs")] gap_limits: &GapLimits,
    max_height: BlockHeight,
) -> Result<BlockHeight, SqliteClientError> {
    let truncation_height = select_truncation_height(conn, max_height)?;
    truncate_to_height_internal(
        conn,
        params,
        #[cfg(feature = "transparent-inputs")]
        gap_limits,
        truncation_height,
        truncation_height,
    )
}

/// The action that a truncation of the wallet to a given block height must take for a single
/// pool's note commitment tree in order to leave that tree consistent with the truncated
/// wallet state, or the reason that no such action exists and the truncation cannot be
/// executed.
///
/// Which case applies is determined by [`plan_tree_truncation`] from where the tree's
/// retained checkpoints lie relative to the truncation height. [`select_truncation_height`]
/// applies the same classification in SQL (via [`pool_truncation_tolerance_sql`]) when
/// choosing a truncation height for [`truncate_to_height`]; the two must be kept in
/// agreement.
enum TreeTruncation {
    /// The tree has a checkpoint at exactly the truncation height; truncate to it.
    ToCheckpoint,
    /// The tree retains no checkpoint above the truncation height, so it holds no state that
    /// the truncation must remove; leave it untouched. This covers both a tree that is
    /// entirely empty (e.g. one whose `*_shardtree` migration has just created its tables)
    /// and a tree that lags the truncation height because a rescan has not yet caught up to
    /// it.
    Unaffected,
    /// Every checkpoint the tree retains lies above the truncation height, so a correct
    /// truncation discards all of the tree's scanned state. `ShardTree::truncate_to_checkpoint`
    /// cannot express this (there is no checkpoint at or below the target to truncate to), so
    /// the tree is instead reset to contain only the roots of subtrees completed at or below
    /// the truncation height (via [`commitment_tree::truncate_tree_to_subtree_roots`]) — those
    /// roots remain facts about the retained portion of the chain and are required to
    /// construct witnesses spanning their subtrees — and the rescan of the heights above the
    /// truncation point re-creates the rest. This is the state of a pool whose post-migration
    /// rescan has so far only reached blocks near the chain tip.
    ResetToSubtreeRoots,
    /// The truncation cannot be executed: it would discard all of the tree's scanned state
    /// (every checkpoint the tree retains lies above the truncation height, as for
    /// [`TreeTruncation::ResetToSubtreeRoots`]), but the pool has notes with recorded
    /// witness positions mined at or below the rescan floor, whose witness data no rescan
    /// following the truncation would re-create. This is an expected outcome of valid scan
    /// history, not evidence of corruption; the wallet simply cannot be truncated to this
    /// height.
    WouldDestroyWitnesses,
    /// The truncation cannot be executed: the tree retains checkpoints both above and below
    /// the truncation height but none at it, so there is neither a checkpoint to truncate
    /// to nor a whole-tree action that would leave the tree consistent with the truncated
    /// wallet state. This indicates that the tree's checkpoints have genuinely diverged
    /// from those of the pool(s) that determined the truncation height, i.e. corrupted
    /// wallet data.
    DivergedCheckpoints,
}

/// Determines the [`TreeTruncation`] case that applies to the note commitment tree for the
/// pool with the given table prefix under a truncation of the wallet to
/// `truncation_height`: the action required to bring the tree into agreement with the
/// truncated wallet state, or the reason that the truncation cannot be executed. How each
/// case is reported to the caller is the caller's decision.
///
/// `rescan_floor` is the height above which the caller guarantees that blocks will be
/// re-scanned after the truncation: for [`rewind_to_chain_state`] this is the rewind target,
/// while for [`truncate_to_height`] it is the truncation height itself. Tree state for
/// heights at or below the rescan floor cannot be re-created by that rescan, so a truncation
/// that would discard such state is classified as
/// [`TreeTruncation::WouldDestroyWitnesses`] rather than a permitted
/// [`TreeTruncation::ResetToSubtreeRoots`].
fn plan_tree_truncation(
    conn: &rusqlite::Transaction,
    table_prefix: &'static str,
    truncation_height: BlockHeight,
    rescan_floor: BlockHeight,
) -> Result<TreeTruncation, rusqlite::Error> {
    let (has_at, has_above, has_below) = conn.query_row(
        &format!(
            "SELECT
             EXISTS(SELECT 1 FROM {table_prefix}_tree_checkpoints
                    WHERE checkpoint_id = :height),
             EXISTS(SELECT 1 FROM {table_prefix}_tree_checkpoints
                    WHERE checkpoint_id > :height),
             EXISTS(SELECT 1 FROM {table_prefix}_tree_checkpoints
                    WHERE checkpoint_id < :height)"
        ),
        named_params![":height": u32::from(truncation_height)],
        |row| {
            Ok((
                row.get::<_, bool>(0)?,
                row.get::<_, bool>(1)?,
                row.get::<_, bool>(2)?,
            ))
        },
    )?;

    match (has_at, has_above, has_below) {
        (true, _, _) => Ok(TreeTruncation::ToCheckpoint),
        (false, false, _) => Ok(TreeTruncation::Unaffected),
        (false, true, false) => {
            let loses_witnesses = conn.query_row(
                &format!(
                    "SELECT EXISTS(
                         SELECT 1 FROM {table_prefix}_received_notes rn
                         JOIN transactions tx ON tx.id_tx = rn.transaction_id
                         WHERE tx.mined_height <= :height
                         AND rn.commitment_tree_position IS NOT NULL)"
                ),
                named_params![":height": u32::from(rescan_floor)],
                |row| row.get::<_, bool>(0),
            )?;
            Ok(if loses_witnesses {
                TreeTruncation::WouldDestroyWitnesses
            } else {
                TreeTruncation::ResetToSubtreeRoots
            })
        }
        (false, true, true) => Ok(TreeTruncation::DivergedCheckpoints),
    }
}

/// Reports a [`TreeTruncation::WouldDestroyWitnesses`] classification for the given pool as
/// [`SqliteClientError::RequestedRewindInvalid`]: the wallet's state is valid, but it cannot
/// be truncated to the requested height without destroying witness data, so the caller is
/// directed to the minimum shared checkpoint height as a safe alternative.
fn witness_destroying_truncation_error(
    conn: &rusqlite::Connection,
    pool: ShieldedPool,
    truncation_height: BlockHeight,
    rescan_floor: BlockHeight,
) -> SqliteClientError {
    warn!(
        "truncation to height {truncation_height} would discard the scanned state of the \
         {pool:?} note commitment tree, destroying witness data for notes received at or \
         below height {rescan_floor} that no rescan would re-create"
    );
    min_shared_checkpoint_height(conn).map_or_else(
        |e| e,
        |safe_rewind_height| SqliteClientError::RequestedRewindInvalid {
            safe_rewind_height,
            requested_height: rescan_floor,
        },
    )
}

/// Reports a [`TreeTruncation::DivergedCheckpoints`] classification for the given pool as
/// [`SqliteClientError::DivergedCheckpoints`].
fn diverged_checkpoints_error(
    pool: ShieldedPool,
    truncation_height: BlockHeight,
) -> SqliteClientError {
    SqliteClientError::DivergedCheckpoints {
        pool,
        height: truncation_height,
    }
}

/// Truncates the wallet to `truncation_height`, bringing each pool's note commitment tree
/// into agreement with the truncated state via the [`TreeTruncation`] action that
/// [`plan_tree_truncation`] determines for it.
///
/// `rescan_floor` is the height above which the caller guarantees that blocks will be
/// re-scanned after the truncation; see [`plan_tree_truncation`] for how it constrains the
/// permitted tree truncation actions.
///
/// A pool classified as [`TreeTruncation::WouldDestroyWitnesses`] makes the truncation
/// inexecutable without indicating any inconsistency in the wallet's state; this is
/// reported as [`SqliteClientError::RequestedRewindInvalid`]. A pool classified as
/// [`TreeTruncation::DivergedCheckpoints`] is reported as
/// [`SqliteClientError::DivergedCheckpoints`].
pub(crate) fn truncate_to_height_internal<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    #[cfg(feature = "transparent-inputs")] gap_limits: &GapLimits,
    truncation_height: BlockHeight,
    rescan_floor: BlockHeight,
) -> Result<BlockHeight, SqliteClientError> {
    let last_scanned_height = conn.query_row("SELECT MAX(height) FROM blocks", [], |row| {
        let h = row.get::<_, Option<u32>>(0)?;

        Ok(h.map_or_else(
            || {
                params
                    .activation_height(NetworkUpgrade::Sapling)
                    // Fall back to the genesis block in regtest mode.
                    .map_or(BlockHeight::from_u32(0), |h| h - 1)
            },
            BlockHeight::from,
        ))
    })?;

    // Delete from the scanning queue any range with a start height greater than the
    // truncation height, and then truncate any remaining range by setting the end
    // equal to the truncation height + 1. This sets our view of the chain tip back
    // to the retained height.
    trim_scan_queue_to(conn, truncation_height)?;

    // Mark transparent utxos as un-mined. Since the TXO is now not mined, it would ideally be
    // considered to have been returned to the mempool; it _might_ be spendable in this state, but
    // we must also set its max_observed_unspent_height field to NULL because the transaction may
    // be rendered entirely invalid by a reorg that alters anchor(s) used in constructing shielded
    // spends in the transaction.
    conn.execute(
        "UPDATE transparent_received_outputs
         SET max_observed_unspent_height = CASE
            WHEN tx.mined_height <= :height THEN :height
            ELSE NULL
         END
         FROM transactions tx
         WHERE tx.id_tx = transaction_id
         AND max_observed_unspent_height > :height",
        named_params![":height": u32::from(truncation_height)],
    )?;

    // An observation that an unmined transaction is absent from the chain at a tip above the
    // truncation height may describe blocks that the truncation discards. The observation
    // still holds for the retained blocks, so lower it to the truncation height. The wallet
    // removes the status request of a transaction once it observes the transaction absent at
    // or above the expiry height, so restore that request first.
    conn.execute(
        "INSERT INTO tx_retrieval_queue (txid, query_type)
         SELECT txid, :status_type
         FROM transactions
         WHERE mined_height IS NULL
         AND confirmed_unmined_at_height > :height
         ON CONFLICT (txid, query_type) DO NOTHING",
        named_params![
            ":height": u32::from(truncation_height),
            ":status_type": TxQueryType::Status.code(),
        ],
    )?;
    conn.execute(
        "UPDATE transactions
         SET confirmed_unmined_at_height = :height
         WHERE mined_height IS NULL
         AND confirmed_unmined_at_height > :height",
        named_params![":height": u32::from(truncation_height)],
    )?;

    // Un-mine transactions. This must be done outside of the last_scanned_height check because
    // transaction entries may be created as a consequence of receiving transparent TXOs.
    conn.execute(
        "UPDATE transactions
         SET block = NULL, mined_height = NULL, tx_index = NULL, confirmed_unmined_at_height = NULL
         WHERE mined_height > :height",
        named_params![":height": u32::from(truncation_height)],
    )?;

    // If we're removing scanned blocks, we need to truncate the note commitment tree and remove
    // affected block records from the database.
    if truncation_height < last_scanned_height {
        // Truncate the note commitment trees, applying to each pool's tree the action that
        // its checkpoint coverage of the truncation height requires.
        let mut wdb = WalletDb {
            conn: SqlTransaction(conn),
            params: params.clone(),
            clock: (),
            rng: (),
            // Truncation removes checkpoints; it never establishes them, so no anchor retention
            // decision is made through this handle and the interval is immaterial.
            anchor_retention_interval: AnchorRetentionInterval::default(),
            #[cfg(feature = "transparent-inputs")]
            gap_limits: *gap_limits,
        };
        match plan_tree_truncation(
            conn,
            crate::SAPLING_TABLES_PREFIX,
            truncation_height,
            rescan_floor,
        )? {
            TreeTruncation::ToCheckpoint => wdb.with_sapling_tree_mut(|tree| {
                let truncated =
                    tree.truncate_to_checkpoint(&truncation_height)
                        .map_err(|error| SqliteClientError::TruncateCommitmentTree {
                            pool: ShieldedPool::Sapling,
                            height: truncation_height,
                            error,
                        })?;
                if truncated {
                    Ok(())
                } else {
                    Err(SqliteClientError::CorruptedData(format!(
                        "the Sapling note commitment tree reported no checkpoint at height \
                         {truncation_height} to truncate to"
                    )))
                }
            })?,
            TreeTruncation::Unaffected => (),
            TreeTruncation::ResetToSubtreeRoots => {
                commitment_tree::truncate_tree_to_subtree_roots::<
                    ::sapling::Node,
                    { ::sapling::NOTE_COMMITMENT_TREE_DEPTH },
                    SAPLING_SHARD_HEIGHT,
                >(conn, crate::SAPLING_TABLES_PREFIX, truncation_height)
                .map_err(SqliteClientError::from)?
            }
            TreeTruncation::WouldDestroyWitnesses => {
                return Err(witness_destroying_truncation_error(
                    conn,
                    ShieldedPool::Sapling,
                    truncation_height,
                    rescan_floor,
                ));
            }
            TreeTruncation::DivergedCheckpoints => {
                return Err(diverged_checkpoints_error(
                    ShieldedPool::Sapling,
                    truncation_height,
                ));
            }
        }
        #[cfg(feature = "orchard")]
        match plan_tree_truncation(
            conn,
            crate::ORCHARD_TABLES_PREFIX,
            truncation_height,
            rescan_floor,
        )? {
            TreeTruncation::ToCheckpoint => wdb.with_orchard_tree_mut(|tree| {
                let truncated =
                    tree.truncate_to_checkpoint(&truncation_height)
                        .map_err(|error| SqliteClientError::TruncateCommitmentTree {
                            pool: ShieldedPool::Orchard,
                            height: truncation_height,
                            error,
                        })?;
                if truncated {
                    Ok(())
                } else {
                    Err(SqliteClientError::CorruptedData(format!(
                        "the Orchard note commitment tree reported no checkpoint at height \
                         {truncation_height} to truncate to"
                    )))
                }
            })?,
            TreeTruncation::Unaffected => (),
            TreeTruncation::ResetToSubtreeRoots => {
                commitment_tree::truncate_tree_to_subtree_roots::<
                    ::orchard::tree::MerkleHashOrchard,
                    { ::orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
                    ORCHARD_SHARD_HEIGHT,
                >(conn, crate::ORCHARD_TABLES_PREFIX, truncation_height)
                .map_err(SqliteClientError::from)?
            }
            TreeTruncation::WouldDestroyWitnesses => {
                return Err(witness_destroying_truncation_error(
                    conn,
                    ShieldedPool::Orchard,
                    truncation_height,
                    rescan_floor,
                ));
            }
            TreeTruncation::DivergedCheckpoints => {
                return Err(diverged_checkpoints_error(
                    ShieldedPool::Orchard,
                    truncation_height,
                ));
            }
        }
        #[cfg(feature = "orchard")]
        match plan_tree_truncation(
            conn,
            crate::IRONWOOD_TABLES_PREFIX,
            truncation_height,
            rescan_floor,
        )? {
            TreeTruncation::ToCheckpoint => {
                wdb.with_ironwood_tree_mut(|tree| {
                    let truncated =
                        tree.truncate_to_checkpoint(&truncation_height)
                            .map_err(|error| SqliteClientError::TruncateCommitmentTree {
                                pool: ShieldedPool::Ironwood,
                                height: truncation_height,
                                error,
                            })?;
                    if truncated {
                        Ok(())
                    } else {
                        Err(SqliteClientError::CorruptedData(format!(
                            "the Ironwood note commitment tree reported no checkpoint at \
                             height {truncation_height} to truncate to"
                        )))
                    }
                })?;
            }
            TreeTruncation::Unaffected => (),
            TreeTruncation::ResetToSubtreeRoots => {
                commitment_tree::truncate_tree_to_subtree_roots::<
                    ::orchard::tree::MerkleHashOrchard,
                    { ::orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
                    IRONWOOD_SHARD_HEIGHT,
                >(conn, crate::IRONWOOD_TABLES_PREFIX, truncation_height)
                .map_err(SqliteClientError::from)?
            }
            TreeTruncation::WouldDestroyWitnesses => {
                return Err(witness_destroying_truncation_error(
                    conn,
                    ShieldedPool::Ironwood,
                    truncation_height,
                    rescan_floor,
                ));
            }
            TreeTruncation::DivergedCheckpoints => {
                return Err(diverged_checkpoints_error(
                    ShieldedPool::Ironwood,
                    truncation_height,
                ));
            }
        }

        // Do not delete sent notes; this can contain data that is not recoverable
        // from the chain. Wallets must continue to operate correctly in the
        // presence of stale sent notes that link to unmined transactions.
        // Also, do not delete received notes; they may contain memo data that is
        // not recoverable; balance APIs must ensure that un-mined received notes
        // do not count towards spendability or transaction balalnce.

        // Now that they aren't depended on, delete un-mined blocks.
        conn.execute(
            "DELETE FROM blocks WHERE height > ?",
            [u32::from(truncation_height)],
        )?;

        // Delete from the nullifier map any entries with a locator referencing a block
        // height greater than the truncation height.
        conn.execute(
            "DELETE FROM tx_locator_map
            WHERE block_height > :block_height",
            named_params![":block_height": u32::from(truncation_height)],
        )?;
    }

    // Roll every stored pool migration back with the wallet. A migration's marks and mined heights
    // are chain-derived exactly as the wallet's own scanned state is, and must not be able to
    // outlive it: an unsatisfiability mark resting on a rolled-back observation would strand live
    // value behind evidence that no longer exists, and a transaction still recorded mined above the
    // truncation would keep its dependents unblocked. The truncation is the only moment at which
    // either is noticeable, so it is driven here rather than left to the consumer to remember, and
    // it runs in the same transaction, at the height actually ACHIEVED — which a caller that asked
    // for a lower one never sees.
    crate::pool_migration::truncate_to_height(conn, truncation_height)?;

    // A note's settled height asserts that every block after the note's block, through that
    // height, has been scanned. Blocks above the truncation height are discarded, so a settled
    // height above it no longer holds. Clear it. `mark_stabilized_notes` sets it again once the
    // wallet has rescanned the note's witness region.
    {
        let clear_stale_settled_heights = |table_prefix: &str| {
            conn.execute(
                &format!(
                    "UPDATE {table_prefix}_received_notes
                     SET witness_settled_height = NULL
                     WHERE witness_settled_height > :truncation_height"
                ),
                named_params![":truncation_height": u32::from(truncation_height)],
            )
        };
        // The tables of every pool exist whatever features are enabled, so clear all of them.
        clear_stale_settled_heights(crate::SAPLING_TABLES_PREFIX)?;
        clear_stale_settled_heights(crate::ORCHARD_TABLES_PREFIX)?;
        clear_stale_settled_heights(crate::IRONWOOD_TABLES_PREFIX)?;
    }

    // After truncation the chain-tip pruning window may contain ranges whose priority is
    // no longer `Scanned`. Give the window `Anchor` priority so that re-establishing
    // a usable anchor takes precedence over normal forward sync. If the window is fully
    // `Scanned` already (e.g. the truncation didn't actually mutate any blocks), the
    // dominance rule preserves those ranges and this is effectively a no-op.
    scanning::mark_anchor_priority_window(conn)?;

    Ok(truncation_height)
}

/// Truncates the wallet database to a precise block height using note commitment tree frontiers
/// from the provided `ChainState`.
///
/// This function enables precise truncation even when the target height's checkpoint has been
/// pruned from the note commitment tree. It works in two cases:
///
/// - If a checkpoint exists at the target height, this behaves identically to
///   [`truncate_to_height`].
/// - If the target height is below the oldest available checkpoint, it first truncates to the
///   oldest checkpoint to ensure that the a checkpoint added at the provided frontier position does
///   not get immediately pruned, then inserts the provided frontier as a new checkpoint at the
///   target height, and finally truncates to that new checkpoint.
///
/// # Errors
///
/// - [`SqliteClientError::TruncateCommitmentTree`] if inserting the chain-state frontier as a
///   checkpoint, or truncating one of the wallet's Sapling or Orchard note commitment trees to a
///   checkpoint, fails. The error payload identifies the affected shielded pool and the target
///   height. Unlike [`truncate_to_height`], a missing checkpoint at the target height is not an
///   error here: it is recovered from by inserting the provided frontier as a new checkpoint.
/// - [`SqliteClientError::DbError`] if an underlying SQLite operation fails.
pub(crate) fn truncate_to_chain_state<P: consensus::Parameters, CL, R>(
    wdb: &mut WalletDb<SqlTransaction<'_>, P, CL, R>,
    chain_state: ChainState,
) -> Result<(), SqliteClientError> {
    let target_height = chain_state.block_height();

    // Only truncate trees when the maximum scanned height is greater than the target height. When
    // the target height is at or above the max scanned height, we skip frontier insertion (it is
    // unnecessary at the max scanned height, and could introduce a subtree root discontinuity
    // above it; the frontier will be added naturally during scanning). We will however still need
    // to truncate the scan queue so that ranges above the target are removed.
    let truncate_trees = block_max_scanned(wdb.conn.0, &wdb.params)?
        .is_some_and(|meta| meta.block_height() > target_height);

    if truncate_trees {
        // Try the simple case first: if a checkpoint exists at or below the target height,
        // truncate_to_height will succeed directly.
        match select_truncation_height(wdb.conn.0, target_height) {
            Ok(h) => {
                if h == target_height {
                    // There is a checkpoint for the requested height, we can just truncate to
                    // it and return.
                    return truncate_to_height_internal(
                        wdb.conn.0,
                        &wdb.params,
                        #[cfg(feature = "transparent-inputs")]
                        &wdb.gap_limits,
                        h,
                        h,
                    )
                    .map(|_| ());
                } else {
                    // The returned height corresponds to a checkpoint that is below the
                    // requested height. Inserting a checkpoint at a height *greater* than this
                    // returned height may cause an older checkpoint to be deleted, but that's
                    // fine, so we just fall through here.
                }
            }
            Err(SqliteClientError::RequestedRewindInvalid {
                safe_rewind_height, ..
            }) => {
                if let Some(min_checkpoint_height) = safe_rewind_height {
                    // The safe rewind height is at a position greater than the requested
                    // height, so we truncate wallet data and tree state to the earliest shared
                    // checkpoint. This removes blocks and transaction data above that height.
                    // Given that we always add checkpoints in pairs, if there are at least two
                    // checkpoints in any table then the minimum between them will result in
                    // checkpoints having been removed, and so there will be space for the
                    // checkpoint that is about to be inserted.
                    truncate_to_height_internal(
                        wdb.conn.0,
                        &wdb.params,
                        #[cfg(feature = "transparent-inputs")]
                        &wdb.gap_limits,
                        min_checkpoint_height,
                        min_checkpoint_height,
                    )?;
                } else {
                    // There are no checkpoints in either table; just continue.
                }
            }
            Err(e) => {
                return Err(e);
            }
        };

        // Insert the frontier from the chain state, creating a checkpoint at the target
        // height.
        wdb.with_sapling_tree_mut(|tree| {
            tree.insert_frontier(
                chain_state.final_sapling_tree().clone(),
                Retention::Checkpoint {
                    id: target_height,
                    marking: Marking::None,
                },
            )
            .map_err(|error| SqliteClientError::TruncateCommitmentTree {
                pool: ShieldedPool::Sapling,
                height: target_height,
                error,
            })?;
            Ok::<_, SqliteClientError>(())
        })?;

        #[cfg(feature = "orchard")]
        wdb.with_orchard_tree_mut(|tree| {
            tree.insert_frontier(
                chain_state.final_orchard_tree().clone(),
                Retention::Checkpoint {
                    id: target_height,
                    marking: Marking::None,
                },
            )
            .map_err(|error| SqliteClientError::TruncateCommitmentTree {
                pool: ShieldedPool::Orchard,
                height: target_height,
                error,
            })?;
            Ok::<_, SqliteClientError>(())
        })?;
        #[cfg(feature = "orchard")]
        wdb.with_ironwood_tree_mut(|tree| {
            tree.insert_frontier(
                chain_state.final_ironwood_tree().clone(),
                Retention::Checkpoint {
                    id: target_height,
                    marking: Marking::None,
                },
            )
            .map_err(|error| SqliteClientError::TruncateCommitmentTree {
                pool: ShieldedPool::Ironwood,
                height: target_height,
                error,
            })?;
            Ok::<_, SqliteClientError>(())
        })?;
    }

    // Truncate wallet data to the target height. This always trims the scan queue so that
    // ranges above target_height are removed. When truncate_trees is true, it also truncates
    // blocks and note commitment trees (using the checkpoint created by the frontier insertion
    // above). We use truncate_to_height_internal directly (bypassing select_truncation_height)
    // because the frontier insertion created tree checkpoints at target_height but did not add
    // a blocks table entry, and select_truncation_height requires the height to be present in
    // the blocks table.
    let truncated_height = truncate_to_height_internal(
        wdb.conn.0,
        &wdb.params,
        #[cfg(feature = "transparent-inputs")]
        &wdb.gap_limits,
        target_height,
        target_height,
    )?;

    assert_eq!(truncated_height, target_height);

    Ok(())
}

/// Rewinds the wallet to the specified chain state, preserving wallet data which has been
/// confirmed beyond the pruning depth, and resetting the birthday height of specified accounts
/// to the block following the chain state.
///
/// In contrast to [`truncate_to_chain_state`], which unconditionally removes wallet state above
/// `chain_state.block_height()` (transaction & note data is retained, but commitment trees,
/// blocks, etc. are removed to the truncation height), this rewinds blocks, note commitment
/// trees, transactions, transparent UTXO observations, and nullifier-map entries only as far
/// back as the pruning floor (`chain_tip - (PRUNING_DEPTH - 1)`). Data at or below that height
/// is preserved. Because `PRUNING_DEPTH` is a property of chain depth, the floor is derived
/// from the wallet's view of the chain tip rather than from `MAX(blocks.height)`.
///
/// The floor is clamped to an actual shard-tree checkpoint at or above the pruning floor —
/// the deepest such checkpoint retained by *any* pool (via
/// [`commitment_tree::min_checkpoint_id_at_or_above`]) — so that
/// [`truncate_to_height_internal`] has a real checkpoint to truncate to under non-contiguous
/// scan orders. A pool whose own checkpoints do not cover that height is handled by the
/// per-pool [`TreeTruncation`] classification: a tree with no checkpoint above the height is
/// left untouched, a tree whose checkpoints all lie above it is reset to its completed
/// subtree roots (with the requeued rescan re-creating the rest), and a tree whose
/// checkpoints straddle it without one at it is reported as corrupted.
///
/// The scan-queue range above the rewind target is overwritten with a `Historic` rescan range
/// extending up to the wallet's pre-rewind chain tip (computed from `MAX(block_range_end)` of
/// the scan queue prior to mutation). This forces re-scanning of any blocks above the rewind
/// target while preserving the wallet's view of the chain tip; existing scan-queue entries
/// with priority strictly greater than `Historic` (`ChainTip`, `OpenAdjacent`, `FoundNote`,
/// `Verify`) are preserved by the spanning-tree merge.
///
/// The birthday height is reset for an account in `reset_account_birthdays` only when the new
/// birthday (`chain_state.block_height() + 1`) is strictly less than the existing birthday
/// height; the existing birthday is never raised by this method.
///
/// Returns `Err(RewindError::RewindBeyondBirthdays(_))` only when `reset_account_birthdays` is
/// empty *and* every account in the wallet has a birthday greater than
/// `chain_state.block_height() + 1`. Returns `Err(RewindError::DataSource(_))` with a
/// `CorruptedData` payload if `reset_account_birthdays` contains any account UUID that is not
/// present in the wallet; with a `DivergedCheckpoints` payload if a pool's note commitment
/// tree retains checkpoints that straddle the truncation height without one at it (see
/// [`plan_tree_truncation`]); and with a `RequestedRewindInvalid` payload if discarding a pool
/// tree's scanned state would destroy witness data for notes below the rewind target that the
/// requeued rescan would not re-create — a valid wallet state from which the requested rewind
/// simply cannot be executed.
pub(crate) fn rewind_to_chain_state<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    #[cfg(feature = "transparent-inputs")] gap_limits: &GapLimits,
    chain_state: &ChainState,
    reset_account_birthdays: HashSet<AccountUuid>,
) -> Result<(), RewindError<AccountUuid, SqliteClientError>> {
    // Load every account's birthday so we can validate `reset_account_birthdays` against the
    // wallet's accounts and check whether at least one existing birthday is at or below the
    // proposed new birthday floor.
    let account_birthdays: HashMap<AccountUuid, BlockHeight> = {
        let mut stmt = conn
            .prepare("SELECT uuid, birthday_height FROM accounts")
            .map_err(|e| RewindError::DataSource(e.into()))?;

        let rows = stmt
            .query_map([], |row| {
                let uuid: Uuid = row.get(0)?;
                let h: u32 = row.get(1)?;
                Ok((AccountUuid(uuid), BlockHeight::from(h)))
            })
            .map_err(|e| RewindError::DataSource(e.into()))?;

        rows.collect::<Result<HashMap<_, _>, _>>()
            .map_err(|e| RewindError::DataSource(e.into()))?
    };

    let reset_valid = reset_account_birthdays
        .iter()
        .all(|uuid| account_birthdays.contains_key(uuid));

    if !reset_valid {
        return Err(RewindError::DataSource(SqliteClientError::CorruptedData(
            "Account UUIDs provided for birthday reset do not exist in the wallet database."
                .to_string(),
        )));
    }

    let target_height = chain_state.block_height();
    let new_birthday = target_height + 1;
    // An empty `reset_account_birthdays` is the caller's explicit assertion that the
    // requested rewind should not require lowering any account's birthday. Honor that:
    // if the rewind would land below every account's birthday — meaning the caller's
    // assertion is wrong — surface `RewindBeyondBirthdays` so the caller can decide
    // which accounts (if any) to acknowledge for lowering. A non-empty set is the
    // caller's acknowledgement that the listed accounts may be lowered.
    let birthday_reset_required =
        account_birthdays.values().all(|b| b > &new_birthday) && reset_account_birthdays.is_empty();

    if birthday_reset_required {
        return Err(RewindError::RewindBeyondBirthdays(account_birthdays));
    }

    // Capture the chain tip from the scan queue before any mutation; we use it as the upper
    // bound of the rescan range we install above the rewind target.
    let chain_tip = chain_tip_height(conn).map_err(|e| RewindError::DataSource(e.into()))?;

    // The rewind rewrites the scan queue above its target height to `Historic`. Advance each
    // note's settled height through the scanned blocks first. Truncation preserves the note
    // commitment trees at and below the truncation height, so a settled height at or below it
    // stays valid, and the note does not wait for a rescan of blocks the wallet has already
    // scanned. Truncation then clears any settled height above the truncation height.
    scanning::mark_stabilized_notes(conn).map_err(RewindError::DataSource)?;

    // Truncate wallet data above the pruning floor only when the target is below the wallet's
    // max scanned height; if the target is at or above the max scanned height, the wallet has
    // not yet scanned past the rewind point and there is nothing above it to remove.
    if let Some(max_scanned_height) = block_max_scanned(conn, params)
        .map_err(RewindError::DataSource)?
        .map(|m| m.block_height())
        && target_height < max_scanned_height
    {
        // The lowest height in the chain-tip pruning window; truncation must not
        // go below this, because the shardtree retains checkpoints only for the
        // window. `scanning::pruning_floor` returns the highest height *outside*
        // the window (heights strictly greater are inside), so the inclusive
        // lower bound of the window is `pruning_floor + 1`.
        let lowest_window_checkpoint = scanning::pruning_floor(max_scanned_height) + 1;
        let truncation_target = target_height.max(lowest_window_checkpoint);

        // Determine the height to which the note commitment trees can actually be truncated:
        // the deepest checkpoint at or above `truncation_target` retained by any pool. In a
        // fully-scanned wallet every pool retains the same checkpoint heights, so the floors
        // coincide; they diverge only when a pool's tree does not (yet) cover the window,
        // e.g. because a `*_shardtree` migration recently created its tables and the requeued
        // rescan has not caught up. `truncate_to_height_internal` classifies each pool
        // against the chosen height individually (see [`TreeTruncation`]), so a pool whose
        // checkpoints do not include that height is tolerated whenever the truncation leaves
        // its tree in a consistent state.
        let pool_table_prefixes: &[&'static str] = &[
            crate::SAPLING_TABLES_PREFIX,
            #[cfg(feature = "orchard")]
            crate::ORCHARD_TABLES_PREFIX,
            #[cfg(feature = "orchard")]
            crate::IRONWOOD_TABLES_PREFIX,
        ];
        let mut window_floor: Option<BlockHeight> = None;
        for &table_prefix in pool_table_prefixes {
            let pool_floor = commitment_tree::min_checkpoint_id_at_or_above(
                conn,
                table_prefix,
                truncation_target,
            )
            .map_err(ShardTreeError::Storage)
            .map_err(SqliteClientError::from)
            .map_err(RewindError::DataSource)?;
            window_floor = window_floor.into_iter().chain(pool_floor).min();
        }

        let truncation_height = window_floor.unwrap_or(lowest_window_checkpoint);

        // Use `truncate_to_height_internal` to perform full truncation of data within the
        // pruning window. Blocks above `target_height` are re-scanned by the `Historic`
        // range installed below, so `target_height` is the floor below which tree state must
        // be preserved.
        truncate_to_height_internal(
            conn,
            params,
            #[cfg(feature = "transparent-inputs")]
            gap_limits,
            truncation_height,
            target_height,
        )
        .map_err(RewindError::DataSource)?;
    }

    let new_sapling_tree_size: u64 = chain_state.final_sapling_tree().tree_size();
    #[cfg(feature = "orchard")]
    let new_orchard_tree_size = Some(chain_state.final_orchard_tree().tree_size());
    #[cfg(not(feature = "orchard"))]
    let new_orchard_tree_size: Option<u64> = None;
    #[cfg(feature = "orchard")]
    let new_ironwood_tree_size = Some(chain_state.final_ironwood_tree().tree_size());
    #[cfg(not(feature = "orchard"))]
    let new_ironwood_tree_size: Option<u64> = None;

    for uuid in &reset_account_birthdays {
        conn.execute(
            "UPDATE accounts
             SET birthday_height = :new_birthday,
                 birthday_sapling_tree_size = :new_sapling_tree_size,
                 birthday_orchard_tree_size = :new_orchard_tree_size,
                 birthday_ironwood_tree_size = :new_ironwood_tree_size
             WHERE uuid = :uuid AND birthday_height > :new_birthday",
            named_params![
                ":new_birthday": u32::from(new_birthday),
                ":new_sapling_tree_size": new_sapling_tree_size,
                ":new_orchard_tree_size": new_orchard_tree_size,
                ":new_ironwood_tree_size": new_ironwood_tree_size,
                ":uuid": uuid.0,
            ],
        )
        .map_err(|e| RewindError::DataSource(e.into()))?;
    }

    // Overwrite the scan-queue range above the rewind target with a `Historic` rescan range,
    // forcing re-scan of any blocks that previously appeared above the target. This both
    // re-queues the blocks above the truncation floor (which truncate_to_height_internal
    // already trimmed) and overrides any `Scanned`/`Historic` entries in the
    // `(target_height, truncation_height]` window that survived a deep rewind, so the sync
    // loop will re-scan them. With `force_rescans = true` the only entries this preserves are
    // those whose priority would dominate `Historic` even under a forced rescan
    // (`ChainTip`, `OpenAdjacent`, `FoundNote`, `Anchor`, `Verify`); `Ignored` is the lowest
    // priority and cannot overwrite anything. This runs after the birthday update above,
    // because `mark_anchor_priority_window` reads the updated birthday.
    if let Some(chain_tip) = chain_tip
        && target_height < chain_tip
    {
        // PQ history can run ahead of the scanned blocks. Invalidate it even when no
        // scanned blocks were truncated.
        truncate_pq_history_to(conn, target_height).map_err(RewindError::DataSource)?;
        let rescan_range = new_birthday..(chain_tip + 1);
        replace_queue_entries::<SqliteClientError>(
            conn,
            &rescan_range,
            std::iter::once(ScanRange::from_parts(
                rescan_range.clone(),
                ScanPriority::Historic,
            )),
            true,
        )
        .map_err(RewindError::DataSource)?;

        // Give the chain-tip pruning window `Anchor` priority again. The Historic
        // rewrite above downgrades the window's previously-Scanned ranges; the new priority makes
        // the window scan ahead of the rest of the rewritten range.
        scanning::mark_anchor_priority_window(conn).map_err(RewindError::DataSource)?;
    }

    Ok(())
}

/// Invalidates PQ receiver history progress above the retained block height.
pub(crate) fn truncate_pq_history_to(
    conn: &rusqlite::Transaction,
    height: BlockHeight,
) -> Result<(), SqliteClientError> {
    let end = height + 1;
    conn.execute(
        "UPDATE addresses SET pq_history_end = :end WHERE pq_history_end > :end",
        named_params![":end": u32::from(end)],
    )?;
    Ok(())
}

/// Trims the `scan_queue` so that no range extends above `max_height`.
///
/// Deletes any range whose start is above `max_height`, and clamps the upper bound of any
/// remaining range that extends past `max_height`. Used by [`truncate_to_height_internal`] to
/// remove scan-queue entries above the truncation height.
pub(crate) fn trim_scan_queue_to(
    conn: &rusqlite::Transaction,
    max_height: BlockHeight,
) -> Result<(), SqliteClientError> {
    let new_end_height = u32::from(max_height + 1);
    conn.execute(
        "DELETE FROM scan_queue
         WHERE block_range_start >= :new_end_height",
        named_params![":new_end_height": new_end_height],
    )?;
    conn.execute(
        "UPDATE scan_queue
         SET block_range_end = :new_end_height
         WHERE block_range_end > :new_end_height",
        named_params![":new_end_height": new_end_height],
    )?;
    Ok(())
}

/// Returns a vector with the IDs of all accounts known to this wallet, in the order in which the
/// accounts were created.
///
/// Note that this is called from db migration code.
pub(crate) fn get_account_ids(
    conn: &rusqlite::Connection,
) -> Result<Vec<AccountUuid>, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT uuid FROM accounts ORDER BY id")?;
    let mut rows = stmt.query([])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let id = AccountUuid(row.get(0)?);
        result.push(id);
    }
    Ok(result)
}

/// Returns the hash of the block that the database holds at `block_height`, if any.
pub(crate) fn stored_block_hash(
    conn: &rusqlite::Connection,
    block_height: BlockHeight,
) -> Result<Option<BlockHash>, SqliteClientError> {
    conn.query_row(
        "SELECT hash FROM blocks WHERE height = ?",
        [u32::from(block_height)],
        |row| row.get::<_, Vec<u8>>(0),
    )
    .optional()?
    .map(|bytes| {
        BlockHash::try_from_slice(&bytes).ok_or_else(|| {
            SqliteClientError::CorruptedData(format!(
                "Invalid block hash at height {}",
                u32::from(block_height)
            ))
        })
    })
    .transpose()
}

/// Inserts information about a scanned block into the database, replacing any information
/// stored for a block at the same height. The caller checks first that a block stored at
/// `block_height` has the hash `block_hash`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn put_block(
    conn: &rusqlite::Transaction<'_>,
    block_height: BlockHeight,
    block_hash: BlockHash,
    block_time: u32,
    sapling_commitment_tree_size: u32,
    sapling_output_count: u32,
    #[cfg(feature = "orchard")] orchard_commitment_tree_size: u32,
    #[cfg(feature = "orchard")] orchard_action_count: u32,
    #[cfg(feature = "orchard")] ironwood_commitment_tree_size: u32,
    #[cfg(feature = "orchard")] ironwood_action_count: u32,
) -> Result<(), SqliteClientError> {
    let mut stmt_upsert_block = conn.prepare_cached(
        "INSERT INTO blocks (
            height,
            hash,
            time,
            sapling_commitment_tree_size,
            sapling_output_count,
            sapling_tree,
            orchard_commitment_tree_size,
            orchard_action_count,
            ironwood_commitment_tree_size,
            ironwood_action_count
        )
        VALUES (
            :height,
            :hash,
            :block_time,
            :sapling_commitment_tree_size,
            :sapling_output_count,
            x'00',
            :orchard_commitment_tree_size,
            :orchard_action_count,
            :ironwood_commitment_tree_size,
            :ironwood_action_count
        )
        ON CONFLICT (height) DO UPDATE
        SET hash = :hash,
            time = :block_time,
            sapling_commitment_tree_size = :sapling_commitment_tree_size,
            sapling_output_count = :sapling_output_count,
            orchard_commitment_tree_size = :orchard_commitment_tree_size,
            orchard_action_count = :orchard_action_count,
            ironwood_commitment_tree_size = :ironwood_commitment_tree_size,
            ironwood_action_count = :ironwood_action_count",
    )?;

    #[cfg(not(feature = "orchard"))]
    let orchard_commitment_tree_size: Option<u32> = None;
    #[cfg(not(feature = "orchard"))]
    let orchard_action_count: Option<u32> = None;
    #[cfg(not(feature = "orchard"))]
    let ironwood_commitment_tree_size: Option<u32> = None;
    #[cfg(not(feature = "orchard"))]
    let ironwood_action_count: Option<u32> = None;

    stmt_upsert_block.execute(named_params![
        ":height": u32::from(block_height),
        ":hash": &block_hash.0[..],
        ":block_time": block_time,
        ":sapling_commitment_tree_size": sapling_commitment_tree_size,
        ":sapling_output_count": sapling_output_count,
        ":orchard_commitment_tree_size": orchard_commitment_tree_size,
        ":orchard_action_count": orchard_action_count,
        ":ironwood_commitment_tree_size": ironwood_commitment_tree_size,
        ":ironwood_action_count": ironwood_action_count,
    ])?;

    // If we now have a block corresponding to a received transparent output that had not been
    // scanned at the time the UTXO was discovered, update the associated transaction record to
    // refer to that block.
    //
    // NOTE: There's a small data corruption hazard here, in that we're relying exclusively upon
    // the block height to associate the transaction to the block. This is because CompactBlock
    // values only contain CompactTx entries for transactions that contain shielded inputs or
    // outputs, and the GetAddressUtxosReply data does not contain the block hash. As such, it's
    // necessary to ensure that any chain rollback to below the received height causes that height
    // to be set to NULL.
    let mut stmt_update_transaction_block_reference = conn.prepare_cached(
        "UPDATE transactions
         SET block = :height
         WHERE mined_height = :height",
    )?;

    stmt_update_transaction_block_reference
        .execute(named_params![":height": u32::from(block_height),])?;

    Ok(())
}

/// Returns the transactions that spend a transparent output of the transaction `tx_ref`, for
/// which the fee is unknown and the raw transaction data is stored.
pub(crate) fn get_unknown_fee_spenders_of<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    tx_ref: TxRef,
) -> Result<Vec<(TxRef, Transaction)>, SqliteClientError> {
    let mut spending_txs_stmt = conn.prepare(
        "SELECT DISTINCT t.id_tx, t.raw, t.mined_height, t.expiry_height
         FROM transactions t
         -- find transactions that spend transparent outputs of the decrypted tx
         JOIN transparent_received_output_spends ts
            ON ts.transaction_id = t.id_tx
         JOIN transparent_received_outputs tro
            ON tro.id = ts.transparent_received_output_id
         WHERE tro.transaction_id = :transaction_id
         AND t.fee IS NULL
         AND t.raw IS NOT NULL",
    )?;

    let chain_tip = chain_tip_height(conn)?;

    spending_txs_stmt
        .query_and_then(named_params![":transaction_id": tx_ref.0], |row| {
            let spending_tx_ref = row.get(0).map(TxRef)?;
            let tx_bytes: Vec<u8> = row.get(1)?;
            let block: Option<u32> = row.get(2)?;
            let expiry: Option<u32> = row.get(3)?;

            let (_, spending_tx) = parse_tx(
                params,
                &tx_bytes,
                block.map(BlockHeight::from),
                expiry.map(BlockHeight::from),
                chain_tip,
            )?;

            Ok((spending_tx_ref, spending_tx))
        })?
        .collect()
}

pub(crate) fn update_tx_fee(
    conn: &rusqlite::Transaction<'_>,
    tx_ref: TxRef,
    fee: zcash_protocol::value::Zatoshis,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "UPDATE transactions
         SET fee = :fee
         WHERE id_tx = :transaction_id",
        named_params! {
            ":transaction_id": tx_ref.0,
            ":fee": u64::from(fee)
        },
    )?;

    Ok(())
}

pub(crate) fn set_tx_trust(
    conn: &rusqlite::Transaction,
    txid: TxId,
    trusted: bool,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "UPDATE transactions
         SET trust_status = :trust_status
         WHERE txid = :txid",
        named_params! {
           ":txid": &txid.as_ref()[..],
           ":trust_status": trusted
        },
    )?;

    Ok(())
}

/// Inserts information about a mined transaction that was observed to
/// contain a note related to this wallet into the database.
pub(crate) fn put_tx_meta(
    conn: &rusqlite::Connection,
    tx: &WalletTx<AccountUuid>,
    height: BlockHeight,
) -> Result<TxRef, SqliteClientError> {
    // It isn't there, so insert our transaction into the database.
    let mut stmt_upsert_tx_meta = conn.prepare_cached(
        "INSERT INTO transactions (txid, block, mined_height, tx_index, min_observed_height)
        VALUES (:txid, :block, :block, :tx_index, :block)
        ON CONFLICT (txid) DO UPDATE
        SET block = :block,
            mined_height = :block,
            tx_index = :tx_index,
            min_observed_height = MIN(min_observed_height, :block),
            confirmed_unmined_at_height = NULL
        RETURNING id_tx",
    )?;

    let txid_bytes = tx.txid();
    let tx_params = named_params![
        ":txid": &txid_bytes.as_ref()[..],
        ":block": u32::from(height),
        ":tx_index": u16::from(tx.block_index()),
    ];

    stmt_upsert_tx_meta
        .query_row(tx_params, |row| row.get::<_, i64>(0).map(TxRef))
        .map_err(SqliteClientError::from)
}

/// Returns the most likely wallet address that corresponds to the protocol-level receiver of a
/// note or UTXO.
pub(crate) fn select_receiving_address<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    _params: &P,
    account: AccountUuid,
    receiver: &Receiver,
) -> Result<Option<ZcashAddress>, SqliteClientError> {
    match receiver {
        #[cfg(feature = "transparent-inputs")]
        Receiver::Transparent(taddr) => conn
            .query_row(
                "SELECT address
                 FROM addresses
                 WHERE cached_transparent_receiver_address = :taddr",
                named_params! {
                    ":taddr": taddr.encode(_params)
                },
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|addr_str| addr_str.parse::<ZcashAddress>())
            .transpose()
            .map_err(SqliteClientError::from),
        receiver => {
            let mut stmt = conn.prepare_cached(
                "SELECT address
                 FROM addresses
                 JOIN accounts ON accounts.id = addresses.account_id
                 WHERE accounts.uuid = :account_uuid
                 AND key_scope = :key_scope",
            )?;

            let mut result = stmt.query(named_params! {
                ":account_uuid": account.0,
                ":key_scope": KeyScope::EXTERNAL.encode(),
            })?;
            while let Some(row) = result.next()? {
                let addr_str = row.get::<_, String>(0)?;
                let decoded = addr_str.parse::<ZcashAddress>()?;
                if receiver.corresponds(&decoded) {
                    return Ok(Some(decoded));
                }
            }

            Ok(None)
        }
    }
}

/// Inserts full transaction data into the database.
pub(crate) fn put_tx_data(
    conn: &rusqlite::Connection,
    tx: &Transaction,
    fee: Option<Zatoshis>,
    created_at: Option<time::OffsetDateTime>,
    target_height: Option<TargetHeight>,
    observed_height: BlockHeight,
) -> Result<TxRef, SqliteClientError> {
    let mut stmt_upsert_tx_data = conn.prepare_cached(
        "INSERT INTO transactions (txid, tx_index, created, expiry_height, raw, fee, target_height, min_observed_height)
        VALUES (:txid, :tx_index, :created_at, :expiry_height, :raw, :fee, :target_height, :observed_height)
        ON CONFLICT (txid) DO UPDATE
        SET expiry_height = :expiry_height,
            raw = :raw,
            fee = IFNULL(:fee, fee),
            tx_index = IFNULL(tx_index, :tx_index),
            min_observed_height = MIN(
                min_observed_height,
                :observed_height
            )
        RETURNING id_tx",
    )?;

    let txid = tx.txid();
    let mut raw_tx = vec![];
    tx.write(&mut raw_tx)?;

    let tx_index = is_coinbase(tx).then_some(0i64);

    let tx_params = named_params![
        ":txid": &txid.as_ref()[..],
        ":tx_index": tx_index,
        ":created_at": created_at,
        ":expiry_height": u32::from(tx.expiry_height()),
        ":raw": raw_tx,
        ":fee": fee.map(u64::from),
        ":target_height": target_height.map(u32::from),
        ":observed_height": u32::from(observed_height)
    ];

    stmt_upsert_tx_data
        .query_row(tx_params, |row| row.get::<_, i64>(0).map(TxRef))
        .map_err(SqliteClientError::from)
}

/// Records how a transaction classifies against ZIP 318.
///
/// The column defaults to the code for "not classified", so a row this was never called for
/// reports as unclassified rather than as a decision that the transaction is not a migration
/// transaction. Rows written before this column existed keep that default, and need the
/// transaction rescanned before they can be labelled.
///
/// `tx_ref` must name an existing row. An `UPDATE` matching nothing is not a SQLite error, so
/// without the row-count check below this would report success having written nothing, and the
/// transaction would afterwards read as never classified — indistinguishable from one that was
/// never a candidate, which is the distinction the "not classified" code exists to preserve.
pub(crate) fn put_zip318_classification(
    conn: &rusqlite::Connection,
    tx_ref: TxRef,
    classification: zcash_protocol::zip318::Zip318Classification,
) -> Result<(), SqliteClientError> {
    let rows_affected = conn.execute(
        "UPDATE transactions SET zip318_kind = :zip318_kind WHERE id_tx = :id_tx",
        named_params![
            ":zip318_kind": classification.to_code(),
            ":id_tx": tx_ref.0,
        ],
    )?;
    if rows_affected != 1 {
        return Err(SqliteClientError::CorruptedData(format!(
            "ZIP 318 classification names transaction {}, which does not exist",
            tx_ref.0,
        )));
    }

    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxQueryType {
    Status,
    Enhancement,
}

impl TxQueryType {
    pub(crate) fn code(&self) -> i64 {
        match self {
            TxQueryType::Status => 0,
            TxQueryType::Enhancement => 1,
        }
    }

    pub(crate) fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(TxQueryType::Status),
            1 => Some(TxQueryType::Enhancement),
            _ => None,
        }
    }
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn queue_transparent_input_retrieval<AccountId>(
    conn: &rusqlite::Transaction<'_>,
    tx_ref: TxRef,
    d_tx: &DecryptedTransaction<Transaction, AccountId>,
) -> Result<(), SqliteClientError> {
    if let Some(b) = d_tx.tx().transparent_bundle()
        && !is_coinbase(d_tx.tx())
    {
        // queue the transparent inputs for enhancement
        queue_tx_retrieval(
            conn,
            b.prevouts()
                .map(|prevout| TxId::from_bytes(*prevout.hash())),
            Some(tx_ref),
        )?;
    }

    Ok(())
}

pub(crate) fn queue_tx_retrieval(
    conn: &rusqlite::Transaction<'_>,
    txids: impl Iterator<Item = TxId>,
    dependent_tx_ref: Option<TxRef>,
) -> Result<(), SqliteClientError> {
    // This operation represents enhancement intent only. If complete transaction data is already
    // present, no request is needed. In particular, the presence of raw data must not implicitly
    // turn an enhancement request into a status request.
    let mut stmt_insert_tx = conn.prepare_cached(
        "INSERT INTO tx_retrieval_queue (txid, query_type, dependent_transaction_id)
         SELECT
            :txid,
            :enhancement_type,
            :dependent_transaction_id
         WHERE NOT EXISTS (
            SELECT 1 FROM transactions WHERE txid = :txid AND raw IS NOT NULL
         )
        ON CONFLICT (txid, query_type) DO UPDATE
        SET dependent_transaction_id =
            IFNULL(:dependent_transaction_id, dependent_transaction_id)",
    )?;

    for txid in txids {
        stmt_insert_tx.execute(named_params! {
            ":txid": txid.as_ref(),
            ":enhancement_type": TxQueryType::Enhancement.code(),
            ":dependent_transaction_id": dependent_tx_ref.map(|r| r.0),
        })?;
    }

    Ok(())
}

/// Records that the wallet must query by txid in order to learn the mined status of a
/// transaction. The entry is durable across mined states so that it can become active again
/// following a chain rewind.
pub(crate) fn queue_tx_status(
    conn: &rusqlite::Transaction<'_>,
    txid: TxId,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "INSERT INTO tx_retrieval_queue (txid, query_type)
         VALUES (:txid, :status_type)
         ON CONFLICT (txid, query_type) DO NOTHING",
        named_params![
            ":txid": txid.as_ref(),
            ":status_type": TxQueryType::Status.code(),
        ],
    )?;

    Ok(())
}

/// Returns the vector of [`TransactionDataRequest`]s that represents the information needed by the
/// wallet backend in order to be able to present a complete view of wallet history and memo data.
pub(crate) fn transaction_data_requests<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
) -> Result<Vec<TransactionDataRequest>, SqliteClientError> {
    let mut tx_retrieval_stmt = conn.prepare_cached(&format!(
        "SELECT q.txid, q.query_type
         FROM tx_retrieval_queue q
         LEFT JOIN transactions t ON t.txid = q.txid
         WHERE q.query_type = :enhancement_type
         OR (
            q.query_type = :status_type
            AND t.mined_height IS NULL
            AND (
                t.confirmed_unmined_at_height IS NULL
                OR t.expiry_height = 0
                OR (
                    t.expiry_height > 0
                    AND t.confirmed_unmined_at_height < t.expiry_height
                )
                OR (
                    t.expiry_height IS NULL
                    AND t.confirmed_unmined_at_height
                        < t.min_observed_height + :pruning_depth + {}
                )
            )
         )",
        default_tx_expiry_delta_sql(params, "t.min_observed_height")
    ))?;

    let result = tx_retrieval_stmt
        .query_and_then(
            named_params![
                ":status_type": TxQueryType::Status.code(),
                ":enhancement_type": TxQueryType::Enhancement.code(),
                ":pruning_depth": PRUNING_DEPTH
            ],
            |row| {
                let txid = row.get(0).map(TxId::from_bytes)?;
                let query_type = row.get(1).map(TxQueryType::from_code)?.ok_or_else(|| {
                    SqliteClientError::CorruptedData(
                        "Unrecognized transaction data request type.".to_owned(),
                    )
                })?;

                Ok::<TransactionDataRequest, SqliteClientError>(match query_type {
                    TxQueryType::Status => TransactionDataRequest::GetStatus(txid),
                    TxQueryType::Enhancement => TransactionDataRequest::Enhancement(txid),
                })
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(result)
}

pub(crate) fn delete_retrieval_queue_entries(
    conn: &rusqlite::Transaction<'_>,
    txid: TxId,
) -> Result<(), SqliteClientError> {
    delete_retrieval_queue_entry(conn, txid, TxQueryType::Enhancement)
}

fn delete_retrieval_queue_entry(
    conn: &rusqlite::Transaction<'_>,
    txid: TxId,
    query_type: TxQueryType,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "DELETE FROM tx_retrieval_queue
         WHERE txid = :txid
         AND query_type = :query_type",
        named_params![
            ":txid": txid.as_ref(),
            ":query_type": query_type.code(),
        ],
    )?;

    Ok(())
}

// A utility function for creation of parameters for use in `put_sent_output`
fn recipient_params<P: consensus::Parameters>(
    conn: &Connection,
    _params: &P,
    from: AccountUuid,
    to: &Recipient<AccountUuid>,
) -> Result<(AccountRef, Option<String>, Option<AccountRef>, PoolType), SqliteClientError> {
    let from_account_id = get_account_ref(conn, from)?;
    match to {
        Recipient::External {
            recipient_address,
            output_pool,
            ..
        } => Ok((
            from_account_id,
            Some(recipient_address.encode()),
            None,
            *output_pool,
        )),
        #[cfg(feature = "transparent-inputs")]
        Recipient::EphemeralTransparent {
            receiving_account,
            ephemeral_address,
            ..
        } => {
            let to_account = get_account_ref(conn, *receiving_account)?;
            Ok((
                from_account_id,
                Some(ephemeral_address.encode(_params)),
                Some(to_account),
                PoolType::LEGACY_TRANSPARENT,
            ))
        }
        #[cfg(feature = "transparent-inputs")]
        Recipient::InternalTransparent {
            receiving_account,
            recipient_address,
        } => {
            let to_account = get_account_ref(conn, *receiving_account)?;
            Ok((
                from_account_id,
                Some(recipient_address.encode(_params)),
                Some(to_account),
                PoolType::LEGACY_TRANSPARENT,
            ))
        }
        #[cfg(feature = "transparent-inputs")]
        Recipient::InternalPq {
            receiving_account,
            receiver,
        } => {
            let to_account = get_account_ref(conn, *receiving_account)?;
            let address = Address::from(TransparentReceiver::from(*receiver)).encode(_params);
            Ok((
                from_account_id,
                Some(address),
                Some(to_account),
                PoolType::ZIP273_TRANSPARENT,
            ))
        }
        Recipient::InternalShielded {
            receiving_account,
            external_address,
            note,
        } => {
            let to_account = get_account_ref(conn, *receiving_account)?;
            Ok((
                from_account_id,
                external_address.as_ref().map(|a| a.encode()),
                Some(to_account),
                PoolType::Shielded(note.pool()),
            ))
        }
    }
}

fn flag_previously_received_change(
    conn: &rusqlite::Transaction,
    tx_ref: TxRef,
) -> Result<(), SqliteClientError> {
    let flag_received_change = |protocol| {
        let TableConstants { table_prefix, .. } = table_constants::<SqliteClientError>(protocol)?;
        conn.execute(
            &format!(
                "UPDATE {table_prefix}_received_notes
                 SET is_change = 1
                 FROM sent_notes sn
                 WHERE sn.transaction_id = {table_prefix}_received_notes.transaction_id
                 AND sn.transaction_id = :transaction_id
                 AND sn.from_account_id = {table_prefix}_received_notes.account_id
                 AND {table_prefix}_received_notes.recipient_key_scope = :internal_scope"
            ),
            named_params! {
                ":transaction_id": tx_ref.0,
                ":internal_scope": KeyScope::INTERNAL.encode()
            },
        )
        .map_err(SqliteClientError::from)
    };

    // Every pool with a `{prefix}_received_notes` table must appear here. Omitting one is not
    // merely a missed opportunity to set the flag at this call: `is_change` is only ever
    // raised, never lowered, and nothing revisits the row afterwards, so for any note whose
    // spends were not linkable to the wallet at the time it was scanned the omission is
    // permanent.
    flag_received_change(ShieldedPool::Sapling)?;
    #[cfg(feature = "orchard")]
    flag_received_change(ShieldedPool::Orchard)?;
    #[cfg(feature = "orchard")]
    flag_received_change(ShieldedPool::Ironwood)?;

    Ok(())
}

/// Records information about a transaction output that your wallet created.
///
/// Upserting, via [`put_sent_output`]: re-storing a transaction the wallet already recorded —
/// a flow that obtains a transaction's bytes, dies before submitting them, and is handed the
/// same transaction again — overwrites that output's row instead of failing on it.
pub(crate) fn insert_sent_output<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    tx_ref: TxRef,
    from_account_uuid: AccountUuid,
    output: &SentTransactionOutput<AccountUuid>,
) -> Result<(), SqliteClientError> {
    put_sent_output(
        conn,
        params,
        from_account_uuid,
        tx_ref,
        output.output_index(),
        output.recipient(),
        output.value(),
        output.memo(),
    )
}

/// Records information about a transaction output that your wallet created, from the constituent
/// properties of that output.
///
/// - If `recipient` is a Unified address, `output_index` is an index into the outputs of the
///   transaction within the bundle associated with the recipient's output pool.
/// - If `recipient` is a Sapling address, `output_index` is an index into the Sapling outputs of
///   the transaction.
/// - If `recipient` is a transparent address, `output_index` is an index into the transparent
///   outputs of the transaction.
/// - If the output pays a post-quantum P2SH receiver, `output_index` is its index in the
///   transaction's transparent outpoint numbering, which counts the legacy transparent outputs
///   first and then the post-quantum outputs.
/// - If `recipient` is an internal account, `output_index` is an index into the outputs of
///   the transaction in the transaction bundle corresponding to the recipient pool.
#[allow(clippy::too_many_arguments)]
pub(crate) fn put_sent_output<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    from_account_uuid: AccountUuid,
    tx_ref: TxRef,
    output_index: usize,
    recipient: &Recipient<AccountUuid>,
    value: Zatoshis,
    memo: Option<&MemoBytes>,
) -> Result<(), SqliteClientError> {
    let mut stmt_upsert_sent_output = conn.prepare_cached(
        "INSERT INTO sent_notes (
            transaction_id, output_pool, output_index, from_account_id,
            to_address, to_account_id, value, memo)
        VALUES (
            :transaction_id, :output_pool, :output_index, :from_account_id,
            :to_address, :to_account_id, :value, :memo)
        ON CONFLICT (transaction_id, output_pool, output_index) DO UPDATE
        SET from_account_id = :from_account_id,
            to_address = IFNULL(to_address, :to_address),
            to_account_id = IFNULL(to_account_id, :to_account_id),
            value = :value,
            memo = IFNULL(:memo, memo)",
    )?;

    let (from_account_id, to_address, to_account_id, pool_type) =
        recipient_params(conn, params, from_account_uuid, recipient)?;
    let sql_args = named_params![
        ":transaction_id": tx_ref.0,
        ":output_pool": &pool_code(pool_type),
        ":output_index": &i64::try_from(output_index).unwrap(),
        ":from_account_id": from_account_id.0,
        ":to_address": &to_address,
        ":to_account_id": &to_account_id.map(|a| a.0),
        ":value": &i64::from(ZatBalance::from(value)),
        ":memo": memo_repr(memo)
    ];

    stmt_upsert_sent_output.execute(sql_args)?;
    flag_previously_received_change(conn, tx_ref)?;

    Ok(())
}

/// Records the transaction locator `(block_height, tx_index)` for `txid`, so that a spend map
/// keyed by locator can reference the transaction without a `transactions` row.
///
/// Returns an error if the locator conflicts with one already recorded. This indicates either
/// corrupted data, or that a reorg has occurred and the caller needs to repair the wallet state
/// with [`truncate_to_height`].
fn ensure_tx_locator(
    conn: &rusqlite::Transaction<'_>,
    block_height: BlockHeight,
    tx_index: TxIndex,
    txid: TxId,
) -> Result<(), SqliteClientError> {
    let mut stmt_select_tx_locators = conn.prepare_cached(
        "SELECT block_height, tx_index, txid
        FROM tx_locator_map
        WHERE (block_height = :block_height AND tx_index = :tx_index) OR txid = :txid",
    )?;
    let mut stmt_insert_tx_locator = conn.prepare_cached(
        "INSERT INTO tx_locator_map
        (block_height, tx_index, txid)
        VALUES (:block_height, :tx_index, :txid)",
    )?;

    let tx_args = named_params![
        ":block_height": u32::from(block_height),
        ":tx_index": u16::from(tx_index),
        ":txid": txid.as_ref(),
    ];

    // We cannot use an upsert here, because the spend maps use the tx locator as their
    // foreign key instead of `txid` for database size efficiency. If an insert into
    // `tx_locator_map` were to conflict, we would need the resulting update to cascade into
    // those maps as either:
    // - an update (if a transaction moved within a block), or
    // - a deletion (if the locator now points to a different transaction).
    //
    // `ON UPDATE` has `CASCADE` to always update, but has no deletion option. So we
    // instead set `ON UPDATE RESTRICT` on the foreign key relation, and require the
    // caller to manually rewind the database in this situation.
    let locator = stmt_select_tx_locators
        .query_map(tx_args, |row| {
            Ok((
                BlockHeight::from_u32(row.get(0)?),
                TxIndex::from(row.get::<_, u16>(1)?),
                TxId::from_bytes(row.get(2)?),
            ))
        })?
        .try_fold(None, |acc, row| -> Result<_, SqliteClientError> {
            match (acc, row?) {
                (None, rhs) => Ok(Some(Some(rhs))),
                // If there was more than one row, then due to the uniqueness
                // constraints on the `tx_locator_map` table, all of the rows conflict
                // with the locator being inserted.
                (Some(_), _) => Ok(Some(None)),
            }
        })?;

    match locator {
        // If the locator in the table matches the one being inserted, do nothing.
        Some(Some(loc)) if loc == (block_height, tx_index, txid) => Ok(()),
        // If the locator being inserted would conflict, report it.
        Some(_) => Err(SqliteClientError::DbError(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
            Some(
                "UNIQUE constraint failed: tx_locator_map.block_height, tx_locator_map.tx_index"
                    .into(),
            ),
        ))),
        // If the locator doesn't exist, insert it.
        None => stmt_insert_tx_locator
            .execute(tx_args)
            .map(|_| ())
            .map_err(SqliteClientError::from),
    }
}

/// Inserts the given entries into the nullifier map.
///
/// Returns an error if the new entries conflict with existing ones. This indicates either
/// corrupted data, or that a reorg has occurred and the caller needs to repair the wallet
/// state with [`truncate_to_height`].
pub(crate) fn insert_nullifier_map<N: AsRef<[u8]>>(
    conn: &rusqlite::Transaction<'_>,
    block_height: BlockHeight,
    spend_pool: ShieldedPool,
    new_entries: &[(TxIndex, TxId, Vec<N>)],
) -> Result<(), SqliteClientError> {
    let mut stmt_insert_nullifier_mapping = conn.prepare_cached(
        "INSERT INTO nullifier_map
        (spend_pool, nf, block_height, tx_index)
        VALUES (:spend_pool, :nf, :block_height, :tx_index)
        ON CONFLICT (spend_pool, nf) DO UPDATE
        SET block_height = :block_height,
            tx_index = :tx_index",
    )?;

    for (tx_index, txid, nullifiers) in new_entries {
        ensure_tx_locator(conn, block_height, *tx_index, *txid)?;

        for nf in nullifiers {
            // Here it is okay to use an upsert, because per above we've confirmed that
            // the locator points to the same transaction.
            let nf_args = named_params![
                ":spend_pool": pool_code(PoolType::Shielded(spend_pool)),
                ":nf": nf.as_ref(),
                ":block_height": u32::from(block_height),
                ":tx_index": u16::from(*tx_index),
            ];
            stmt_insert_nullifier_mapping.execute(nf_args)?;
        }
    }

    Ok(())
}

/// Inserts the given entries into the transparent spend locator map.
///
/// Each entry records that the transaction at the given locator spends the listed outpoints, so
/// that the spend can be recognized if the wallet later discovers that it holds one of the
/// outputs. This is the transparent counterpart of [`insert_nullifier_map`].
///
/// Returns an error if the new entries conflict with existing ones. This indicates either
/// corrupted data, or that a reorg has occurred and the caller needs to repair the wallet
/// state with [`truncate_to_height`].
#[cfg(feature = "transparent-inputs")]
pub(crate) fn insert_transparent_spend_locator_map(
    conn: &rusqlite::Transaction<'_>,
    block_height: BlockHeight,
    new_entries: &[(TxIndex, TxId, Vec<OutPoint>)],
) -> Result<(), SqliteClientError> {
    let mut stmt_insert_spend_mapping = conn.prepare_cached(
        "INSERT INTO transparent_spend_locator_map
        (prevout_txid, prevout_output_index, block_height, tx_index)
        VALUES (:prevout_txid, :prevout_output_index, :block_height, :tx_index)
        ON CONFLICT (prevout_txid, prevout_output_index) DO UPDATE
        SET block_height = :block_height,
            tx_index = :tx_index",
    )?;

    for (tx_index, txid, prevouts) in new_entries {
        if prevouts.is_empty() {
            continue;
        }

        ensure_tx_locator(conn, block_height, *tx_index, *txid)?;

        for prevout in prevouts {
            // As in `insert_nullifier_map`, an upsert is safe here because the locator has been
            // confirmed to point at the same transaction.
            stmt_insert_spend_mapping.execute(named_params![
                ":prevout_txid": prevout.hash(),
                ":prevout_output_index": prevout.n(),
                ":block_height": u32::from(block_height),
                ":tx_index": u16::from(*tx_index),
            ])?;
        }
    }

    Ok(())
}

/// Returns the row of the `transactions` table corresponding to the transaction that spends the
/// given outpoint, if one was observed while scanning before the wallet knew it held the output.
///
/// This is the transparent counterpart of [`find_or_create_spending_tx_for_nullifier`]. As
/// there, the `transactions` row is created lazily: the spending transaction is recorded in
/// the map by locator alone, and only becomes a transaction the wallet stores once one of its
/// inputs is found to spend a wallet output.
#[cfg(feature = "transparent-inputs")]
pub(crate) fn find_or_create_spending_tx_for_outpoint(
    conn: &rusqlite::Transaction<'_>,
    outpoint: &OutPoint,
) -> Result<Option<TxRef>, SqliteClientError> {
    let locator = conn
        .query_row(
            "SELECT block_height, tx_index, txid
            FROM transparent_spend_locator_map
            LEFT JOIN tx_locator_map USING (block_height, tx_index)
            WHERE prevout_txid = :prevout_txid
            AND prevout_output_index = :prevout_output_index",
            named_params![
                ":prevout_txid": outpoint.hash(),
                ":prevout_output_index": outpoint.n(),
            ],
            |row| {
                Ok((
                    BlockHeight::from_u32(row.get(0)?),
                    TxIndex::from(row.get::<_, u16>(1)?),
                    TxId::from_bytes(row.get(2)?),
                ))
            },
        )
        .optional()?;

    let Some((height, index, txid)) = locator else {
        return Ok(None);
    };

    put_tx_meta(
        conn,
        &WalletTx::new(
            txid,
            index,
            vec![],
            vec![],
            #[cfg(feature = "transparent-inputs")]
            vec![],
            vec![],
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
        ),
        height,
    )
    .map(Some)
}

/// Returns the row of the `transactions` table corresponding to the transaction in which
/// this nullifier is revealed, if any, creating the row if the transaction is so far known
/// only by its locator.
pub(crate) fn find_or_create_spending_tx_for_nullifier<N: AsRef<[u8]>>(
    conn: &rusqlite::Transaction<'_>,
    spend_pool: ShieldedPool,
    nf: &N,
) -> Result<Option<TxRef>, SqliteClientError> {
    let mut stmt_select_locator = conn.prepare_cached(
        "SELECT block_height, tx_index, txid
        FROM nullifier_map
        LEFT JOIN tx_locator_map USING (block_height, tx_index)
        WHERE spend_pool = :spend_pool AND nf = :nf",
    )?;

    let sql_args = named_params![
        ":spend_pool": pool_code(PoolType::Shielded(spend_pool)),
        ":nf": nf.as_ref(),
    ];

    // Find the locator corresponding to this nullifier, if any.
    let locator = stmt_select_locator
        .query_row(sql_args, |row| {
            Ok((
                BlockHeight::from_u32(row.get(0)?),
                TxIndex::from(row.get::<_, u16>(1)?),
                TxId::from_bytes(row.get(2)?),
            ))
        })
        .optional()?;
    let (height, index, txid) = match locator {
        Some(res) => res,
        None => return Ok(None),
    };

    // Find or create a corresponding row in the `transactions` table. Usually a row will
    // have been created during the same scan that the locator was added to the nullifier
    // map, but it would not happen if the transaction in question spent the note with no
    // change or explicit in-wallet recipient.
    put_tx_meta(
        conn,
        &WalletTx::new(
            txid,
            index,
            vec![],
            vec![],
            #[cfg(feature = "transparent-inputs")]
            vec![],
            vec![],
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
        ),
        height,
    )
    .map(Some)
}

/// Deletes from the nullifier and transparent spend maps any entries with a locator
/// referencing a block height lower than the pruning height.
///
/// Both maps key their entries by a `tx_locator_map` row, so deleting the locators removes
/// the entries of both by cascade.
pub(crate) fn prune_spend_maps(
    conn: &rusqlite::Transaction<'_>,
    block_height: BlockHeight,
) -> Result<(), SqliteClientError> {
    let mut stmt_delete_locators = conn.prepare_cached(
        "DELETE FROM tx_locator_map
        WHERE block_height < :block_height",
    )?;

    stmt_delete_locators.execute(named_params![":block_height": u32::from(block_height)])?;

    Ok(())
}

pub(crate) fn get_block_range(
    conn: &rusqlite::Connection,
    protocol: ShieldedPool,
    commitment_tree_address: incrementalmerkletree::Address,
) -> Result<Option<Range<BlockHeight>>, SqliteClientError> {
    let prefix = match protocol {
        ShieldedPool::Sapling => "sapling",
        ShieldedPool::Orchard => "orchard",
        ShieldedPool::Ironwood => "ironwood",
    };
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT MIN(height), MAX(height), MAX({prefix}_commitment_tree_size)
         FROM blocks
         WHERE {prefix}_commitment_tree_size BETWEEN :min_tree_size AND :max_tree_size"
    ))?;

    stmt.query_row(
        // BETWEEN is inclusive on both ends. However, we are comparing commitment tree sizes
        // to commitment tree positions, so we must add one to the start, and we do not subtract
        // one from the end.
        named_params! {
            ":min_tree_size": u64::from(commitment_tree_address.position_range_start()) + 1,
            ":max_tree_size": u64::from(commitment_tree_address.position_range_end()),
        },
        |row| {
            // The first block to be scanned is known to contain the start of the address range in
            // question because the tree size we compared against is measured as of the end of the
            // block.
            let min_height = row.get::<_, Option<u32>>(0)?.map(BlockHeight::from_u32);
            let max_height_inclusive = row.get::<_, Option<u32>>(1)?.map(BlockHeight::from_u32);
            let end_offset = row.get::<_, Option<u64>>(2)?.map(|max_height_tree_size| {
                // If the tree size at the end of the max-height block is less than the
                // end-exclusive maximum position of the address range, this means that the end of
                // the subtree referred to by that address is somewhere in the next block, so we
                // need to rescan an extra block to ensure that we have observed all of the note
                // commitments that aggregate up to that address.
                if max_height_tree_size < u64::from(commitment_tree_address.position_range_end()) {
                    1
                } else {
                    0
                }
            });

            Ok(min_height
                .zip(max_height_inclusive)
                .zip(end_offset)
                .map(|((min, max_inclusive), offset)| min..(max_inclusive + offset + 1)))
        },
    )
    .map_err(SqliteClientError::from)
}

/// Returns the outputs of the transaction `txid` that the wallet received, each with the number
/// of further confirmations that `confirmations_policy` requires before the output can be spent at
/// `target_height` in a transaction of the kind `spend_purpose`.
///
/// A transparent output is treated as sent by the wallet to itself when its transaction spends an
/// output, in any pool, of the account that received it, as for the transparent selectors.
pub(crate) fn get_received_outputs(
    conn: &rusqlite::Connection,
    txid: TxId,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    spend_purpose: SpendPurpose,
) -> Result<Vec<ReceivedTransactionOutput>, SqliteClientError> {
    let mut stmt_received_outputs = conn.prepare_cached(&format!(
        "SELECT
             vto.output_pool,
             vto.output_index,
             vto.recipient_key_scope,
             vto.value,
             vto.tx_mined_height,
             IFNULL(vto.tx_trust_status, 0) AS tx_trust_status,
             ({}) AS sent_by_wallet_to_self,
             MAX(tt.mined_height) AS max_shielding_input_height,
             MIN(IFNULL(tt.trust_status, 0)) AS min_shielding_input_trust
         FROM v_tx_outputs vto
         LEFT OUTER JOIN accounts to_account
            ON to_account.uuid = vto.to_account_uuid
         LEFT OUTER JOIN transparent_received_output_spends ros
            ON ros.transaction_id = vto.transaction_id
         LEFT OUTER JOIN transparent_received_outputs tro
            ON tro.id = ros.transparent_received_output_id
         LEFT OUTER JOIN transactions tt
            ON tt.id_tx = tro.transaction_id
         WHERE vto.txid = :txid
         -- only the outputs that an account of the wallet received
         AND vto.to_account_uuid IS NOT NULL
         GROUP BY vto.output_pool, vto.output_index",
        tx_spends_account_output_condition("vto.transaction_id", "to_account.id"),
    ))?;

    let results = stmt_received_outputs
        .query_and_then::<_, SqliteClientError, _, _>(
            named_params![":txid": txid.as_ref()],
            |row| {
                let pool_type = parse_pool_code(row.get("output_pool")?)?;
                let output_index = row.get("output_index")?;
                let value = Zatoshis::from_nonnegative_i64(row.get("value")?)?;
                let mined_height = row
                    .get::<_, Option<u32>>("tx_mined_height")?
                    .map(BlockHeight::from);
                let max_shielding_input_height = row
                    .get::<_, Option<u32>>("max_shielding_input_height")?
                    .map(BlockHeight::from);
                let tx_shielding_inputs_trusted =
                    row.get::<_, bool>("min_shielding_input_trust")?;
                let key_scope = row
                    .get::<_, Option<i64>>("recipient_key_scope")?
                    .map(KeyScope::decode)
                    .transpose()?;
                let tx_trusted = row.get::<_, bool>("tx_trust_status")?;
                // `confirmations_until_spendable` reads this fact only for transparent outputs.
                let sent_by_wallet_to_self = matches!(pool_type, PoolType::Transparent(_))
                    && row.get::<_, bool>("sent_by_wallet_to_self")?;

                let confirmations_until_spendable = confirmations_policy
                    .confirmations_until_spendable(
                        target_height,
                        spend_purpose,
                        pool_type,
                        key_scope.and_then(|s| zip32::Scope::try_from(s).ok()),
                        mined_height,
                        tx_trusted,
                        sent_by_wallet_to_self,
                        max_shielding_input_height,
                        tx_shielding_inputs_trusted,
                    );

                Ok(ReceivedTransactionOutput::from_parts(
                    pool_type,
                    output_index,
                    value,
                    confirmations_until_spendable,
                ))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(results)
}

/// Test utilities for wallet database assertions.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use incrementalmerkletree::Position;
    use zcash_client_backend::data_api::testing::TransactionSummary;
    use zcash_primitives::transaction::TxId;
    use zcash_protocol::{
        ShieldedPool,
        consensus::BlockHeight,
        value::{ZatBalance, Zatoshis},
    };

    use super::common::{TableConstants, table_constants};
    use crate::{AccountUuid, error::SqliteClientError};

    pub(crate) fn get_tx_history(
        conn: &rusqlite::Connection,
    ) -> Result<Vec<TransactionSummary<AccountUuid>>, SqliteClientError> {
        let mut stmt = conn.prepare_cached(
            "SELECT accounts.uuid as account_uuid, v_transactions.*
             FROM v_transactions
             JOIN accounts ON accounts.uuid = v_transactions.account_uuid
             ORDER BY mined_height DESC, tx_index DESC",
        )?;

        let results = stmt
            .query_and_then::<_, SqliteClientError, _, _>([], |row| {
                let summary = TransactionSummary::from_parts(
                    AccountUuid(row.get("account_uuid")?),
                    TxId::from_bytes(row.get("txid")?),
                    row.get::<_, Option<u32>>("expiry_height")?
                        .map(BlockHeight::from),
                    row.get::<_, Option<u32>>("mined_height")?
                        .map(BlockHeight::from),
                    ZatBalance::from_i64(row.get("account_balance_delta")?)?,
                    Zatoshis::from_nonnegative_i64(row.get("total_spent")?)?,
                    Zatoshis::from_nonnegative_i64(row.get("total_received")?)?,
                    row.get::<_, Option<i64>>("fee_paid")?
                        .map(Zatoshis::from_nonnegative_i64)
                        .transpose()?,
                    row.get("spent_note_count")?,
                    row.get("has_change")?,
                    row.get("sent_note_count")?,
                    row.get("received_note_count")?,
                    row.get("memo_count")?,
                    row.get("expired_unmined")?,
                    row.get("is_shielding")?,
                    row.get::<_, Option<i64>>("pool_crossing_value")?
                        .map(Zatoshis::from_nonnegative_i64)
                        .transpose()?,
                );
                let pq_spent = Zatoshis::from_nonnegative_i64(row.get("pq_spent")?)?;
                let pq_received = Zatoshis::from_nonnegative_i64(row.get("pq_received")?)?;
                Ok(summary.with_pq_amounts(pq_spent, pq_received))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(results)
    }

    /// Returns a vector of transaction summaries
    #[allow(dead_code)] // used only for tests that are flagged off by default
    pub(crate) fn get_checkpoint_history(
        conn: &rusqlite::Connection,
        protocol: ShieldedPool,
    ) -> Result<Vec<(BlockHeight, Option<Position>)>, SqliteClientError> {
        let TableConstants { table_prefix, .. } = table_constants::<SqliteClientError>(protocol)?;

        let mut stmt = conn.prepare_cached(&format!(
            "SELECT checkpoint_id, position FROM {table_prefix}_tree_checkpoints
             ORDER BY checkpoint_id",
        ))?;

        let results = stmt
            .query_and_then::<_, SqliteClientError, _, _>([], |row| {
                Ok((
                    BlockHeight::from(row.get::<_, u32>(0)?),
                    row.get::<_, Option<u64>>(1)?.map(Position::from),
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        num::{NonZeroU8, NonZeroU32},
    };

    use proptest::{
        prelude::{ProptestConfig, Strategy, TestCaseError, any},
        prop_assert, prop_assert_eq, proptest,
    };
    use rusqlite::{Connection, named_params};
    use sapling::zip32::ExtendedSpendingKey;
    use secrecy::{ExposeSecret, Secret, SecretVec};
    use transparent::{
        address::Script,
        bundle::{Authorized as TransparentAuthorized, Bundle as TransparentBundle, OutPoint, pq},
    };
    use uuid::Uuid;
    use zcash_client_backend::{
        data_api::{
            Account as _, AccountBirthday, AccountSource, TransactionDataRequest,
            TransactionStatus, WalletRead, WalletTest, WalletWrite,
            chain::{ChainState, CommitmentTreeRoot},
            error::RewindError,
            testing::{
                AddressType, DataStoreFactory, FakeCompactOutput, InitialChainState, TestBuilder,
                TestState, pool::ShieldedPoolTester, sapling::SaplingPoolTester,
                single_output_change_strategy,
            },
            wallet::{ConfirmationsPolicy, input_selection::GreedyInputSelector},
        },
        fees::StandardFeeRule,
        wallet::OvkPolicy,
    };
    use zcash_keys::keys::UnifiedAddressRequest;
    use zcash_primitives::{
        block::{BlockHash, testing::arb_block_hash},
        transaction::{Transaction, TransactionData, TxVersion, testing::arb_tx},
    };
    use zcash_protocol::{
        TxId,
        consensus::{
            BlockHeight, BranchId, MAIN_NETWORK, NetworkUpgrade, Parameters, testing::arb_branch_id,
        },
        local_consensus::LocalNetwork,
        value::{ZatBalance, Zatoshis},
        zip315::{BLOSSOM_DEFAULT_TX_EXPIRY_DELTA, Epoch, NU7_DEFAULT_TX_EXPIRY_DELTA},
        zip318::{Zip318Classification, Zip318TxKind},
    };
    use zip321::{Payment, TransactionRequest};

    use crate::{
        AccountUuid, PRUNING_DEPTH,
        error::SqliteClientError,
        testing::{BlockCache, db::TestDbFactory},
    };

    use super::{
        KeyScope, ShieldedPool, TxQueryType, TxRef, account_birthday, chain_tip_height,
        flag_previously_received_change, get_transaction, get_unknown_fee_spenders_of,
        min_shared_checkpoint_height, parse_tx, put_zip318_classification, queue_tx_retrieval,
        select_truncation_height,
    };

    use incrementalmerkletree::frontier::Frontier;

    use crate::testing::db::TestDb;

    #[cfg(feature = "orchard")]
    use {
        super::common::{TableConstants, table_constants},
        ::orchard::tree::MerkleHashOrchard,
        incrementalmerkletree::Hashable as _,
        proptest::{strategy::ValueTree, test_runner::TestRunner},
        rand_chacha::ChaChaRng,
        rand_core::SeedableRng,
        shardtree::error::ShardTreeError,
        zcash_client_backend::data_api::{
            ORCHARD_SHARD_HEIGHT, Progress, Ratio, WalletCommitmentTrees,
            testing::{IronwoodFvk, ironwood_active_network, orchard::OrchardPoolTester},
        },
        zcash_primitives::transaction::components::orchard::testing::arb_ironwood_bundle_for_version,
    };

    fn connection_with_checkpoint_tables() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blocks (height INTEGER PRIMARY KEY);
             CREATE TABLE transactions (id_tx INTEGER PRIMARY KEY, mined_height INTEGER);
             CREATE TABLE sapling_tree_checkpoints (checkpoint_id INTEGER PRIMARY KEY);
             CREATE TABLE orchard_tree_checkpoints (checkpoint_id INTEGER PRIMARY KEY);
             CREATE TABLE ironwood_tree_checkpoints (checkpoint_id INTEGER PRIMARY KEY);
             CREATE TABLE sapling_received_notes (
                 id INTEGER PRIMARY KEY,
                 transaction_id INTEGER,
                 commitment_tree_position INTEGER);
             CREATE TABLE orchard_received_notes (
                 id INTEGER PRIMARY KEY,
                 transaction_id INTEGER,
                 commitment_tree_position INTEGER);
             CREATE TABLE ironwood_received_notes (
                 id INTEGER PRIMARY KEY,
                 transaction_id INTEGER,
                 commitment_tree_position INTEGER);",
        )
        .unwrap();
        conn
    }

    /// A pool whose checkpoints all lie at or below the requested height tolerates a
    /// truncation to that height (its tree holds nothing the truncation must remove), so the
    /// requested height itself qualifies even though the pool has no checkpoint there.
    #[test]
    fn truncation_height_tolerates_lagging_ironwood_checkpoints() {
        let mut conn = connection_with_checkpoint_tables();
        conn.execute_batch(
            "INSERT INTO blocks (height) VALUES (10), (11);
             INSERT INTO sapling_tree_checkpoints (checkpoint_id) VALUES (10), (11);
             INSERT INTO orchard_tree_checkpoints (checkpoint_id) VALUES (10), (11);
             INSERT INTO ironwood_tree_checkpoints (checkpoint_id) VALUES (10);",
        )
        .unwrap();

        let tx = conn.transaction().unwrap();
        assert_eq!(
            select_truncation_height(&tx, BlockHeight::from_u32(11)).unwrap(),
            BlockHeight::from_u32(11),
        );
    }

    /// A pool whose checkpoints all lie *above* the requested height, and which has no notes
    /// whose witnesses a rescan of the heights above it would not re-create, tolerates a
    /// truncation to that height: the truncation empties the pool's tree.
    #[test]
    fn truncation_height_tolerates_tree_emptying_ironwood_truncation() {
        let mut conn = connection_with_checkpoint_tables();
        conn.execute_batch(
            "INSERT INTO blocks (height) VALUES (10), (11);
             INSERT INTO sapling_tree_checkpoints (checkpoint_id) VALUES (10), (11);
             INSERT INTO orchard_tree_checkpoints (checkpoint_id) VALUES (10), (11);
             INSERT INTO ironwood_tree_checkpoints (checkpoint_id) VALUES (12), (13);",
        )
        .unwrap();

        let tx = conn.transaction().unwrap();
        assert_eq!(
            select_truncation_height(&tx, BlockHeight::from_u32(11)).unwrap(),
            BlockHeight::from_u32(11),
        );
    }

    /// A pool with checkpoints both above and below a candidate height but none at it cannot
    /// be truncated to that height; the next-lower height at which every pool's checkpoint
    /// coverage is consistent is selected instead.
    #[test]
    fn truncation_height_rejects_straddling_ironwood_checkpoints() {
        let mut conn = connection_with_checkpoint_tables();
        conn.execute_batch(
            "INSERT INTO blocks (height) VALUES (9), (10), (11);
             INSERT INTO sapling_tree_checkpoints (checkpoint_id) VALUES (9), (10), (11);
             INSERT INTO orchard_tree_checkpoints (checkpoint_id) VALUES (9), (10), (11);
             INSERT INTO ironwood_tree_checkpoints (checkpoint_id) VALUES (9), (11);",
        )
        .unwrap();

        let tx = conn.transaction().unwrap();
        assert_eq!(
            select_truncation_height(&tx, BlockHeight::from_u32(10)).unwrap(),
            BlockHeight::from_u32(9),
        );
    }

    /// A truncation that would empty a pool's tree does not qualify when the pool has notes
    /// with recorded witness positions at or below the truncation height: emptying the tree
    /// would destroy witnesses that no rescan would re-create.
    #[test]
    fn truncation_height_rejects_witness_destroying_ironwood_truncation() {
        let mut conn = connection_with_checkpoint_tables();
        conn.execute_batch(
            "INSERT INTO blocks (height) VALUES (10), (11);
             INSERT INTO transactions (id_tx, mined_height) VALUES (1, 10);
             INSERT INTO sapling_tree_checkpoints (checkpoint_id) VALUES (10), (11);
             INSERT INTO orchard_tree_checkpoints (checkpoint_id) VALUES (10), (11);
             INSERT INTO ironwood_tree_checkpoints (checkpoint_id) VALUES (12), (13);
             INSERT INTO ironwood_received_notes (id, transaction_id, commitment_tree_position)
                 VALUES (1, 1, 5);",
        )
        .unwrap();

        let tx = conn.transaction().unwrap();
        assert_matches!(
            select_truncation_height(&tx, BlockHeight::from_u32(11)),
            Err(SqliteClientError::RequestedRewindInvalid {
                safe_rewind_height: None,
                ..
            })
        );
    }

    #[test]
    fn safe_rewind_height_requires_an_ironwood_checkpoint() {
        let conn = connection_with_checkpoint_tables();
        conn.execute_batch(
            "INSERT INTO sapling_tree_checkpoints (checkpoint_id) VALUES (10);
             INSERT INTO orchard_tree_checkpoints (checkpoint_id) VALUES (10);
             INSERT INTO ironwood_tree_checkpoints (checkpoint_id) VALUES (11);",
        )
        .unwrap();

        assert_eq!(min_shared_checkpoint_height(&conn).unwrap(), None);
    }

    #[test]
    fn wallet_snapshot_matches_summary_on_empty_wallet() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        assert_eq!(
            st.wallet()
                .db()
                .get_wallet_snapshot(ConfirmationsPolicy::MIN)
                .unwrap(),
            None
        );
        assert_eq!(st.get_wallet_summary(ConfirmationsPolicy::MIN), None);
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn wallet_snapshot_matches_summary_after_scan() {
        use zcash_client_backend::data_api::testing::{
            pool::ShieldedPoolTester, sapling::SaplingPoolTester,
        };

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let value = Zatoshis::const_from_u64(10_000);
        let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        st.scan_cached_blocks(h, 1);

        // A scanned wallet always has tip + birthday, so the snapshot must be
        // present even when LocalNetwork progress accounting still returns None.
        let snapshot = st
            .wallet()
            .db()
            .get_wallet_snapshot(ConfirmationsPolicy::MIN)
            .unwrap()
            .expect("scanned wallet must have a snapshot");
        assert_eq!(snapshot.account_balances().len(), 1);

        if let Some(summary) = st
            .wallet()
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
        {
            assert_eq!(snapshot.account_balances(), summary.account_balances());
            assert_eq!(snapshot.chain_tip_height(), summary.chain_tip_height());
            assert_eq!(
                snapshot.fully_scanned_height(),
                summary.fully_scanned_height()
            );
            assert_eq!(
                snapshot.next_sapling_subtree_index(),
                summary.next_sapling_subtree_index()
            );
            assert_eq!(
                snapshot.next_orchard_subtree_index(),
                summary.next_orchard_subtree_index()
            );
            assert_eq!(
                snapshot.next_ironwood_subtree_index(),
                summary.next_ironwood_subtree_index()
            );
            assert_eq!(snapshot.is_synced(), summary.is_synced());
            assert_eq!(
                snapshot.clone().into_wallet_summary(summary.progress()),
                summary
            );
        }

        // Multi-account: both paths must report every account's balance map.
        let seed = SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
        let birthday = st.test_account().unwrap().birthday().clone();
        st.wallet_mut()
            .create_account("", &seed, &birthday, None)
            .unwrap();

        // Fixed progress estimator: proves the snapshot path produces a full
        // summary even when real progress accounting would return None.
        struct FixedProgress;
        impl super::ProgressEstimator for FixedProgress {
            fn sapling_scan_progress<P: zcash_protocol::consensus::Parameters>(
                &self,
                _: &rusqlite::Connection,
                _: &P,
                _: BlockHeight,
                _: Option<BlockHeight>,
                _: BlockHeight,
            ) -> Result<Option<zcash_client_backend::data_api::Progress>, SqliteClientError>
            {
                Ok(Some(zcash_client_backend::data_api::Progress::new(
                    zcash_client_backend::data_api::Ratio::new(1, 1),
                    None,
                )))
            }

            fn orchard_scan_progress<P: zcash_protocol::consensus::Parameters>(
                &self,
                _: &rusqlite::Connection,
                _: &P,
                _: BlockHeight,
                _: Option<BlockHeight>,
                _: BlockHeight,
            ) -> Result<Option<zcash_client_backend::data_api::Progress>, SqliteClientError>
            {
                Ok(Some(zcash_client_backend::data_api::Progress::new(
                    zcash_client_backend::data_api::Ratio::new(1, 1),
                    None,
                )))
            }

            fn ironwood_scan_progress<P: zcash_protocol::consensus::Parameters>(
                &self,
                _: &rusqlite::Connection,
                _: &P,
                _: BlockHeight,
                _: Option<BlockHeight>,
                _: BlockHeight,
            ) -> Result<Option<zcash_client_backend::data_api::Progress>, SqliteClientError>
            {
                Ok(Some(zcash_client_backend::data_api::Progress::new(
                    zcash_client_backend::data_api::Ratio::new(1, 1),
                    None,
                )))
            }
        }

        let tx = st.wallet().conn().unchecked_transaction().unwrap();
        let forced =
            super::get_wallet_summary(&tx, st.network(), ConfirmationsPolicy::MIN, &FixedProgress)
                .unwrap()
                .expect("fixed progress plus snapshot must yield a summary");
        let snapshot = super::get_wallet_snapshot(&tx, st.network(), ConfirmationsPolicy::MIN)
            .unwrap()
            .expect("scanned wallet has a snapshot");
        assert_eq!(snapshot.account_balances().len(), 2);
        assert_eq!(snapshot.account_balances(), forced.account_balances());
        assert_eq!(
            snapshot.clone().into_wallet_summary(forced.progress()),
            forced
        );
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn wallet_snapshot_available_when_progress_is_missing() {
        use zcash_client_backend::data_api::testing::{
            pool::ShieldedPoolTester, sapling::SaplingPoolTester,
        };

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let value = Zatoshis::const_from_u64(10_000);
        let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        st.scan_cached_blocks(h, 1);

        struct NoProgress;
        impl super::ProgressEstimator for NoProgress {
            fn sapling_scan_progress<P: zcash_protocol::consensus::Parameters>(
                &self,
                _: &rusqlite::Connection,
                _: &P,
                _: BlockHeight,
                _: Option<BlockHeight>,
                _: BlockHeight,
            ) -> Result<Option<zcash_client_backend::data_api::Progress>, SqliteClientError>
            {
                Ok(None)
            }

            fn orchard_scan_progress<P: zcash_protocol::consensus::Parameters>(
                &self,
                _: &rusqlite::Connection,
                _: &P,
                _: BlockHeight,
                _: Option<BlockHeight>,
                _: BlockHeight,
            ) -> Result<Option<zcash_client_backend::data_api::Progress>, SqliteClientError>
            {
                Ok(None)
            }

            fn ironwood_scan_progress<P: zcash_protocol::consensus::Parameters>(
                &self,
                _: &rusqlite::Connection,
                _: &P,
                _: BlockHeight,
                _: Option<BlockHeight>,
                _: BlockHeight,
            ) -> Result<Option<zcash_client_backend::data_api::Progress>, SqliteClientError>
            {
                Ok(None)
            }
        }

        let tx = st.wallet().conn().unchecked_transaction().unwrap();
        assert_eq!(
            super::get_wallet_summary(&tx, st.network(), ConfirmationsPolicy::MIN, &NoProgress)
                .unwrap(),
            None,
            "missing progress must keep get_wallet_summary returning None"
        );
        let snapshot = super::get_wallet_snapshot(&tx, st.network(), ConfirmationsPolicy::MIN)
            .unwrap()
            .expect("snapshot must still return balances when progress is unavailable");
        assert_eq!(snapshot.account_balances().len(), 1);
        assert_eq!(snapshot.chain_tip_height(), h);
    }

    #[test]
    fn empty_database_has_no_balance() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().unwrap();

        // The account should have no summary information
        assert_eq!(st.get_wallet_summary(ConfirmationsPolicy::MIN), None);

        // We can't get an anchor height, as we have not scanned any blocks.
        assert_eq!(
            st.wallet()
                .get_target_and_anchor_heights(NonZeroU32::new(10).unwrap())
                .unwrap(),
            None
        );

        // The default address is set for the test account
        assert_matches!(
            st.wallet().get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252)
            ),
            Ok(Some(_))
        );

        // No default address is set for an un-initialized account
        assert_matches!(
            st.wallet().get_last_generated_address_matching(
                AccountUuid(Uuid::nil()),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252)
            ),
            Err(SqliteClientError::AccountUnknown)
        );
    }

    #[test]
    fn status_intent_persists_until_the_transaction_is_terminal() {
        const TEST_VALUE: Zatoshis = Zatoshis::const_from_u64(10_000);
        const FUTURE_EXPIRY_OFFSET: u32 = 10;
        const UNEXPIRED_TXID_BYTES: [u8; 32] = [1; 32];
        const EXPIRED_TXID_BYTES: [u8; 32] = [2; 32];

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let dfvk = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        let tip = st.sapling_activation_height();
        st.generate_block_at(
            tip,
            BlockHash([0; 32]),
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                TEST_VALUE,
            )],
            0,
            0,
            0,
            false,
        );
        st.scan_cached_blocks(tip, 1);

        let unexpired_txid = TxId::from_bytes(UNEXPIRED_TXID_BYTES);
        let expired_txid = TxId::from_bytes(EXPIRED_TXID_BYTES);
        for (txid, expiry_height) in [
            (unexpired_txid, u32::from(tip) + FUTURE_EXPIRY_OFFSET),
            (expired_txid, u32::from(tip)),
        ] {
            st.wallet()
                .conn()
                .execute(
                    "INSERT INTO transactions (txid, expiry_height, min_observed_height)
                     VALUES (:txid, :expiry_height, :min_observed_height)",
                    named_params![
                        ":txid": txid.as_ref(),
                        ":expiry_height": expiry_height,
                        ":min_observed_height": u32::from(tip),
                    ],
                )
                .unwrap();
            st.wallet()
                .conn()
                .execute(
                    "INSERT INTO tx_retrieval_queue (txid, query_type)
                     VALUES (:txid, :query_type)",
                    named_params![
                        ":txid": txid.as_ref(),
                        ":query_type": TxQueryType::Status.code(),
                    ],
                )
                .unwrap();
        }

        for txid in [unexpired_txid, expired_txid] {
            st.wallet_mut()
                .set_transaction_status(txid, TransactionStatus::NotInMainChain)
                .unwrap();
        }

        let requests = st.wallet().transaction_data_requests().unwrap();
        assert!(requests.contains(&TransactionDataRequest::GetStatus(unexpired_txid)));
        assert!(!requests.contains(&TransactionDataRequest::GetStatus(expired_txid)));

        let db_tx = st.wallet().conn().unchecked_transaction().unwrap();
        queue_tx_retrieval(&db_tx, std::iter::once(unexpired_txid), None).unwrap();
        db_tx.commit().unwrap();

        let requests = st.wallet().transaction_data_requests().unwrap();
        assert!(requests.contains(&TransactionDataRequest::GetStatus(unexpired_txid)));
        assert!(requests.contains(&TransactionDataRequest::Enhancement(unexpired_txid)));
    }

    #[test]
    fn unknown_expiry_status_request_uses_nu7_default_delta() {
        const RETAINED_TXID_BYTES: [u8; 32] = [3; 32];
        const DROPPED_TXID_BYTES: [u8; 32] = [4; 32];

        // A network on which every upgrade through NU7 activates at Sapling activation.
        let activation = TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .expect("the default test network activates Sapling");
        let network = TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, activation)
            .and_then(|network| network.activating_through(NetworkUpgrade::Nu7, activation))
            .expect("the activation heights are in activation order");
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let tip = activation + PRUNING_DEPTH + NU7_DEFAULT_TX_EXPIRY_DELTA;
        st.wallet_mut().update_chain_tip(tip).unwrap();

        // A status request for an unmined transaction with an unknown expiry height stays
        // queued while the chain tip is below the transaction's observed height plus
        // `PRUNING_DEPTH` plus the default expiry delta, which is the NU7 delta here.
        let retained_txid = TxId::from_bytes(RETAINED_TXID_BYTES);
        let dropped_txid = TxId::from_bytes(DROPPED_TXID_BYTES);
        for (txid, min_observed_height) in [
            (
                retained_txid,
                tip - (PRUNING_DEPTH + BLOSSOM_DEFAULT_TX_EXPIRY_DELTA),
            ),
            (
                dropped_txid,
                tip - (PRUNING_DEPTH + NU7_DEFAULT_TX_EXPIRY_DELTA),
            ),
        ] {
            st.wallet()
                .conn()
                .execute(
                    "INSERT INTO transactions (txid, min_observed_height)
                     VALUES (:txid, :min_observed_height)",
                    named_params![
                        ":txid": txid.as_ref(),
                        ":min_observed_height": u32::from(min_observed_height),
                    ],
                )
                .unwrap();
            st.wallet()
                .conn()
                .execute(
                    "INSERT INTO tx_retrieval_queue (txid, query_type)
                     VALUES (:txid, :query_type)",
                    named_params![
                        ":txid": txid.as_ref(),
                        ":query_type": TxQueryType::Status.code(),
                    ],
                )
                .unwrap();
            st.wallet_mut()
                .set_transaction_status(txid, TransactionStatus::NotInMainChain)
                .unwrap();
        }

        let requests = st.wallet().transaction_data_requests().unwrap();
        assert!(requests.contains(&TransactionDataRequest::GetStatus(retained_txid)));
        assert!(!requests.contains(&TransactionDataRequest::GetStatus(dropped_txid)));
    }

    /// Returns a minimal serialized v1 transparent coinbase-style transaction: one input
    /// spending the null prevout, one output. The v1 format predates ZIP 203, so the
    /// transaction's expiry height parses as zero.
    fn raw_v1_zero_expiry_tx() -> Vec<u8> {
        let mut raw = vec![];
        raw.extend_from_slice(&1u32.to_le_bytes()); // version
        raw.push(0x01); // vin count
        raw.extend_from_slice(&[0u8; 32]); // prevout txid (null)
        raw.extend_from_slice(&u32::MAX.to_le_bytes()); // prevout index (coinbase)
        raw.extend_from_slice(&[0x01, 0x51]); // script_sig
        raw.extend_from_slice(&u32::MAX.to_le_bytes()); // sequence
        raw.push(0x01); // vout count
        raw.extend_from_slice(&5_000_000_000u64.to_le_bytes()); // value
        raw.extend_from_slice(&[0x01, 0x51]); // script_pubkey
        raw.extend_from_slice(&0u32.to_le_bytes()); // lock_time
        raw
    }

    /// An unmined transaction with a zero expiry height carries no epoch information from
    /// which to select a consensus branch ID, so parsing falls back to the wallet's view
    /// of the chain tip; without a known chain tip it remains an error.
    #[test]
    fn parse_tx_unmined_zero_expiry_uses_fallback_height() {
        let raw = raw_v1_zero_expiry_tx();
        let chain_tip = MAIN_NETWORK.activation_height(NetworkUpgrade::Nu5).unwrap();

        let (height, tx) = parse_tx(
            &MAIN_NETWORK,
            &raw,
            None,
            Some(BlockHeight::from(0)),
            Some(chain_tip),
        )
        .unwrap();
        assert_eq!(height, chain_tip);
        assert_eq!(tx.expiry_height(), BlockHeight::from(0));
        assert_eq!(
            tx.consensus_branch_id(),
            BranchId::for_height(&MAIN_NETWORK, chain_tip)
        );

        assert!(matches!(
            parse_tx(&MAIN_NETWORK, &raw, None, Some(BlockHeight::from(0)), None),
            Err(SqliteClientError::CorruptedData(_))
        ));
    }

    /// A network on which each upgrade activates at its own height, so that some height
    /// selects each consensus branch from Overwinter onward.
    const DISTINCT_ACTIVATIONS_NETWORK: LocalNetwork = match LocalNetwork::new(&[
        (NetworkUpgrade::Overwinter, BlockHeight::from_u32(1)),
        (NetworkUpgrade::Sapling, BlockHeight::from_u32(2)),
        (NetworkUpgrade::Blossom, BlockHeight::from_u32(3)),
        (NetworkUpgrade::Heartwood, BlockHeight::from_u32(4)),
        (NetworkUpgrade::Canopy, BlockHeight::from_u32(5)),
        (NetworkUpgrade::Nu5, BlockHeight::from_u32(6)),
        (NetworkUpgrade::Nu6, BlockHeight::from_u32(7)),
        (NetworkUpgrade::Nu6_1, BlockHeight::from_u32(8)),
        (NetworkUpgrade::Nu6_2, BlockHeight::from_u32(9)),
        (NetworkUpgrade::Nu6_3, BlockHeight::from_u32(10)),
        (NetworkUpgrade::Nu7, BlockHeight::from_u32(11)),
        (NetworkUpgrade::Nu8, BlockHeight::from_u32(12)),
        #[cfg(zcash_unstable = "nutachyon")]
        (NetworkUpgrade::NuTachyon, BlockHeight::from_u32(13)),
    ]) {
        Ok(network) => network,
        // Evaluated at compile time, so this cannot be reached at run time.
        Err(_) => panic!("the activation heights are in activation order"),
    };

    /// A nonzero height in any epoch of [`DISTINCT_ACTIVATIONS_NETWORK`].
    fn arb_nonzero_height() -> impl Strategy<Value = BlockHeight> {
        // Every height past the last activation selects the final epoch.
        (1u32..16).prop_map(BlockHeight::from_u32)
    }

    /// Checks `parse_tx` on the serialized form of `tx`, under every combination of an unknown
    /// or known mined height, a missing, zero or nonzero cached expiry height, and an unknown or
    /// known fallback height.
    ///
    /// `parse_tx` must select the first available of: the mined height, the nonzero cached
    /// expiry height, the transaction's own nonzero expiry height, and the fallback height. It
    /// must fail with `CorruptedData` when none is available. Otherwise it must return the
    /// selected height and the stored transaction unchanged, with the same txid and the same
    /// serialized bytes. A pre-v5 transaction does not commit to a consensus branch ID, so the
    /// returned one must carry the branch ID of the selected height.
    fn check_parse_tx_returns_stored_tx(
        tx: &Transaction,
        mined_height: BlockHeight,
        cached_expiry_height: BlockHeight,
        fallback_height: BlockHeight,
    ) -> Result<(), TestCaseError> {
        let params = DISTINCT_ACTIVATIONS_NETWORK;
        let mut tx_bytes = vec![];
        tx.write(&mut tx_bytes).unwrap();
        // Pre-Overwinter versions do not serialize an expiry height, so the stored transaction
        // is the one its bytes encode, rather than `tx` itself.
        let stored = Transaction::read(&tx_bytes[..], tx.consensus_branch_id()).unwrap();
        let nonzero = |height: &BlockHeight| *height > BlockHeight::from(0);

        for block_height in [None, Some(mined_height)] {
            for expiry_height in [None, Some(BlockHeight::from(0)), Some(cached_expiry_height)] {
                for fallback in [None, Some(fallback_height)] {
                    let context = format!(
                        "block height {block_height:?}, cached expiry height {expiry_height:?}, \
                         fallback height {fallback:?}"
                    );
                    let expected_height = block_height
                        .or(expiry_height.filter(nonzero))
                        .or(Some(stored.expiry_height()).filter(nonzero))
                        .or(fallback);
                    let result =
                        parse_tx(&params, &tx_bytes, block_height, expiry_height, fallback);

                    match expected_height {
                        None => prop_assert!(
                            matches!(result, Err(SqliteClientError::CorruptedData(_))),
                            "{}",
                            context
                        ),
                        Some(expected_height) => {
                            let (height, parsed) = result
                                .map_err(|e| TestCaseError::fail(format!("{context}: {e}")))?;
                            let mut parsed_bytes = vec![];
                            parsed.write(&mut parsed_bytes).unwrap();
                            let expected_branch_id = match stored.version() {
                                TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                                    BranchId::for_height(&params, expected_height)
                                }
                                _ => stored.consensus_branch_id(),
                            };

                            prop_assert_eq!(height, expected_height, "{}", context);
                            prop_assert_eq!(parsed.txid(), stored.txid(), "{}", context);
                            prop_assert_eq!(&parsed_bytes, &tx_bytes, "{}", context);
                            prop_assert_eq!(
                                parsed.consensus_branch_id(),
                                expected_branch_id,
                                "{}",
                                context
                            );
                        }
                    }
                }
            }
        }

        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// `parse_tx` returns a stored transaction of any version unchanged.
        #[test]
        fn parse_tx_returns_stored_tx(
            tx in arb_branch_id().prop_flat_map(arb_tx),
            mined_height in arb_nonzero_height(),
            cached_expiry_height in arb_nonzero_height(),
            fallback_height in arb_nonzero_height(),
        ) {
            check_parse_tx_returns_stored_tx(
                &tx,
                mined_height,
                cached_expiry_height,
                fallback_height,
            )?;
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(8))]

        /// `parse_tx` keeps the Ironwood bundle of a v6 transaction, including when the
        /// transaction is unmined and its consensus branch is selected by the expiry height
        /// encoded in it.
        #[test]
        fn parse_tx_returns_stored_ironwood_tx(
            tx in arb_tx(BranchId::Nu6_3).prop_filter(
                "an Ironwood bundle and a nonzero expiry height",
                |tx| tx.ironwood_bundle().is_some() && tx.expiry_height() > BlockHeight::from(0),
            ),
            mined_height in arb_nonzero_height(),
            cached_expiry_height in arb_nonzero_height(),
            fallback_height in arb_nonzero_height(),
        ) {
            check_parse_tx_returns_stored_tx(
                &tx,
                mined_height,
                cached_expiry_height,
                fallback_height,
            )?;
        }
    }

    #[test]
    fn parse_tx_returns_stored_v7_pq_lists() {
        let prevout = OutPoint::new([1; 32], 2);
        let value = Zatoshis::const_from_u64(1000);
        let transparent = TransparentBundle::from_parts(
            vec![],
            vec![],
            vec![pq::Input::new(prevout.clone(), Script::default(), 3).unwrap()],
            vec![pq::Output::new(
                value,
                pq::Scheme::BONSAI,
                pq::Commitment::from_bytes([4; pq::COMMITMENT_BYTES]),
            )],
            TransparentAuthorized,
        );
        let tx = TransactionData::from_parts_v7(
            BranchId::Nu8,
            5,
            BlockHeight::from_u32(100),
            ZatBalance::zero(),
            |outpoint| (outpoint == &prevout).then_some(value),
            Zatoshis::ZERO,
            Zatoshis::ZERO,
            Some(transparent),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap();
        check_parse_tx_returns_stored_tx(
            &tx,
            BlockHeight::from_u32(1),
            BlockHeight::from_u32(2),
            BlockHeight::from_u32(3),
        )
        .unwrap();
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn parse_tx_uncached_expiry_preserves_v6_ironwood() {
        let expiry_height = MAIN_NETWORK
            .activation_height(NetworkUpgrade::Nu6_3)
            .expect("NU6.3 has an activation height");
        let mut runner = TestRunner::deterministic();
        let ironwood = arb_ironwood_bundle_for_version(TxVersion::V6)
            .prop_filter("an Ironwood bundle is required", Option::is_some)
            .new_tree(&mut runner)
            .unwrap()
            .current();
        let original = TransactionData::from_parts_v6(
            BranchId::Nu6_3,
            0,
            expiry_height,
            None,
            None,
            None,
            ironwood,
        )
        .freeze()
        .unwrap();
        let mut raw = vec![];
        original.write(&mut raw).unwrap();

        for cached_expiry in [None, Some(BlockHeight::from(0))] {
            let (height, parsed) =
                parse_tx(&MAIN_NETWORK, &raw, None, cached_expiry, None).unwrap();
            assert_eq!(height, expiry_height);
            assert_eq!(parsed.txid(), original.txid());
            assert!(parsed.ironwood_bundle().is_some());
            assert_eq!(
                parsed.ironwood_bundle().unwrap().value_balance(),
                original.ironwood_bundle().unwrap().value_balance(),
            );
            let mut rewritten = vec![];
            parsed.write(&mut rewritten).unwrap();
            assert_eq!(rewritten, raw);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(8))]

        /// `parse_tx` preserves v7 bundles and the encoded branch under every height source.
        #[test]
        fn parse_tx_returns_stored_v7_tx(
            tx in arb_tx(BranchId::Nu8),
            mined_height in arb_nonzero_height(),
            cached_expiry_height in arb_nonzero_height(),
            fallback_height in arb_nonzero_height(),
        ) {
            check_parse_tx_returns_stored_tx(
                &tx,
                mined_height,
                cached_expiry_height,
                fallback_height,
            )?;
        }
    }

    #[test]
    fn parse_tx_uncached_expiry_preserves_encoded_branch_and_txid() {
        let expiry_height = MAIN_NETWORK
            .activation_height(NetworkUpgrade::Nu6_3)
            .unwrap();
        let versions = [TxVersion::V5, TxVersion::V6].into_iter();
        let versions = versions.chain(core::iter::once(TxVersion::V7));
        for version in versions {
            let branch = match version {
                TxVersion::V7 => BranchId::Nu8,
                _ => BranchId::Nu7,
            };
            assert_ne!(branch, BranchId::for_height(&MAIN_NETWORK, expiry_height));
            let original = match version {
                TxVersion::V7 => TransactionData::from_parts_v7(
                    branch,
                    0,
                    expiry_height,
                    ZatBalance::zero(),
                    |_| None,
                    Zatoshis::ZERO,
                    Zatoshis::ZERO,
                    None,
                    None,
                    None,
                    None,
                ),
                version => TransactionData::from_parts(
                    version,
                    branch,
                    0,
                    expiry_height,
                    None,
                    None,
                    None,
                    None,
                ),
            }
            .unwrap()
            .freeze()
            .unwrap();
            let mut raw = vec![];
            original.write(&mut raw).unwrap();
            for cached_expiry in [None, Some(BlockHeight::from(0)), Some(expiry_height)] {
                let (height, parsed) =
                    parse_tx(&MAIN_NETWORK, &raw, None, cached_expiry, None).unwrap();
                assert_eq!(height, expiry_height);
                assert_eq!(parsed.consensus_branch_id(), branch);
                assert_eq!(parsed.txid(), original.txid());
                let mut rewritten = vec![];
                parsed.write(&mut rewritten).unwrap();
                assert_eq!(rewritten, raw);
            }
        }
    }

    /// A stored unmined transaction with a zero expiry height (e.g. a coinbase
    /// transaction imported from a zcashd wallet before any chain scan) must be readable
    /// back from the wallet database.
    #[test]
    fn get_transaction_reads_unmined_zero_expiry_tx() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let dfvk = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        let tip = st.sapling_activation_height();
        st.generate_block_at(
            tip,
            BlockHash([0; 32]),
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10_000),
            )],
            0,
            0,
            0,
            false,
        );
        st.scan_cached_blocks(tip, 1);

        let txid = TxId::from_bytes([3; 32]);
        st.wallet()
            .conn()
            .execute(
                "INSERT INTO transactions (txid, expiry_height, raw, min_observed_height)
                 VALUES (:txid, 0, :raw, :min_observed_height)",
                named_params![
                    ":txid": txid.as_ref(),
                    ":raw": raw_v1_zero_expiry_tx(),
                    ":min_observed_height": u32::from(tip),
                ],
            )
            .unwrap();

        let chain_tip = chain_tip_height(st.wallet().conn())
            .unwrap()
            .expect("chain tip is known");
        let (height, tx) = get_transaction(st.wallet().conn(), st.network(), txid)
            .unwrap()
            .expect("transaction is present");
        assert_eq!(height, chain_tip);
        assert_eq!(tx.expiry_height(), BlockHeight::from(0));
    }

    #[test]
    fn get_unknown_fee_spenders_of_ignores_spends_of_other_txs() {
        const TARGET_TXID_BYTES: [u8; 32] = [1; 32];
        const OTHER_TXID_BYTES: [u8; 32] = [2; 32];
        const SPENDING_TXID_BYTES: [u8; 32] = [3; 32];
        const OUTPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(10_000);

        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let conn = st.wallet().conn();
        let mined_height = u32::from(st.sapling_activation_height());

        let (account_id, address_id, address): (i64, i64, String) = conn
            .query_row(
                "SELECT account_id, id, address FROM addresses LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();

        // Stores a mined transaction with no known fee.
        let insert_tx = |txid: [u8; 32]| {
            conn.execute(
                "INSERT INTO transactions (txid, raw, mined_height, min_observed_height)
                 VALUES (:txid, :raw, :height, :height)",
                named_params![
                    ":txid": &txid[..],
                    ":raw": raw_v1_zero_expiry_tx(),
                    ":height": mined_height,
                ],
            )
            .unwrap();
            TxRef(conn.last_insert_rowid())
        };
        // Stores a transparent output of `tx_ref` received by the test account.
        let insert_output = |tx_ref: TxRef| {
            conn.execute(
                "INSERT INTO transparent_received_outputs
                     (transaction_id, output_index, account_id, address, script, value_zat,
                      address_id)
                 VALUES (:tx, 0, :account_id, :address, X'', :value, :address_id)",
                named_params![
                    ":tx": tx_ref.0,
                    ":account_id": account_id,
                    ":address": &address,
                    ":value": u64::from(OUTPUT_VALUE),
                    ":address_id": address_id,
                ],
            )
            .unwrap();
            conn.last_insert_rowid()
        };

        let target_tx = insert_tx(TARGET_TXID_BYTES);
        let other_tx = insert_tx(OTHER_TXID_BYTES);
        let spending_tx = insert_tx(SPENDING_TXID_BYTES);
        insert_output(target_tx);
        let other_output = insert_output(other_tx);

        // `spending_tx` spends the output of `other_tx`, and nothing from `target_tx`.
        conn.execute(
            "INSERT INTO transparent_received_output_spends
                 (transparent_received_output_id, transaction_id)
             VALUES (:output_id, :tx)",
            named_params![":output_id": other_output, ":tx": spending_tx.0],
        )
        .unwrap();

        let spenders_of = |tx_ref: TxRef| {
            get_unknown_fee_spenders_of(conn, st.network(), tx_ref)
                .unwrap()
                .into_iter()
                .map(|(spender, _)| spender)
                .collect::<Vec<_>>()
        };
        assert_eq!(spenders_of(other_tx), vec![spending_tx]);
        assert_eq!(spenders_of(target_tx), vec![]);
    }

    #[test]
    fn get_default_account_index() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account_id = st.test_account().unwrap().id();
        let account_parameters = st.wallet().get_account(account_id).unwrap().unwrap();

        let expected_account_index = zip32::AccountId::try_from(0).unwrap();
        assert_matches!(
            account_parameters.kind,
            AccountSource::Derived{derivation, ..} if derivation.account_index() == expected_account_index
        );
    }

    #[test]
    fn get_account_ids() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let seed = SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
        let birthday = st.test_account().unwrap().birthday().clone();

        st.wallet_mut()
            .create_account("", &seed, &birthday, None)
            .unwrap();

        for acct_id in st.wallet().get_account_ids().unwrap() {
            assert_matches!(st.wallet().get_account(acct_id), Ok(Some(_)))
        }
    }

    proptest! {
        // Each case creates a wallet database.
        #![proptest_config(ProptestConfig::with_cases(8))]

        /// `get_account_ids` returns the accounts of a wallet in the order of their creation.
        #[test]
        fn get_account_ids_returns_creation_order(
            seed in any::<[u8; 32]>(),
            prior_hash in arb_block_hash(),
            account_count in 2..=8usize,
        ) {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .build();
            let seed = SecretVec::new(seed.to_vec());
            let birthday = AccountBirthday::from_sapling_activation(st.network(), prior_hash);
            let mut exp_account_ids = vec![];
            for _ in 0..account_count {
                let (account_id, _) = st
                    .wallet_mut()
                    .create_account("", &seed, &birthday, None)
                    .unwrap();
                exp_account_ids.push(account_id);
            }

            let account_ids = st.wallet().get_account_ids().unwrap();

            prop_assert_eq!(account_ids, exp_account_ids);
        }
    }

    #[test]
    fn block_fully_scanned() {
        check_block_fully_scanned(TestDbFactory::default())
    }

    fn check_block_fully_scanned<DsF: DataStoreFactory>(dsf: DsF) {
        let mut st = TestBuilder::new()
            .with_data_store_factory(dsf)
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let block_fully_scanned = |st: &TestState<_, DsF::DataStore, _>| {
            st.wallet()
                .block_fully_scanned()
                .unwrap()
                .map(|meta| meta.block_height())
        };

        // A fresh wallet should have no fully-scanned block.
        assert_eq!(block_fully_scanned(&st), None);

        // Scan a block above the wallet's birthday height.
        let not_our_key = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        let not_our_value = Zatoshis::const_from_u64(10000);
        let start_height = st.sapling_activation_height();
        let _ = st.generate_block_at(
            start_height,
            BlockHash([0; 32]),
            &[FakeCompactOutput::new(
                &not_our_key,
                AddressType::DefaultExternal,
                not_our_value,
            )],
            0,
            0,
            0,
            false,
        );
        let (mid_height, _, _) =
            st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
        let (end_height, _, _) =
            st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);

        // Scan the last block first
        st.scan_cached_blocks(end_height, 1);

        // The wallet should still have no fully-scanned block, as no scanned block range
        // overlaps the wallet's birthday.
        assert_eq!(block_fully_scanned(&st), None);

        // Scan the block at the wallet's birthday height.
        st.scan_cached_blocks(start_height, 1);

        // The fully-scanned height should now be that of the scanned block.
        assert_eq!(block_fully_scanned(&st), Some(start_height));

        // Scan the block in between the two previous blocks.
        st.scan_cached_blocks(mid_height, 1);

        // The fully-scanned height should now be the latest block, as the two disjoint
        // ranges have been connected.
        assert_eq!(block_fully_scanned(&st), Some(end_height));
    }

    #[test]
    fn test_account_birthday() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = st.test_account().unwrap().id();
        assert_matches!(
            account_birthday(st.wallet().conn(), account_id),
            Ok(birthday) if birthday == st.sapling_activation_height()
        )
    }

    #[test]
    fn rewound_birthday_does_not_falsely_report_complete_recovery() {
        // Configure a prior chain state with three complete sapling subtrees plus a
        // partial frontier. The subtree roots are imported into `tree_shards` (with
        // their `subtree_end_height` populated, per the wallet invariant), but the
        // wallet has never seen a block below the chain-state height -- those notes
        // exist only as imported roots, not as `blocks` rows.
        let prior_block_hash = BlockHash([0; 32]);
        let initial_sapling_tree_size: u32 = (0x1 << 16) * 3 + 5;
        let initial_orchard_tree_size: u32 = (0x1 << 16) * 3 + 5;
        let initial_height_offset: u32 = 310;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|rng, network| {
                let sapling_activation_height =
                    network.activation_height(NetworkUpgrade::Sapling).unwrap();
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
            .with_account_having_current_birthday()
            .build();

        let sapling_activation_height = st.sapling_activation_height();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let initial_height = sapling_activation_height + initial_height_offset;

        // Generate and scan ten blocks above the imported subtree state. Each
        // block contributes one sapling output, so `blocks` contains exactly
        // `[initial_height, initial_height + 10)` with one output per row.
        st.generate_block_at(
            initial_height,
            prior_block_hash,
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(50000),
            )],
            initial_sapling_tree_size,
            initial_orchard_tree_size,
            0,
            false,
        );
        for _ in 1..10 {
            st.generate_next_block(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10000),
            );
        }
        st.scan_cached_blocks(initial_height, 10);

        let chain_tip_height = initial_height + 9;
        let recover_until_height = initial_height + 5;

        // Simulate a rewind that drops the effective birthday below every
        // height the wallet has scanned. The wallet has never scanned
        // `[sapling_activation_height, initial_height)`; any notes there
        // exist only in the imported subtree roots, so recovery cannot
        // legitimately report 100% completion.
        let progress = super::subtree_scan_progress(
            st.wallet().conn(),
            st.network(),
            ShieldedPool::Sapling,
            sapling_activation_height,
            sapling_activation_height,
            Some(recover_until_height),
            chain_tip_height,
        )
        .expect("subtree_scan_progress must not error")
        .expect("a Progress value should be returned");

        let recovery = progress
            .recovery()
            .expect("recovery progress should be reported");

        // The recovery range `[sapling_activation_height, recover_until_height)`
        // covers at least `initial_sapling_tree_size` outputs that the wallet
        // has never scanned. A correct denominator must reflect those, so
        // recovery cannot report 100% completion.
        assert!(
            recovery.numerator() < recovery.denominator(),
            "recovery wrongly reports {n}/{d} after a rewind to a birthday \
             below all scanned blocks; at least {unscanned} outputs in \
             [{birthday:?}, {first:?}) live only in imported subtree roots and \
             have never been scanned",
            n = recovery.numerator(),
            d = recovery.denominator(),
            unscanned = u64::from(initial_sapling_tree_size),
            birthday = sapling_activation_height,
            first = initial_height,
        );
    }

    /// The offset from Sapling activation at which the pool under test activates in
    /// [`progress_across_pool_activation`].
    #[cfg(feature = "orchard")]
    const POOL_ACTIVATION_OFFSET: u32 = 10;

    /// The offset from Sapling activation of the chain tip in
    /// [`progress_across_pool_activation`].
    #[cfg(feature = "orchard")]
    const CHAIN_TIP_OFFSET: u32 = POOL_ACTIVATION_OFFSET + 2;

    /// The size of the note commitment tree of the pool under test at the chain tip in
    /// [`progress_across_pool_activation`].
    #[cfg(feature = "orchard")]
    const CHAIN_TIP_TREE_SIZE: u32 = 9;

    /// Returns the progress in `pool` of a wallet that has scanned blocks on both sides of the
    /// activation of `pool`, and that holds no `pool` tree sizes for the blocks before it.
    ///
    /// - Preconditions: None.
    /// - Inputs: `upgrade` is the network upgrade that activates `pool`. `recover_until_offset`
    ///   is the offset of the recover-until height from Sapling activation, which is also the
    ///   wallet birthday.
    /// - Outputs: the progress of the wallet. The function panics if there is none.
    /// - Side effects: None.
    #[cfg(feature = "orchard")]
    fn progress_across_pool_activation(
        pool: ShieldedPool,
        upgrade: NetworkUpgrade,
        recover_until_offset: u32,
    ) -> Progress {
        const BLOCKS_BEFORE_POOL_ACTIVATION: u32 = 5;

        let default_network = TestBuilder::<(), ()>::DEFAULT_NETWORK;
        let overwinter = default_network
            .activation_height(NetworkUpgrade::Overwinter)
            .expect("the default test network activates Overwinter");
        let birthday = default_network
            .activation_height(NetworkUpgrade::Sapling)
            .expect("the default test network activates Sapling");
        let pool_activation = birthday + POOL_ACTIVATION_OFFSET;
        let network = LocalNetwork::new(&[
            (NetworkUpgrade::Overwinter, overwinter),
            (NetworkUpgrade::Sapling, birthday),
        ])
        .and_then(|network| network.activating_through(upgrade, pool_activation))
        .expect("the activation heights are in activation order");
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let value = Zatoshis::const_from_u64(10_000);
        for _ in 0..BLOCKS_BEFORE_POOL_ACTIVATION {
            st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        }
        st.scan_cached_blocks(
            birthday,
            usize::try_from(BLOCKS_BEFORE_POOL_ACTIVATION).unwrap(),
        );

        let chain_tip = birthday + CHAIN_TIP_OFFSET;
        let (orchard_tree_size, ironwood_tree_size) = match pool {
            ShieldedPool::Sapling => (0, 0),
            ShieldedPool::Orchard => (CHAIN_TIP_TREE_SIZE, 0),
            ShieldedPool::Ironwood => (0, CHAIN_TIP_TREE_SIZE),
        };
        st.generate_block_at(
            chain_tip,
            BlockHash([1; 32]),
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                value,
            )],
            BLOCKS_BEFORE_POOL_ACTIVATION,
            orchard_tree_size,
            ironwood_tree_size,
            false,
        );
        st.scan_cached_blocks(chain_tip, 1);

        // Remove the data that a wallet lacks when it scanned these blocks before the wallet
        // software supported the pool.
        let TableConstants {
            table_prefix,
            output_count_col,
            ..
        } = table_constants::<SqliteClientError>(pool).unwrap();
        let conn = st.wallet().conn();
        conn.execute(
            &format!(
                "UPDATE blocks
                 SET {table_prefix}_commitment_tree_size = NULL, {output_count_col} = NULL
                 WHERE height < :pool_activation"
            ),
            named_params! {":pool_activation": u32::from(pool_activation)},
        )
        .unwrap();
        conn.execute(
            &format!("UPDATE accounts SET birthday_{table_prefix}_tree_size = NULL"),
            [],
        )
        .unwrap();

        super::subtree_scan_progress(
            conn,
            st.network(),
            pool,
            pool_activation,
            birthday,
            Some(birthday + recover_until_offset),
            chain_tip,
        )
        .unwrap()
        .expect("the wallet has scanned the chain tip")
    }

    /// Checks progress in `pool` when recovery ends before, and after, the activation of `pool`.
    ///
    /// - Preconditions: None.
    /// - Inputs: `upgrade` is the network upgrade that activates `pool`.
    /// - Outputs: None. The function panics if a check fails.
    /// - Side effects: None.
    #[cfg(feature = "orchard")]
    fn check_progress_across_pool_activation(pool: ShieldedPool, upgrade: NetworkUpgrade) {
        let tip_tree_size = u64::from(CHAIN_TIP_TREE_SIZE);

        // The pool has no notes to recover, so all of its notes count towards scanning.
        let ends_before =
            progress_across_pool_activation(pool, upgrade, POOL_ACTIVATION_OFFSET - 1);
        let exp_ends_before = Progress::new(Ratio::new(0, tip_tree_size), Some(Ratio::new(0, 0)));
        assert_eq!(ends_before, exp_ends_before);

        // The pool is active in three blocks. Recovery includes one of them, and so the estimate
        // for recovery is a third of the notes.
        let ends_after = progress_across_pool_activation(pool, upgrade, POOL_ACTIVATION_OFFSET + 1);
        let exp_recovery_notes = tip_tree_size / 3;
        let exp_ends_after = Progress::new(
            Ratio::new(0, tip_tree_size - exp_recovery_notes),
            Some(Ratio::new(0, exp_recovery_notes)),
        );
        assert_eq!(ends_after, exp_ends_after);
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn orchard_notes_are_not_expected_before_nu5_activation() {
        check_progress_across_pool_activation(ShieldedPool::Orchard, NetworkUpgrade::Nu5);
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn ironwood_notes_are_not_expected_before_nu6_3_activation() {
        check_progress_across_pool_activation(ShieldedPool::Ironwood, NetworkUpgrade::Nu6_3);
    }

    /// Returns the progress that `get_wallet_summary` reports for a wallet that has scanned a
    /// block with one Sapling note and a block with one Ironwood note, and whose chain tip is
    /// two blocks higher.
    ///
    /// - Preconditions: None.
    /// - Inputs: `recover_until_offset` is the offset of the recover-until height from the
    ///   wallet birthday, if the wallet has a recover-until height.
    /// - Outputs: the progress. The function panics if there is no wallet summary.
    /// - Side effects: None.
    #[cfg(feature = "orchard")]
    fn progress_with_sapling_and_ironwood_notes(recover_until_offset: Option<u32>) -> Progress {
        const UNSCANNED_BLOCKS: u32 = 2;

        let mut st = TestBuilder::new()
            .with_network(ironwood_active_network())
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let birthday = st.sapling_activation_height();
        st.wallet()
            .conn()
            .execute(
                "UPDATE accounts SET recover_until_height = :recover_until_height",
                named_params! {
                    ":recover_until_height":
                        recover_until_offset.map(|offset| u32::from(birthday + offset)),
                },
            )
            .unwrap();

        let sapling_fvk = SaplingPoolTester::test_account_fvk(&st);
        let ironwood_fvk = IronwoodFvk(OrchardPoolTester::test_account_fvk(&st));
        let value = Zatoshis::const_from_u64(10_000);
        st.generate_next_block(&sapling_fvk, AddressType::DefaultExternal, value);
        let (last_scanned, _, _) =
            st.generate_next_block(&ironwood_fvk, AddressType::DefaultExternal, value);
        st.scan_cached_blocks(birthday, 2);
        st.wallet_mut()
            .update_chain_tip(last_scanned + UNSCANNED_BLOCKS)
            .unwrap();

        st.get_wallet_summary(ConfirmationsPolicy::MIN)
            .expect("the wallet has scanned blocks")
            .progress()
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn scan_progress_counts_ironwood_notes() {
        let progress = progress_with_sapling_and_ironwood_notes(None);

        // Each pool has one note in the two scanned blocks. The wallet expects one more note in
        // each pool in the two unscanned blocks.
        let exp_progress = Progress::new(Ratio::new(2, 4), Some(Ratio::new(0, 0)));
        assert_eq!(progress, exp_progress);
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn recovery_progress_counts_ironwood_notes() {
        // The recover-until height is the first unscanned block.
        let progress = progress_with_sapling_and_ironwood_notes(Some(2));

        // Each pool has one note in the blocks to recover, and the wallet has scanned both. It
        // expects one note in each pool in the two unscanned blocks.
        let exp_progress = Progress::new(Ratio::new(0, 2), Some(Ratio::new(2, 2)));
        assert_eq!(progress, exp_progress);
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn recovery_is_complete_when_every_block_to_recover_is_scanned() {
        // The number of Ironwood notes in each block. The first block is the only block to
        // recover, and it has more than its share of the notes.
        const NOTES_PER_BLOCK: [usize; 3] = [5, 1, 2];

        let mut st = TestBuilder::new()
            .with_network(ironwood_active_network())
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let birthday = st.sapling_activation_height();
        st.wallet()
            .conn()
            .execute(
                "UPDATE accounts SET recover_until_height = :recover_until_height",
                named_params! {":recover_until_height": u32::from(birthday + 1)},
            )
            .unwrap();
        let ironwood_fvk = IronwoodFvk(OrchardPoolTester::test_account_fvk(&st));
        for note_count in NOTES_PER_BLOCK {
            let outputs = vec![
                FakeCompactOutput::new(
                    ironwood_fvk.clone(),
                    AddressType::DefaultExternal,
                    Zatoshis::const_from_u64(10_000),
                );
                note_count
            ];
            st.generate_next_block_multi(&outputs);
        }

        // Scan the block to recover and the chain tip, but not the block between them.
        st.scan_cached_blocks(birthday, 1);
        st.scan_cached_blocks(birthday + 2, 1);
        let progress = st
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .progress();

        let exp_progress = Progress::new(Ratio::new(2, 3), Some(Ratio::new(5, 5)));
        assert_eq!(progress, exp_progress);
    }

    /// The size of the Ironwood note commitment tree at the birthday of the account that
    /// [`wallet_with_ironwood_notes_before_birthday`] adds.
    #[cfg(feature = "orchard")]
    const BIRTHDAY_IRONWOOD_TREE_SIZE: u32 = 1234;

    /// The number of notes that [`scan_ironwood_note_above_birthday`] leaves unscanned.
    #[cfg(feature = "orchard")]
    const UNSCANNED_IRONWOOD_NOTES: u32 = 9;

    /// Returns a wallet whose account has a birthday after Ironwood notes were added to the
    /// chain.
    ///
    /// - Preconditions: None.
    /// - Inputs: None.
    /// - Outputs: the wallet, which has scanned no blocks.
    /// - Side effects: None.
    #[cfg(feature = "orchard")]
    fn wallet_with_ironwood_notes_before_birthday() -> TestState<BlockCache, TestDb, LocalNetwork> {
        const BIRTHDAY_OFFSET: u32 = 10;

        let prior_block_hash = BlockHash([0; 32]);
        TestBuilder::new()
            .with_network(ironwood_active_network())
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|rng, network| {
                let sapling_activation =
                    network.activation_height(NetworkUpgrade::Sapling).unwrap();
                let (_, ironwood_tree) = Frontier::random_with_prior_subtree_roots(
                    rng,
                    BIRTHDAY_IRONWOOD_TREE_SIZE.into(),
                    NonZeroU8::new(ORCHARD_SHARD_HEIGHT).unwrap(),
                );
                InitialChainState {
                    chain_state: ChainState::new(
                        sapling_activation + BIRTHDAY_OFFSET - 1,
                        prior_block_hash,
                        Frontier::empty(),
                        Frontier::empty(),
                        ironwood_tree,
                    ),
                    prior_sapling_roots: vec![],
                    prior_orchard_roots: vec![],
                }
            })
            .with_account_having_current_birthday()
            .build()
    }

    /// Scans one block with one Ironwood note at the chain tip, and returns the progress.
    ///
    /// - Preconditions: `st` comes from [`wallet_with_ironwood_notes_before_birthday`], and has
    ///   scanned no blocks.
    /// - Inputs: `st` is the wallet.
    /// - Outputs: the progress. The function panics if there is no wallet summary.
    /// - Side effects: adds the block to the cache and to the wallet.
    #[cfg(feature = "orchard")]
    fn scan_ironwood_note_above_birthday(
        st: &mut TestState<BlockCache, TestDb, LocalNetwork>,
    ) -> Progress {
        let birthday = st.test_account().unwrap().birthday().height();

        // Scan only a block above the birthday block, so that the wallet can learn the tree size
        // at the birthday only from the account.
        let ironwood_fvk = IronwoodFvk(OrchardPoolTester::test_account_fvk(st));
        let chain_tip = birthday + 5;
        st.generate_block_at(
            chain_tip,
            BlockHash([1; 32]),
            &[FakeCompactOutput::new(
                &ironwood_fvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10_000),
            )],
            0,
            0,
            BIRTHDAY_IRONWOOD_TREE_SIZE + UNSCANNED_IRONWOOD_NOTES,
            false,
        );
        st.scan_cached_blocks(chain_tip, 1);

        st.get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .progress()
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn a_birthday_tree_size_known_for_one_of_two_accounts_is_used() {
        let mut st = wallet_with_ironwood_notes_before_birthday();
        let first_account = st.test_account().unwrap().id();
        let seed = SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
        let birthday = st.test_account().unwrap().birthday().clone();
        st.wallet_mut()
            .create_account("", &seed, &birthday, None)
            .unwrap();
        // An account that existed before the migration has no recorded tree size.
        st.wallet()
            .conn()
            .execute(
                "UPDATE accounts SET birthday_ironwood_tree_size = NULL WHERE uuid = :uuid",
                named_params! {":uuid": first_account.expose_uuid()},
            )
            .unwrap();

        let progress = scan_ironwood_note_above_birthday(&mut st);

        let exp_progress = Progress::new(
            Ratio::new(1, u64::from(UNSCANNED_IRONWOOD_NOTES) + 1),
            Some(Ratio::new(0, 0)),
        );
        assert_eq!(progress, exp_progress);
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn ironwood_progress_excludes_notes_before_the_birthday() {
        const REWIND_IRONWOOD_TREE_SIZE: u32 = 1000;

        let mut st = wallet_with_ironwood_notes_before_birthday();
        let birthday = st.test_account().unwrap().birthday().height();
        let account_id = st.test_account().unwrap().id();

        let progress = scan_ironwood_note_above_birthday(&mut st);

        let exp_progress = Progress::new(
            Ratio::new(1, u64::from(UNSCANNED_IRONWOOD_NOTES) + 1),
            Some(Ratio::new(0, 0)),
        );
        assert_eq!(progress, exp_progress);

        // A rewind below the birthday moves the birthday, and replaces the tree size.
        let (_, rewind_tree) = Frontier::random_with_prior_subtree_roots(
            &mut ChaChaRng::seed_from_u64(0),
            REWIND_IRONWOOD_TREE_SIZE.into(),
            NonZeroU8::new(ORCHARD_SHARD_HEIGHT).unwrap(),
        );
        let rewind_state = ChainState::new(
            birthday - 5,
            BlockHash([2; 32]),
            Frontier::empty(),
            Frontier::empty(),
            rewind_tree,
        );
        st.wallet_mut()
            .rewind_to_chain_state(rewind_state, HashSet::from([account_id]))
            .unwrap();

        let tree_size: Option<u32> = st
            .wallet()
            .conn()
            .query_row(
                "SELECT birthday_ironwood_tree_size FROM accounts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tree_size, Some(REWIND_IRONWOOD_TREE_SIZE));
    }

    #[test]
    fn rewound_birthday_recovery_denominator_includes_imported_subtrees() {
        // Same imported-subtrees + small scanned tail setup as the previous
        // rewound-birthday test. In addition to checking that recovery is
        // not falsely reported as 100% complete, this test asserts that the
        // recovery denominator accounts for the outputs of the imported
        // subtree roots that fall within the recovery range, so the ratio
        // remains meaningful across the rewind point.
        let prior_block_hash = BlockHash([0; 32]);
        let initial_sapling_tree_size: u32 = (0x1 << 16) * 3 + 5;
        let initial_orchard_tree_size: u32 = (0x1 << 16) * 3 + 5;
        let initial_height_offset: u32 = 310;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|rng, network| {
                let sapling_activation_height =
                    network.activation_height(NetworkUpgrade::Sapling).unwrap();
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
            .with_account_having_current_birthday()
            .build();

        let sapling_activation_height = st.sapling_activation_height();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let initial_height = sapling_activation_height + initial_height_offset;

        st.generate_block_at(
            initial_height,
            prior_block_hash,
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(50000),
            )],
            initial_sapling_tree_size,
            initial_orchard_tree_size,
            0,
            false,
        );
        for _ in 1..10 {
            st.generate_next_block(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10000),
            );
        }
        st.scan_cached_blocks(initial_height, 10);

        let chain_tip_height = initial_height + 9;
        let recover_until_height = initial_height + 5;

        let progress = super::subtree_scan_progress(
            st.wallet().conn(),
            st.network(),
            ShieldedPool::Sapling,
            sapling_activation_height,
            sapling_activation_height,
            Some(recover_until_height),
            chain_tip_height,
        )
        .expect("subtree_scan_progress must not error")
        .expect("a Progress value should be returned");

        let recovery = progress
            .recovery()
            .expect("recovery progress should be reported");

        // Sanity: scanned outputs cannot exceed total outputs in the recovery range.
        assert!(
            recovery.numerator() <= recovery.denominator(),
            "recovery numerator {n} exceeds denominator {d} in the \
             rewound-birthday scenario",
            n = recovery.numerator(),
            d = recovery.denominator(),
        );

        // The wallet has never scanned `[sapling_activation_height, initial_height)`,
        // which contains at least `initial_sapling_tree_size` outputs from the
        // imported subtree roots. Recovery progress must therefore not report
        // 100% complete.
        assert!(
            recovery.numerator() < recovery.denominator(),
            "recovery wrongly reports {n}/{d} after a rewind to a birthday \
             below all scanned blocks; at least {unscanned} outputs in \
             [{birthday:?}, {first:?}) live only in imported subtree roots \
             and have never been scanned",
            n = recovery.numerator(),
            d = recovery.denominator(),
            unscanned = u64::from(initial_sapling_tree_size),
            birthday = sapling_activation_height,
            first = initial_height,
        );

        // The denominator must reflect the imported subtree contents in the
        // recovery range -- otherwise the ratio is meaningless across the
        // rewind point.
        assert!(
            *recovery.denominator() >= u64::from(initial_sapling_tree_size),
            "recovery denominator {d} fails to account for the {imported} \
             outputs of the imported subtree roots that fall within \
             [{birthday:?}, {recover:?})",
            d = recovery.denominator(),
            imported = u64::from(initial_sapling_tree_size),
            birthday = sapling_activation_height,
            recover = recover_until_height,
        );
    }

    #[test]
    fn recover_until_above_chain_tip_does_not_overshoot_tip_size() {
        // Reproduces the wild scenario in which one of the wallet's accounts has
        // `recover_until_height` slightly above the current chain tip (e.g. UFVK1
        // was registered with `recover_until` a few blocks past the then chain
        // tip, and the chain hasn't yet caught up). Then `recover_until_size`
        // is computed by linear extrapolation, and because `recovery_range >
        // total_range` the integer extrapolation overshoots `tip_tree_size`.
        // The unclamped subtraction `tip_tree_size - recover_until_size` then
        // underflows in the scan denominator.
        let prior_block_hash = BlockHash([0; 32]);
        let initial_sapling_tree_size: u32 = (0x1 << 16) * 3 + 5;
        let initial_orchard_tree_size: u32 = (0x1 << 16) * 3 + 5;
        let initial_height_offset: u32 = 310;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|rng, network| {
                let sapling_activation_height =
                    network.activation_height(NetworkUpgrade::Sapling).unwrap();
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
            .with_account_having_current_birthday()
            .build();

        let sapling_activation_height = st.sapling_activation_height();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let initial_height = sapling_activation_height + initial_height_offset;

        st.generate_block_at(
            initial_height,
            prior_block_hash,
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(50000),
            )],
            initial_sapling_tree_size,
            initial_orchard_tree_size,
            0,
            false,
        );
        for _ in 1..10 {
            st.generate_next_block(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10000),
            );
        }
        st.scan_cached_blocks(initial_height, 10);

        let chain_tip_height = initial_height + 9;
        // Recover-until sits a handful of blocks *above* the chain tip, mimicking
        // the wild scenario where UFVK1's `recover_until` was set with a buffer
        // and the chain has not caught up.
        let recover_until_height = chain_tip_height + 5;

        // We expect this to return a Progress whose scan denominator has not
        // underflowed. With the current (unfixed) code, the call panics in
        // debug builds on `tip_tree_size - start_size` because the linear
        // extrapolation produces `recover_until_size > tip_tree_size`.
        let progress = super::subtree_scan_progress(
            st.wallet().conn(),
            st.network(),
            ShieldedPool::Sapling,
            sapling_activation_height,
            sapling_activation_height,
            Some(recover_until_height),
            chain_tip_height,
        )
        .expect("subtree_scan_progress must not error")
        .expect("a Progress value should be returned");

        let scan = progress.scan();

        // The scan denominator must be a sane count of outputs in the chain-tip
        // segment, never the result of a u64 underflow.
        assert!(
            *scan.denominator() <= u64::from(initial_sapling_tree_size) + 1_000,
            "scan denominator {d} appears to have underflowed (raw u64); \
             tip_tree_size and recover_until_size disagree about which is \
             upper-bound",
            d = scan.denominator(),
        );
        // And of course no ratio should report scanned > total.
        assert!(
            scan.numerator() <= scan.denominator(),
            "scan numerator {n} exceeds denominator {d}",
            n = scan.numerator(),
            d = scan.denominator(),
        );
    }

    /// `rewind_to_chain_state` must return `RewindBeyondBirthdays` when the rewind would
    /// land below every account's birthday and the caller has not provided any accounts in
    /// `reset_account_birthdays` to acknowledge the lowering.
    #[test]
    fn rewind_to_chain_state_below_all_birthdays_with_empty_reset_returns_error() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = st.test_account().unwrap().id();
        let original_birthday = st.test_account().unwrap().birthday().height();
        // Pick a target whose `new_birthday = target + 1` is strictly below every
        // account's birthday, so the safeguard fires when the caller hasn't
        // acknowledged any reset.
        let target_height = original_birthday - 10;

        let result = st.wallet_mut().rewind_to_chain_state(
            ChainState::empty(target_height, BlockHash([0; 32])),
            HashSet::new(),
        );

        assert_matches!(
            result,
            Err(RewindError::RewindBeyondBirthdays(birthdays))
                if birthdays.get(&account_id) == Some(&original_birthday)
        );
    }

    /// When the rewind target is below every account's birthday but the caller acknowledges
    /// the lowering by including the account in `reset_account_birthdays`, the rewind
    /// proceeds and the listed account's birthday is lowered to the new floor.
    #[test]
    fn rewind_to_chain_state_below_all_birthdays_with_account_in_reset_succeeds() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = st.test_account().unwrap().id();
        let original_birthday = st.test_account().unwrap().birthday().height();
        // Pick a target whose `new_birthday = target + 1` is strictly below every
        // account's birthday, so the safeguard fires when the caller hasn't
        // acknowledged any reset.
        let target_height = original_birthday - 10;

        st.wallet_mut()
            .rewind_to_chain_state(
                ChainState::empty(target_height, BlockHash([0; 32])),
                HashSet::from([account_id]),
            )
            .expect("rewind_to_chain_state should succeed when the account is in reset");

        // The account's birthday is now lowered to `target_height + 1`.
        assert_matches!(
            account_birthday(st.wallet().conn(), account_id),
            Ok(b) if b == target_height + 1
        );
    }

    /// `rewind_to_chain_state` must reject `reset_account_birthdays` containing an
    /// `AccountUuid` that does not correspond to an account in the wallet, surfacing the
    /// error via `RewindError::DataSource(CorruptedData)`.
    #[test]
    fn rewind_to_chain_state_with_unknown_uuid_in_reset_returns_data_source_error() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let original_birthday = st.test_account().unwrap().birthday().height();
        // Pick a target whose `new_birthday = target + 1` is strictly below every
        // account's birthday, so the safeguard fires when the caller hasn't
        // acknowledged any reset.
        let target_height = original_birthday - 10;

        let bogus_uuid = AccountUuid(Uuid::from_u128(0xDEADBEEF));
        let result = st.wallet_mut().rewind_to_chain_state(
            ChainState::empty(target_height, BlockHash([0; 32])),
            HashSet::from([bogus_uuid]),
        );

        assert_matches!(
            result,
            Err(RewindError::DataSource(SqliteClientError::CorruptedData(_)))
        );
    }

    /// Creates a test wallet with an account at Sapling activation and five scanned blocks
    /// containing Sapling outputs, returning the test state and the height of the first
    /// scanned block. Scanning checkpoints every pool's note commitment tree at each scanned
    /// height, so the wallet's Sapling, Orchard, and Ironwood checkpoint tables all cover
    /// heights `start..start + 5` on return.
    #[cfg(feature = "orchard")]
    fn wallet_with_scanned_blocks() -> (TestState<BlockCache, TestDb, LocalNetwork>, BlockHeight) {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let dfvk = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        let value = Zatoshis::const_from_u64(10000);
        let start_height = st.sapling_activation_height();

        st.generate_block_at(
            start_height,
            BlockHash([0; 32]),
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                value,
            )],
            0,
            0,
            0,
            false,
        );
        for _ in 1..5 {
            st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        }
        st.scan_cached_blocks(start_height, 5);

        (st, start_height)
    }

    #[cfg(feature = "orchard")]
    fn table_row_count(conn: &Connection, table: &str) -> u32 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    #[cfg(feature = "orchard")]
    fn max_block_height(conn: &Connection) -> Option<BlockHeight> {
        conn.query_row("SELECT MAX(height) FROM blocks", [], |row| {
            row.get::<_, Option<u32>>(0)
        })
        .unwrap()
        .map(BlockHeight::from)
    }

    #[cfg(feature = "orchard")]
    fn rescan_queued_from(conn: &Connection, height: BlockHeight) -> bool {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM scan_queue WHERE block_range_start = ?)",
            [u32::from(height)],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// `rewind_to_chain_state` must not report `CorruptedData` when the Ironwood tree is
    /// empty, e.g. because the `ironwood_shardtree` migration just created its tables on an
    /// upgraded wallet (mirroring how `orchard_shardtree` did before it). An empty tree holds
    /// no state the truncation must remove, so the rewind must proceed and leave the tree
    /// untouched; the missing Ironwood checkpoints are re-established by the queued rescan.
    #[test]
    #[cfg(feature = "orchard")]
    fn rewind_to_chain_state_with_empty_ironwood_tree_succeeds() {
        let (mut st, start_height) = wallet_with_scanned_blocks();

        // Simulate the post-migration state: the Ironwood tables exist but are empty, even
        // though scanning populated the Sapling (and Orchard) checkpoints.
        st.wallet()
            .conn()
            .execute_batch(
                "DELETE FROM ironwood_tree_checkpoints;
                 DELETE FROM ironwood_tree_shards;
                 DELETE FROM ironwood_tree_cap;",
            )
            .unwrap();

        let target_height = start_height + 2;
        let result = st.wallet_mut().rewind_to_chain_state(
            ChainState::empty(target_height, BlockHash([0; 32])),
            HashSet::new(),
        );
        assert_matches!(result, Ok(()));

        // The rewind actually performed the truncation: blocks above the target are gone and
        // a rescan starting just above it has been queued. The empty Ironwood tree is
        // untouched.
        assert_eq!(max_block_height(st.wallet().conn()), Some(target_height));
        assert!(rescan_queued_from(st.wallet().conn(), target_height + 1));
        assert_eq!(
            table_row_count(st.wallet().conn(), "ironwood_tree_checkpoints"),
            0
        );
        assert_eq!(
            table_row_count(st.wallet().conn(), "ironwood_tree_shards"),
            0
        );
    }

    /// `rewind_to_chain_state` must not report `CorruptedData` when the Orchard tree is
    /// empty: the Orchard arm of the per-pool truncation tolerance must behave identically
    /// to the Ironwood arm exercised by the other tests here.
    #[test]
    #[cfg(feature = "orchard")]
    fn rewind_to_chain_state_with_empty_orchard_tree_succeeds() {
        let (mut st, start_height) = wallet_with_scanned_blocks();

        // Simulate the post-migration state: the Orchard tables exist but are empty, even
        // though scanning populated the Sapling (and Ironwood) checkpoints.
        st.wallet()
            .conn()
            .execute_batch(
                "DELETE FROM orchard_tree_checkpoints;
                 DELETE FROM orchard_tree_shards;
                 DELETE FROM orchard_tree_cap;",
            )
            .unwrap();

        let target_height = start_height + 2;
        let result = st.wallet_mut().rewind_to_chain_state(
            ChainState::empty(target_height, BlockHash([0; 32])),
            HashSet::new(),
        );
        assert_matches!(result, Ok(()));

        assert_eq!(max_block_height(st.wallet().conn()), Some(target_height));
        assert_eq!(
            table_row_count(st.wallet().conn(), "orchard_tree_checkpoints"),
            0
        );
    }

    /// An Ironwood tree with checkpoints both above and below the truncation height but none
    /// at it cannot be truncated to that height consistently, so the rewind must fail with
    /// `DivergedCheckpoints` naming the Ironwood pool and the truncation height.
    #[test]
    #[cfg(feature = "orchard")]
    fn rewind_to_chain_state_with_straddling_ironwood_checkpoints_errors() {
        let (mut st, start_height) = wallet_with_scanned_blocks();
        let target_height = start_height + 2;

        // Remove just the Ironwood checkpoint at the target height, leaving checkpoint rows
        // both above and below it in place. The Ironwood checkpoint coverage now genuinely
        // diverges from Sapling's.
        st.wallet()
            .conn()
            .execute(
                "DELETE FROM ironwood_tree_checkpoints WHERE checkpoint_id = ?",
                [u32::from(target_height)],
            )
            .unwrap();

        let result = st.wallet_mut().rewind_to_chain_state(
            ChainState::empty(target_height, BlockHash([0; 32])),
            HashSet::new(),
        );

        assert_matches!(
            result,
            Err(RewindError::DataSource(
                SqliteClientError::DivergedCheckpoints {
                    pool: ShieldedPool::Ironwood,
                    height,
                }
            )) if height == target_height
        );
    }

    /// `rewind_to_chain_state` must not report `CorruptedData` when the Ironwood tree is
    /// non-empty but lags the truncation height: the state of a wallet whose NU6.3 rescan has
    /// begun backfilling Ironwood from activation but has not yet reached the rewind target.
    /// A lagging tree holds no state above the truncation height, so the rewind must proceed
    /// and preserve the tree's existing (below-target) data, which no rescan would re-create.
    #[test]
    #[cfg(feature = "orchard")]
    fn rewind_to_chain_state_with_lagging_ironwood_tree_succeeds() {
        let (mut st, start_height) = wallet_with_scanned_blocks();

        // Simulate an in-progress NU6.3 rescan: truncate *only* the Ironwood tree back to an
        // early checkpoint, so both its checkpoint and shard rows lag behind Sapling and
        // Orchard (which remain scanned to the tip).
        let ironwood_lag_height = start_height + 1;
        st.wallet_mut()
            .with_ironwood_tree_mut(|tree| {
                assert!(tree.truncate_to_checkpoint(&ironwood_lag_height)?);
                Ok::<_, ShardTreeError<crate::wallet::commitment_tree::Error>>(())
            })
            .unwrap();

        let target_height = start_height + 2;
        let result = st.wallet_mut().rewind_to_chain_state(
            ChainState::empty(target_height, BlockHash([0; 32])),
            HashSet::new(),
        );
        assert_matches!(result, Ok(()));

        // Blocks were truncated to the target, and the lagging Ironwood tree's data below
        // the target was preserved.
        assert_eq!(max_block_height(st.wallet().conn()), Some(target_height));
        assert_eq!(
            st.wallet()
                .conn()
                .query_row(
                    "SELECT MAX(checkpoint_id) FROM ironwood_tree_checkpoints",
                    [],
                    |row| row.get::<_, Option<u32>>(0),
                )
                .unwrap()
                .map(BlockHeight::from),
            Some(ironwood_lag_height),
        );
    }

    /// `rewind_to_chain_state` must not report `CorruptedData` when every Ironwood checkpoint
    /// lies *above* the rewind target: the state of an upgraded wallet whose post-migration
    /// rescan has so far only scanned tip-priority blocks near the chain tip. The truncation
    /// empties the Ironwood tree (its entire scanned contents postdate the target, and this
    /// wallet holds no completed subtree roots — for those, see
    /// `rewind_preserves_ironwood_subtree_roots_at_or_below_target`), and the queued rescan
    /// re-creates it.
    #[test]
    #[cfg(feature = "orchard")]
    fn rewind_to_chain_state_with_tip_only_ironwood_tree_empties_it() {
        let (mut st, start_height) = wallet_with_scanned_blocks();
        let target_height = start_height + 2;

        // Simulate the state after a tip-priority rescan on a freshly-migrated wallet: the
        // Ironwood table retains checkpoints only above the rewind target.
        st.wallet()
            .conn()
            .execute(
                "DELETE FROM ironwood_tree_checkpoints WHERE checkpoint_id <= ?",
                [u32::from(target_height)],
            )
            .unwrap();

        let result = st.wallet_mut().rewind_to_chain_state(
            ChainState::empty(target_height, BlockHash([0; 32])),
            HashSet::new(),
        );
        assert_matches!(result, Ok(()));

        // The Ironwood tree was emptied (no checkpoint at or below the target exists to
        // truncate to), and the rescan that re-creates it has been queued.
        assert_eq!(max_block_height(st.wallet().conn()), Some(target_height));
        assert!(rescan_queued_from(st.wallet().conn(), target_height + 1));
        assert_eq!(
            table_row_count(st.wallet().conn(), "ironwood_tree_checkpoints"),
            0
        );
        assert_eq!(
            table_row_count(st.wallet().conn(), "ironwood_tree_shards"),
            0
        );
        assert_eq!(table_row_count(st.wallet().conn(), "ironwood_tree_cap"), 0);
    }

    /// A rewind that would discard a pool tree's scanned state is refused when the pool has
    /// notes with recorded witness positions at or below the rewind target, since the
    /// requeued rescan would not re-create their witness data. This is a valid wallet state,
    /// not corruption, so it must surface as `RequestedRewindInvalid` rather than
    /// `CorruptedData`.
    #[test]
    #[cfg(feature = "orchard")]
    fn rewind_to_chain_state_with_witness_destroying_truncation_errors() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        // Pay the wallet's own account so that scanning records a Sapling note with a
        // witness position at `start_height`.
        let dfvk = st.test_account_sapling().unwrap().clone();
        let value = Zatoshis::const_from_u64(10000);
        let start_height = st.sapling_activation_height();
        st.generate_block_at(
            start_height,
            BlockHash([0; 32]),
            &[FakeCompactOutput::new(
                &dfvk,
                AddressType::DefaultExternal,
                value,
            )],
            0,
            0,
            0,
            false,
        );
        for _ in 1..5 {
            st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        }
        st.scan_cached_blocks(start_height, 5);

        // Leave the Sapling tree with checkpoints only above the rewind target, so the
        // rewind would have to discard its scanned state — including the witness of the
        // note received at `start_height`.
        let target_height = start_height + 2;
        st.wallet()
            .conn()
            .execute(
                "DELETE FROM sapling_tree_checkpoints WHERE checkpoint_id <= ?",
                [u32::from(target_height)],
            )
            .unwrap();

        let result = st.wallet_mut().rewind_to_chain_state(
            ChainState::empty(target_height, BlockHash([0; 32])),
            HashSet::new(),
        );

        assert_matches!(
            result,
            Err(RewindError::DataSource(
                SqliteClientError::RequestedRewindInvalid { .. }
            ))
        );
    }

    /// When a truncation must discard a pool tree's scanned state, roots of subtrees
    /// completed at or below the truncation height (as downloaded during fast sync) are
    /// preserved: discarding them would leave the wallet unable to construct witnesses
    /// spanning those subtrees until they had been re-downloaded.
    #[test]
    #[cfg(feature = "orchard")]
    fn rewind_preserves_ironwood_subtree_roots_at_or_below_target() {
        let (mut st, start_height) = wallet_with_scanned_blocks();
        let target_height = start_height + 2;

        // Simulate the post-migration state, then a fast-sync download of the root of a
        // subtree completed at or below the rewind target, followed by a tip-priority rescan
        // that has established a checkpoint only above the target.
        st.wallet()
            .conn()
            .execute_batch(
                "DELETE FROM ironwood_tree_checkpoints;
                 DELETE FROM ironwood_tree_shards;
                 DELETE FROM ironwood_tree_cap;",
            )
            .unwrap();
        st.wallet_mut()
            .put_ironwood_subtree_roots(
                0,
                &[CommitmentTreeRoot::from_parts(
                    start_height,
                    MerkleHashOrchard::empty_leaf(),
                )],
            )
            .unwrap();
        st.wallet()
            .conn()
            .execute(
                "INSERT INTO ironwood_tree_checkpoints (checkpoint_id, position)
                 VALUES (?, NULL)",
                [u32::from(target_height + 1)],
            )
            .unwrap();

        let result = st.wallet_mut().rewind_to_chain_state(
            ChainState::empty(target_height, BlockHash([0; 32])),
            HashSet::new(),
        );
        assert_matches!(result, Ok(()));

        // The above-target checkpoint is gone, but the completed subtree root (and the cap
        // built from it) survives the reset.
        assert_eq!(
            table_row_count(st.wallet().conn(), "ironwood_tree_checkpoints"),
            0
        );
        assert_eq!(
            st.wallet()
                .conn()
                .query_row(
                    "SELECT shard_index, subtree_end_height, root_hash IS NOT NULL
                     FROM ironwood_tree_shards",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, u64>(0)?,
                            row.get::<_, u32>(1)?,
                            row.get::<_, bool>(2)?,
                        ))
                    },
                )
                .unwrap(),
            (0, u32::from(start_height), true),
        );
        assert_eq!(table_row_count(st.wallet().conn(), "ironwood_tree_cap"), 1);
    }

    /// `truncate_to_height` applies the same per-pool truncation tolerances as
    /// `rewind_to_chain_state` (via `select_truncation_height`), so a wallet state that the
    /// rewind path tolerates must not remain wedged when truncating via this entry point.
    #[test]
    #[cfg(feature = "orchard")]
    fn truncate_to_height_with_tip_only_ironwood_tree_empties_it() {
        let (mut st, start_height) = wallet_with_scanned_blocks();
        let target_height = start_height + 2;

        st.wallet()
            .conn()
            .execute(
                "DELETE FROM ironwood_tree_checkpoints WHERE checkpoint_id <= ?",
                [u32::from(target_height)],
            )
            .unwrap();

        let result = st.wallet_mut().truncate_to_height(target_height);
        assert_matches!(result, Ok(h) if h == target_height);

        assert_eq!(max_block_height(st.wallet().conn()), Some(target_height));
        assert_eq!(
            table_row_count(st.wallet().conn(), "ironwood_tree_checkpoints"),
            0
        );
        assert_eq!(
            table_row_count(st.wallet().conn(), "ironwood_tree_shards"),
            0
        );
    }

    /// Number of blocks scanned after the block containing the note in the settled-height
    /// truncation tests.
    const SETTLED_HEIGHT_TEST_BLOCKS_AFTER_NOTE: u32 = 9;
    /// Height offset, from the note's block, of the truncation in the settled-height tests.
    const SETTLED_HEIGHT_TEST_TRUNCATION_OFFSET: u32 = 5;

    /// Builds a wallet holding one Sapling note, with a scanned run of blocks after it, and sets
    /// the note's settled height to the last scanned block. Returns the note's block height and
    /// that settled height.
    fn wallet_with_settled_note() -> (
        TestState<BlockCache, TestDb, LocalNetwork>,
        BlockHeight,
        BlockHeight,
    ) {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let (note_height, _, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
        for _ in 0..SETTLED_HEIGHT_TEST_BLOCKS_AFTER_NOTE {
            st.generate_empty_block();
        }
        st.scan_cached_blocks(
            note_height,
            SETTLED_HEIGHT_TEST_BLOCKS_AFTER_NOTE as usize + 1,
        );

        // The wallet has scanned every block through `settled_height`, so this value satisfies
        // the settled-height invariant. The scan sets a lower value, because the note's shard is
        // not complete and the note is above the pruning floor.
        let settled_height = note_height + SETTLED_HEIGHT_TEST_BLOCKS_AFTER_NOTE;
        st.wallet()
            .conn()
            .execute(
                "UPDATE sapling_received_notes SET witness_settled_height = ?",
                [u32::from(settled_height)],
            )
            .unwrap();

        (st, note_height, settled_height)
    }

    /// Returns the settled height of every received note of every pool.
    fn settled_heights(conn: &Connection) -> Vec<Option<BlockHeight>> {
        let mut heights = vec![];
        for table in [
            "sapling_received_notes",
            "orchard_received_notes",
            "ironwood_received_notes",
        ] {
            let mut stmt = conn
                .prepare(&format!("SELECT witness_settled_height FROM {table}"))
                .unwrap();
            let rows = stmt
                .query_map([], |row| row.get::<_, Option<u32>>(0))
                .unwrap();
            for row in rows {
                heights.push(row.unwrap().map(BlockHeight::from));
            }
        }
        heights
    }

    /// A truncation leaves no note with a settled height above the truncation height.
    #[test]
    fn truncate_to_height_clears_settled_heights_above_truncation() {
        let (mut st, note_height, settled_height) = wallet_with_settled_note();
        let truncation_height = note_height + SETTLED_HEIGHT_TEST_TRUNCATION_OFFSET;
        assert!(settled_height > truncation_height);

        let result = st.wallet_mut().truncate_to_height(truncation_height);
        assert_matches!(result, Ok(h) if h == truncation_height);

        let heights = settled_heights(st.wallet().conn());
        assert!(!heights.is_empty());
        assert!(
            heights
                .iter()
                .all(|h| h.is_none_or(|h| h <= truncation_height)),
            "settled heights after truncation to {truncation_height}: {heights:?}"
        );
    }

    /// A truncation inside a transaction that fails changes no settled height and no block.
    #[test]
    fn truncate_to_height_rolls_back_settled_heights_on_error() {
        let (mut st, note_height, settled_height) = wallet_with_settled_note();
        let truncation_height = note_height + SETTLED_HEIGHT_TEST_TRUNCATION_OFFSET;
        let heights_before = settled_heights(st.wallet().conn());
        assert_eq!(heights_before, vec![Some(settled_height)]);
        let tip_before = chain_tip_height(st.wallet().conn()).unwrap();

        let result: Result<(), SqliteClientError> =
            st.wallet_mut().db_mut().transactionally(|wdb| {
                wdb.truncate_to_height(truncation_height)?;
                // Fail after the truncation; everything in this transaction must roll back.
                Err(SqliteClientError::AccountUnknown)
            });
        assert_matches!(result, Err(SqliteClientError::AccountUnknown));

        assert_eq!(settled_heights(st.wallet().conn()), heights_before);
        assert_eq!(chain_tip_height(st.wallet().conn()).unwrap(), tip_before);
    }

    /// The name of the received-note table for a pool, written out rather than derived from
    /// `table_constants`, so that these tests do not assert through the same mapping the code
    /// under test uses.
    fn received_notes_table(pool: ShieldedPool) -> &'static str {
        match pool {
            ShieldedPool::Sapling => "sapling_received_notes",
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard => "orchard_received_notes",
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood => "ironwood_received_notes",
            #[cfg(not(feature = "orchard"))]
            other => panic!("pool {other:?} is unsupported without the `orchard` feature"),
        }
    }

    /// Reproduces the state a wallet is left in when it scans a note before it can link the
    /// transaction's spends to itself: one transaction, one received note recorded with
    /// `is_change = 0` under `key_scope`, and one `sent_notes` row recording that
    /// `funding_account` paid for the transaction.
    ///
    /// Returns the row id of the transaction.
    fn seed_unflagged_received_note(
        conn: &rusqlite::Connection,
        pool: ShieldedPool,
        receiving_account: i64,
        funding_account: i64,
        key_scope: KeyScope,
    ) -> i64 {
        // Placeholders for columns the repair statement never reads. They exist only to
        // satisfy the tables' NOT NULL constraints, so any well-formed value will do.
        const TX_ROW_ID: i64 = 1;
        const TXID: [u8; 32] = [7; 32];
        const OBSERVED_HEIGHT: i64 = 0;
        const OUTPUT_INDEX: i64 = 0;
        const DIVERSIFIER: [u8; 11] = [0; 11];
        const NOTE_VALUE_ZATS: i64 = 1;
        const NOTE_COMPONENT: [u8; 32] = [0; 32];
        // `orchard_received_notes.note_version` defaults, but the Ironwood column does not,
        // so it is supplied explicitly for both.
        #[cfg(feature = "orchard")]
        const NOTE_VERSION: i64 = 2;
        // The pool a `sent_notes` row is attributed to is irrelevant here: the repair
        // statement correlates on transaction and account only.
        const SENT_OUTPUT_POOL: i64 = 0;

        conn.execute(
            "INSERT INTO transactions (id_tx, txid, min_observed_height)
             VALUES (:id_tx, :txid, :min_observed_height)",
            named_params! {
                ":id_tx": TX_ROW_ID,
                ":txid": &TXID[..],
                ":min_observed_height": OBSERVED_HEIGHT,
            },
        )
        .unwrap();

        match pool {
            ShieldedPool::Sapling => {
                conn.execute(
                    "INSERT INTO sapling_received_notes
                     (transaction_id, output_index, account_id, diversifier, value, rcm,
                      is_change, recipient_key_scope)
                     VALUES (:tx, :output_index, :account, :diversifier, :value,
                             :note_component, :is_change, :key_scope)",
                    named_params! {
                        ":tx": TX_ROW_ID,
                        ":output_index": OUTPUT_INDEX,
                        ":account": receiving_account,
                        ":diversifier": &DIVERSIFIER[..],
                        ":value": NOTE_VALUE_ZATS,
                        ":note_component": &NOTE_COMPONENT[..],
                        ":is_change": false,
                        ":key_scope": key_scope.encode(),
                    },
                )
                .unwrap();
            }
            // Ironwood notes are Orchard-shaped, so the two tables take the same columns.
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard | ShieldedPool::Ironwood => {
                conn.execute(
                    &format!(
                        "INSERT INTO {} (transaction_id, action_index, account_id, diversifier,
                                         value, rho, rseed, note_version, is_change,
                                         recipient_key_scope)
                         VALUES (:tx, :output_index, :account, :diversifier, :value,
                                 :note_component, :note_component, :note_version, :is_change,
                                 :key_scope)",
                        received_notes_table(pool)
                    ),
                    named_params! {
                        ":tx": TX_ROW_ID,
                        ":output_index": OUTPUT_INDEX,
                        ":account": receiving_account,
                        ":diversifier": &DIVERSIFIER[..],
                        ":value": NOTE_VALUE_ZATS,
                        ":note_component": &NOTE_COMPONENT[..],
                        ":note_version": NOTE_VERSION,
                        ":is_change": false,
                        ":key_scope": key_scope.encode(),
                    },
                )
                .unwrap();
            }
            #[cfg(not(feature = "orchard"))]
            other => panic!("pool {other:?} is unsupported without the `orchard` feature"),
        }

        conn.execute(
            "INSERT INTO sent_notes
             (transaction_id, output_pool, output_index, from_account_id, value)
             VALUES (:tx, :output_pool, :output_index, :from_account, :value)",
            named_params! {
                ":tx": TX_ROW_ID,
                ":output_pool": SENT_OUTPUT_POOL,
                ":output_index": OUTPUT_INDEX,
                ":from_account": funding_account,
                ":value": NOTE_VALUE_ZATS,
            },
        )
        .unwrap();

        TX_ROW_ID
    }

    fn only_account_id(conn: &rusqlite::Connection) -> i64 {
        conn.query_row("SELECT id FROM accounts", [], |row| row.get::<_, i64>(0))
            .unwrap()
    }

    fn is_change(conn: &rusqlite::Connection, pool: ShieldedPool) -> bool {
        conn.query_row(
            &format!("SELECT is_change FROM {}", received_notes_table(pool)),
            [],
            |row| row.get::<_, bool>(0),
        )
        .unwrap()
    }

    /// A note received on the account's internal address, in a transaction that same account
    /// funded, is change. The wallet cannot always know this when the note is first recorded,
    /// because linking the transaction's spends requires the spent notes to already be
    /// present, so `flag_previously_received_change` back-fills the classification when the
    /// `sent_notes` rows are written.
    ///
    /// This must hold for every pool that has a received-note table. A pool left out of the
    /// repair keeps the wrong classification forever, since `is_change` is only ever raised
    /// and nothing revisits the row: the note is then reported as an ordinary received output
    /// by `v_transactions` and `v_tx_outputs`, which surfaces the account's own change to the
    /// user as a recipient of their own transaction.
    fn assert_internal_scope_note_becomes_change(pool: ShieldedPool) {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = only_account_id(st.wallet().conn());
        let tx = st.wallet_mut().conn_mut().transaction().unwrap();

        let tx_row_id =
            seed_unflagged_received_note(&tx, pool, account_id, account_id, KeyScope::INTERNAL);
        assert!(
            !is_change(&tx, pool),
            "{pool:?}: precondition, the note starts out unflagged"
        );

        flag_previously_received_change(&tx, TxRef(tx_row_id)).unwrap();

        assert!(
            is_change(&tx, pool),
            "{pool:?}: an internal-scope note in a self-funded transaction must be flagged \
             as change"
        );
    }

    #[test]
    fn flags_previously_received_sapling_change() {
        assert_internal_scope_note_becomes_change(ShieldedPool::Sapling);
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn flags_previously_received_orchard_change() {
        assert_internal_scope_note_becomes_change(ShieldedPool::Orchard);
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn flags_previously_received_ironwood_change() {
        assert_internal_scope_note_becomes_change(ShieldedPool::Ironwood);
    }

    /// The repair is restricted to the internal key scope. A note received on the account's
    /// external address is a payment the user made to themselves, not change, even though the
    /// same account funded the transaction, and it must keep its classification so that it
    /// remains visible as an output of the transaction.
    #[test]
    #[cfg(feature = "orchard")]
    fn does_not_flag_external_scope_notes_as_change() {
        let pool = ShieldedPool::Ironwood;
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let account_id = only_account_id(st.wallet().conn());
        let tx = st.wallet_mut().conn_mut().transaction().unwrap();

        let tx_row_id =
            seed_unflagged_received_note(&tx, pool, account_id, account_id, KeyScope::EXTERNAL);

        flag_previously_received_change(&tx, TxRef(tx_row_id)).unwrap();

        assert!(
            !is_change(&tx, pool),
            "an external-scope note must not be reclassified as change"
        );
    }

    /// A ZIP 318 classification write must name a transaction that exists.
    ///
    /// `UPDATE ... WHERE id_tx = ?` matching no row is not a SQLite error, so without an explicit
    /// row-count check this reports success having written nothing. That failure is invisible
    /// afterwards: the transaction reads as the "not classified" default, which is exactly the
    /// value a transaction nothing ever looked at reads as. The whole point of that code being a
    /// real value rather than NULL is to keep "we never looked" distinct from "we looked and it is
    /// not a migration transaction", and a silently dropped write collapses the two.
    #[test]
    fn put_zip318_classification_rejects_an_unknown_transaction() {
        // Placeholders for columns this never reads; they exist to satisfy the table's NOT NULL
        // constraints, so any well-formed value will do.
        const TXID: [u8; 32] = [7; 32];
        const OBSERVED_HEIGHT: i64 = 0;

        const PRESENT: i64 = 1;
        /// A row id no transaction has, standing in for a `TxRef` that has outlived its row.
        const ABSENT: i64 = 404;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let conn = st.wallet_mut().conn_mut();
        conn.execute(
            "INSERT INTO transactions (id_tx, txid, min_observed_height)
             VALUES (:id_tx, :txid, :min_observed_height)",
            named_params! {
                ":id_tx": PRESENT,
                ":txid": &TXID[..],
                ":min_observed_height": OBSERVED_HEIGHT,
            },
        )
        .unwrap();

        let classification = Zip318Classification::Conforms(Zip318TxKind::Transfer);

        // Control: naming a row that exists writes it, so the rejection below is about the missing
        // row and not about the write path being broken outright.
        put_zip318_classification(conn, TxRef(PRESENT), classification).unwrap();
        let stored: i64 = conn
            .query_row(
                "SELECT zip318_kind FROM transactions WHERE id_tx = :id_tx",
                named_params! { ":id_tx": PRESENT },
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            stored,
            classification.to_code(),
            "naming an existing transaction records the classification",
        );

        // Re-classifying a transaction that is ALREADY classified must remain allowed, and this is
        // the case the row-count check is most at risk of breaking. Both writers into this column
        // legitimately run over the same row: proving classifies a migration transaction when it
        // stores it, and the enhance path re-derives the same answer once it mines. A check that
        // counted rows whose value actually changed rather than rows matched would reject that
        // second, identical write as if it had named a missing transaction.
        put_zip318_classification(conn, TxRef(PRESENT), classification)
            .expect("re-writing an unchanged classification is not a missing row");

        // The same holds when the value does change, which is what a re-classification looks like
        // when the later writer has strictly more evidence than the earlier one.
        let refined = Zip318Classification::Nonconforming;
        put_zip318_classification(conn, TxRef(PRESENT), refined)
            .expect("re-writing a different classification is not a missing row");
        let stored: i64 = conn
            .query_row(
                "SELECT zip318_kind FROM transactions WHERE id_tx = :id_tx",
                named_params! { ":id_tx": PRESENT },
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            stored,
            refined.to_code(),
            "the later classification replaces the earlier one",
        );

        assert_matches!(
            put_zip318_classification(conn, TxRef(ABSENT), classification),
            Err(SqliteClientError::CorruptedData(_))
        );
    }

    /// A transaction's outputs may be received into several of the wallet's accounts, and into
    /// none of them. The sending account's row in `v_transactions` must report what that account
    /// actually spent and received, once, however many recipients the transaction has.
    ///
    /// Account 1 spends its single note to pay account 2, account 3, and an address outside the
    /// wallet. The subquery that counts the notes the wallet created groups them, and grouping
    /// them by the receiving account rather than the sending one emits one row per distinct
    /// recipient account (outputs the wallet does not receive forming a group of their own); the
    /// outer join then multiplies every aggregate of the sending account's row by the number of
    /// those groups. Three groups make a threefold total, which no rounding or off-by-one can
    /// account for.
    #[test]
    fn v_transactions_totals_do_not_scale_with_the_recipient_account_count() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .build();

        // Three accounts in one wallet, so that payments between them are payments the wallet
        // sees both halves of.
        let seed = Secret::new(vec![0u8; 32]);
        let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
        let (account1, usk1) = st
            .wallet_mut()
            .create_account("account1", &seed, &birthday, None)
            .unwrap();
        let dfvk1 = SaplingPoolTester::sk_to_fvk(SaplingPoolTester::usk_to_sk(&usk1));
        let (account2, usk2) = st
            .wallet_mut()
            .create_account("account2", &seed, &birthday, None)
            .unwrap();
        let dfvk2 = SaplingPoolTester::sk_to_fvk(SaplingPoolTester::usk_to_sk(&usk2));
        let (account3, usk3) = st
            .wallet_mut()
            .create_account("account3", &seed, &birthday, None)
            .unwrap();
        let dfvk3 = SaplingPoolTester::sk_to_fvk(SaplingPoolTester::usk_to_sk(&usk3));

        // Fund account 1 with exactly one note, so that the spent total the view reports is a
        // value no arithmetic over several notes could coincidentally produce.
        let note_value = Zatoshis::const_from_u64(200_000);
        let (h, _, _) = st.generate_next_block(&dfvk1, AddressType::DefaultExternal, note_value);
        st.scan_cached_blocks(h, 1);
        assert_eq!(st.get_total_balance(account1), note_value);

        // One transaction paying three recipients: two of the wallet's own accounts and one
        // address the wallet does not hold. None of the three outputs is change, so all three
        // survive into the sent-note subquery, in three distinct groups.
        let to_account2 = Zatoshis::const_from_u64(20_000);
        let to_account3 = Zatoshis::const_from_u64(30_000);
        let to_external = Zatoshis::const_from_u64(40_000);
        let external = SaplingPoolTester::sk_default_address(&SaplingPoolTester::sk(&[0xf5; 32]));
        let request = TransactionRequest::new(vec![
            Payment::without_memo(
                SaplingPoolTester::fvk_default_address(&dfvk2).to_zcash_address(st.network()),
                to_account2,
            ),
            Payment::without_memo(
                SaplingPoolTester::fvk_default_address(&dfvk3).to_zcash_address(st.network()),
                to_account3,
            ),
            Payment::without_memo(external.to_zcash_address(st.network()), to_external),
        ])
        .unwrap();

        let change_strategy = single_output_change_strategy(
            StandardFeeRule::Zip317,
            None,
            SaplingPoolTester::SHIELDED_PROTOCOL,
        );
        let input_selector = GreedyInputSelector::new();
        let txid = st
            .spend(
                &input_selector,
                &change_strategy,
                &usk1,
                request,
                OvkPolicy::Sender,
                ConfirmationsPolicy::MIN,
            )
            .unwrap()[0];

        let (h, _) = st.generate_next_block_including(txid);
        st.scan_cached_blocks(h, 1);

        let history = st.wallet().get_tx_history().unwrap();
        let row_for = |account| {
            history
                .iter()
                .find(|tx| tx.txid() == txid && tx.account_id() == &account)
                .unwrap_or_else(|| panic!("{account:?} has a row for the transaction"))
        };
        let sender = row_for(account1);

        // The one funding note, counted once.
        assert_eq!(sender.total_spent(), note_value);
        assert_eq!(sender.spent_note_count(), 1);

        // The three outputs the wallet created for a recipient address, counted once each.
        assert_eq!(sender.sent_note_count(), 3);

        // Everything the transaction did not pay out or spend on the fee returns to account 1
        // as change, and change is all it receives.
        let fee = sender
            .fee_paid()
            .expect("the wallet created the transaction");
        let paid_out = (to_account2 + to_account3 + to_external + fee).unwrap();
        assert!(sender.has_change());
        assert_eq!(sender.received_note_count(), 0);
        assert_eq!(
            sender.total_received(),
            (note_value - paid_out).unwrap(),
            "the change returned to the sending account, counted once",
        );
        assert_eq!(sender.account_value_delta(), -ZatBalance::from(paid_out));

        // The recipient accounts' own rows are unaffected: each spent nothing and received the
        // payment made to it.
        for (account, paid) in [(account2, to_account2), (account3, to_account3)] {
            let recipient = row_for(account);
            assert_eq!(recipient.total_spent(), Zatoshis::ZERO);
            assert_eq!(recipient.total_received(), paid);
            assert_eq!(recipient.received_note_count(), 1);
        }
    }

    /// Properties of [`get_next_available_address`] for requests that allow a transparent
    /// receiver.
    ///
    /// [`get_next_available_address`]: super::get_next_available_address
    #[cfg(feature = "transparent-inputs")]
    pub(crate) mod transparent_requests {
        use std::collections::BTreeSet;

        use proptest::{
            array::uniform32, collection::vec, prelude::*, strategy::ValueTree,
            test_runner::TestRunner,
        };
        use rusqlite::named_params;
        use transparent::address::TransparentAddress;
        use zcash_address::unified::{
            Encoding as _, Ivk, Revision, Uitem, Uivk, Zip273Receiver, Zip273Receivers,
            Zip273Scheme,
        };
        use zcash_client_backend::data_api::{
            Account as _, AccountBirthday, AccountPurpose, AccountSource, ChangeReceivers,
            WalletWrite,
            chain::ChainState,
            testing::{TestBuilder, TestState},
        };
        use zcash_keys::{
            address::TransparentReceiver,
            keys::{
                AddressGenerationError, UnifiedAddressRequest, UnifiedFullViewingKey,
                UnifiedIncomingViewingKey,
                testing::{arb_transparent_allowing_request, arb_unified_spending_key},
                transparent::{
                    IncomingViewingKey as _, NonHardenedChildIndex, TransparentKeyScope,
                },
            },
        };
        use zcash_primitives::block::BlockHash;
        use zcash_protocol::{
            PoolType,
            consensus::{Network, NetworkType, Parameters as _},
            local_consensus::LocalNetwork,
        };

        use crate::{
            AccountUuid, GapLimits,
            error::SqliteClientError,
            testing::db::{TestDb, TestDbFactory, test_clock},
            wallet::{
                ViewingKey, add_account, encoding::KeyScope, get_account_ref,
                get_next_available_address,
            },
        };

        /// Returns a test state without accounts, and a birthday at the height just below
        /// Sapling activation.
        pub(crate) fn test_state() -> (TestState<(), TestDb, LocalNetwork>, AccountBirthday) {
            let st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .build();
            let birthday = AccountBirthday::from_parts(
                ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
                None,
            );
            (st, birthday)
        }

        /// Draws one value from `strategy`, for a fixture that a whole property shares.
        fn draw<S: Strategy>(strategy: S) -> S::Value {
            strategy
                .new_tree(&mut TestRunner::default())
                .expect("the strategy generates a value")
                .current()
        }

        /// Asserts that an account whose key has only a transparent item serves any sequence
        /// of requests that allow a transparent receiver from the transparent issue window.
        ///
        /// Call `i` returns the `i`-th unexposed index of the issue window, which is `[0, W)`
        /// since no payment is settled, with `derive(index)` as its transparent receiver. Once
        /// those indices are used, a call returns [`SqliteClientError::ReachedGapLimit`] at the
        /// window end. Each case runs in a transaction that is rolled back.
        pub(crate) fn check_transparent_only_issuance(
            st: &TestState<(), TestDb, LocalNetwork>,
            account_uuid: AccountUuid,
            derive: impl Fn(NonHardenedChildIndex) -> TransparentAddress,
        ) {
            let gap_limits = GapLimits::default();
            let window_len = gap_limits.external().get();
            let max_calls = usize::try_from(window_len).unwrap() + 1;
            TestRunner::default()
                .run(
                    &vec(arb_transparent_allowing_request(), 1..=max_calls),
                    |requests| {
                        let tx = st.wallet().db().conn.unchecked_transaction().unwrap();
                        let account_ref = get_account_ref(&tx, account_uuid).unwrap();
                        let exposed: BTreeSet<u32> = tx
                            .prepare(
                                "SELECT transparent_child_index FROM addresses
                                 WHERE account_id = :account_id AND key_scope = :key_scope
                                 AND exposed_at_height IS NOT NULL
                                 AND transparent_child_index IS NOT NULL",
                            )
                            .unwrap()
                            .query_map(
                                named_params![
                                    ":account_id": account_ref.0,
                                    ":key_scope": KeyScope::EXTERNAL.encode(),
                                ],
                                |row| row.get(0),
                            )
                            .unwrap()
                            .collect::<Result<_, _>>()
                            .unwrap();
                        let mut exp_indices = (0..window_len).filter(|i| !exposed.contains(i));

                        for request in requests {
                            let result = get_next_available_address(
                                &tx,
                                st.network(),
                                &test_clock(),
                                account_uuid,
                                request,
                                &gap_limits,
                            );
                            match exp_indices.next() {
                                Some(exp_index) => {
                                    let (ua, j) = result
                                        .map_err(|e| {
                                            TestCaseError::fail(format!("{request:?}: {e:?}"))
                                        })?
                                        .expect("the account exists");
                                    let index = NonHardenedChildIndex::try_from(j).unwrap();
                                    prop_assert_eq!(index.index(), exp_index);
                                    prop_assert_eq!(
                                        ua.transparent().and_then(TransparentReceiver::legacy),
                                        Some(&derive(index))
                                    );
                                }
                                None => prop_assert!(
                                    matches!(
                                        result,
                                        Err(SqliteClientError::ReachedGapLimit(
                                            TransparentKeyScope::EXTERNAL,
                                            end,
                                        )) if end == window_len
                                    ),
                                    "{:?}: the issue window is used up",
                                    request
                                ),
                            }
                        }
                        Ok(())
                    },
                )
                .unwrap();
        }

        /// An account imported from a P2PKH-only UFVK serves every request that allows a
        /// transparent receiver from the transparent issue window.
        #[test]
        fn p2pkh_only_account_serves_transparent_allowing_requests_from_the_issue_window() {
            let (mut st, birthday) = test_state();
            let usk = draw(arb_unified_spending_key(Network::TestNetwork));
            let pubkey = usk
                .to_unified_full_viewing_key()
                .p2pkh()
                .cloned()
                .expect("the key has a transparent item");
            let ufvk = UnifiedFullViewingKey::new(
                Some(pubkey.clone()),
                None,
                #[cfg(feature = "orchard")]
                None,
            )
            .unwrap();
            let account = st
                .wallet_mut()
                .import_account_ufvk("p2pkh", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
                .unwrap();
            st.wallet_mut().update_chain_tip(birthday.height()).unwrap();
            let external = pubkey.derive_external_ivk().unwrap();
            check_transparent_only_issuance(&st, account.id(), |index| {
                external.derive_address(index).unwrap()
            });
        }

        /// An account whose key has only a post-quantum P2SH list has no transparent item, so
        /// it reports that no receiver satisfies a request that allows P2PKH, instead of
        /// reporting a full transparent window.
        #[test]
        fn pq_p2sh_only_account_reports_no_satisfiable_receiver() {
            let (mut st, birthday) = test_state();
            let commitments = draw((uniform32(any::<u8>()), uniform32(any::<u8>())));
            let receivers = Zip273Receivers::from_receivers(&[
                Zip273Receiver::from_parts(Zip273Scheme::BONSAI, commitments.0),
                Zip273Receiver::from_parts(Zip273Scheme::BONSAI, commitments.1),
            ])
            .unwrap();
            let container =
                Uivk::try_from_items(Revision::R2, vec![Uitem::Data(Ivk::Zip273(receivers))])
                    .unwrap();
            let network_type: NetworkType = st.network().network_type();
            let uivk =
                UnifiedIncomingViewingKey::decode(st.network(), &container.encode(&network_type))
                    .unwrap();
            let change = ChangeReceivers::from_uivk(&uivk);
            assert!(change.can_receive(PoolType::ZIP273_TRANSPARENT));
            assert!(!change.can_receive(PoolType::LEGACY_TRANSPARENT));
            let account = st
                .wallet_mut()
                .db_mut()
                .transactionally(|wdb| {
                    add_account(
                        wdb.conn.0,
                        &wdb.params,
                        "pq-only",
                        &AccountSource::Imported {
                            purpose: AccountPurpose::ViewOnly,
                            key_source: None,
                        },
                        ViewingKey::incoming(uivk)?,
                        &birthday,
                        &GapLimits::default(),
                    )
                })
                .unwrap();
            st.wallet_mut().update_chain_tip(birthday.height()).unwrap();
            assert!(matches!(
                st.wallet_mut()
                    .get_next_available_address(account.id(), UnifiedAddressRequest::ALLOW_ALL),
                Err(SqliteClientError::AddressGeneration(
                    AddressGenerationError::NoSatisfiableReceiver
                ))
            ));
        }
    }
}
