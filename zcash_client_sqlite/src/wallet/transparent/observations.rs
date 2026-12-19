//! Maintenance of the durable index from transparent addresses to the wallet-involved
//! transactions that name them.
//!
//! Wallet recognition of transparent involvement is the join of the wallet's stored
//! transactions with its address book, and that join has two deltas. Checking a transaction
//! against the book when the transaction is stored maintains the first; this index maintains
//! the second, by recording every address a wallet-involved transaction names — including
//! addresses the wallet does not control at the time — so that an address added afterwards can
//! be checked against everything already seen.
//!
//! See the `transparent_tx_address_observations` table documentation for how this index divides
//! labour with the two outpoint-keyed spend maps.
//!
//! Linking a spend of a wallet output to a stored transaction is the moment the wallet learns
//! which account funded that transaction. What that implies for the transaction's own outputs is
//! [`crate::wallet::attribution`]'s to record; this module calls in when it makes such a link.

use std::collections::BTreeSet;

use rusqlite::{OptionalExtension, named_params};

use transparent::{
    address::TransparentAddress,
    bundle::{OutPoint, TxOut},
};
use zcash_client_backend::wallet::{
    TransparentAddressObservation, TransparentInvolvement, WalletTransparentOutput,
};
use zcash_keys::{
    address::{Address, TransparentReceiver},
    encoding::AddressCodec,
    keys::transparent::{
        NonHardenedChildIndex,
        gap_limits::{GapLimits, ReconcileOutcome},
    },
};
use zcash_primitives::transaction::{Transaction, coinbase::is_coinbase};
use zcash_protocol::{
    TxId,
    consensus::{self, BlockHeight},
    value::Zatoshis,
};

use super::{
    GapAdvance, get_received_output_value, lower_account_birthday, mark_transparent_utxo_spent,
    put_transparent_output, queue_transparent_spend_detection,
};
use crate::{
    AccountUuid, TxRef,
    error::SqliteClientError,
    wallet::{KeyScope, attribution::link_spend, parse_stored, queue_tx_retrieval, update_tx_fee},
};

/// The direction in which a transaction's transparent data names an address, as encoded in the
/// `involvement` column of `transparent_tx_address_observations`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Involvement {
    /// The address is paid by the transaction output at the row's `item_index`.
    Output,
    /// The address is revealed by the `scriptSig` of the transaction input at the row's
    /// `item_index`.
    Input,
}

impl Involvement {
    /// Returns the encoding of this direction as stored in the `involvement` column.
    pub(crate) fn encode(&self) -> i64 {
        match self {
            Involvement::Output => 0,
            Involvement::Input => 1,
        }
    }

    /// Decodes a value read from the `involvement` column.
    pub(crate) fn decode(code: i64) -> Result<Self, SqliteClientError> {
        match code {
            0 => Ok(Involvement::Output),
            1 => Ok(Involvement::Input),
            other => Err(SqliteClientError::CorruptedData(format!(
                "Unrecognized transparent involvement direction {other}"
            ))),
        }
    }
}

/// Records the addresses that the transparent data of the transaction identified by `tx_ref`
/// names.
///
/// Each observation is an idempotent upsert keyed by the transaction, the involvement
/// direction, and the item index, so a transaction may be observed repeatedly and at differing
/// fidelity without the recorded state depending on the order of observation.
pub(crate) fn put_observations<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    tx_ref: TxRef,
    observations: &[TransparentAddressObservation],
) -> Result<(), SqliteClientError> {
    // A transaction with no transparent data names no address. Returning before the statement is
    // prepared keeps that case free of any database access, so a caller may record the (empty)
    // observations of a transaction whose row it has not created.
    if observations.is_empty() {
        return Ok(());
    }

    let mut stmt_upsert_observation = conn.prepare_cached(
        "INSERT INTO transparent_tx_address_observations (
            transaction_id, involvement, item_index, address,
            value_zat, prevout_txid, prevout_output_index
        )
        VALUES (
            :transaction_id, :involvement, :item_index, :address,
            :value_zat, :prevout_txid, :prevout_output_index
        )
        ON CONFLICT (transaction_id, involvement, item_index) DO UPDATE
        SET address = :address,
            value_zat = :value_zat,
            prevout_txid = :prevout_txid,
            prevout_output_index = :prevout_output_index",
    )?;

    for observation in observations {
        let (involvement, value_zat, prevout) = match observation.involvement() {
            TransparentInvolvement::Output(value) => {
                (Involvement::Output, Some(u64::from(*value)), None)
            }
            TransparentInvolvement::Input(prevout) => (Involvement::Input, None, Some(prevout)),
        };

        stmt_upsert_observation.execute(named_params![
            ":transaction_id": tx_ref.0,
            ":involvement": involvement.encode(),
            ":item_index": observation.item_index(),
            ":address": observation.address().encode(params),
            ":value_zat": value_zat,
            ":prevout_txid": prevout.map(|p| p.hash().to_vec()),
            ":prevout_output_index": prevout.map(|p| p.n()),
        ])?;
    }

    Ok(())
}

/// Returns the stored transaction with the given txid, or `None` if the wallet does not hold it
/// or cannot parse what it holds. See [`parse_stored`] for why the two are not distinguished.
pub(super) fn stored_transaction(
    conn: &rusqlite::Connection,
    txid: TxId,
) -> Result<Option<Transaction>, SqliteClientError> {
    Ok(conn
        .query_row(
            "SELECT raw FROM transactions WHERE txid = :txid",
            named_params! { ":txid": txid.as_ref() },
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten()
        .and_then(|raw| parse_stored(&raw)))
}

/// Records the address observations of every transaction for which the wallet stores complete
/// transaction data.
///
/// A transaction whose stored bytes cannot be parsed contributes no observations; such data
/// cannot be repaired here, and failing would leave the wallet unable to open.
pub(crate) fn backfill_observations<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
) -> Result<(), SqliteClientError> {
    let mut backfilled = vec![];
    {
        let mut stmt_stored_txs =
            conn.prepare("SELECT id_tx, raw FROM transactions WHERE raw IS NOT NULL")?;
        let mut rows = stmt_stored_txs.query([])?;
        while let Some(row) = rows.next()? {
            let tx_ref = TxRef(row.get("id_tx")?);
            let raw = row.get::<_, Vec<u8>>("raw")?;

            let Some(tx) = parse_stored(&raw) else {
                continue;
            };

            backfilled.push((
                tx_ref,
                zcash_client_backend::wallet::transparent_address_observations(&tx),
            ));
        }
    }

    for (tx_ref, observations) in backfilled {
        put_observations(conn, params, tx_ref, &observations)?;
    }

    Ok(())
}

/// The addresses that a reconciliation pass checks against the involvement index.
pub(crate) enum ReconcileScope<'a> {
    /// Check only the given transparent addresses.
    Addresses(&'a [TransparentAddress]),
    /// Check every transparent address in the wallet's address book. This is what an account
    /// import and the index's own backfill need, since neither knows which addresses are new.
    AllAddresses,
}

/// An involvement of a wallet address with a stored transaction, as read from the index.
struct ObservedInvolvement {
    tx_ref: TxRef,
    txid: TxId,
    mined_height: Option<BlockHeight>,
    observation_height: BlockHeight,
    tx_has_raw: bool,
    address: TransparentAddress,
    account_uuid: AccountUuid,
    key_scope: KeyScope,
    item_index: u32,
    involvement: Involvement,
    value: Option<Zatoshis>,
    prevout: Option<OutPoint>,
}

/// The columns each reconciliation query selects, in the order [`ObservedInvolvement::from_row`]
/// reads them.
const OBSERVED_INVOLVEMENT_COLUMNS: &str = "
    o.transaction_id, o.involvement, o.item_index, o.address, o.value_zat,
    o.prevout_txid, o.prevout_output_index,
    t.txid, t.mined_height, t.min_observed_height, t.raw IS NOT NULL AS tx_has_raw,
    accounts.uuid AS account_uuid, a.key_scope";

/// The joins that resolve an index row to the transaction that carries it and the account that
/// controls the address it names. The join against `addresses` is what makes this a
/// reconciliation: an index row with no matching address is involvement the wallet still cannot
/// act on.
const OBSERVED_INVOLVEMENT_SOURCE: &str = "
    FROM transparent_tx_address_observations o
    JOIN transactions t ON t.id_tx = o.transaction_id
    JOIN addresses a ON a.cached_transparent_receiver_address = o.address
    JOIN accounts ON accounts.id = a.account_id";

impl ObservedInvolvement {
    fn from_row<P: consensus::Parameters>(
        params: &P,
        row: &rusqlite::Row<'_>,
    ) -> Result<Self, SqliteClientError> {
        let address_str = row.get::<_, String>("address")?;
        let address = TransparentAddress::decode(params, &address_str).map_err(|_| {
            SqliteClientError::CorruptedData(format!(
                "Transparent address observation names the unreadable address {address_str}"
            ))
        })?;

        let involvement = Involvement::decode(row.get("involvement")?)?;
        let value = row
            .get::<_, Option<i64>>("value_zat")?
            .map(|raw| {
                Zatoshis::from_nonnegative_i64(raw).map_err(|_| {
                    SqliteClientError::CorruptedData(format!(
                        "Transparent address observation records the invalid value {raw}"
                    ))
                })
            })
            .transpose()?;
        let prevout = row
            .get::<_, Option<[u8; 32]>>("prevout_txid")?
            .zip(row.get::<_, Option<u32>>("prevout_output_index")?)
            .map(|(txid, n)| OutPoint::new(txid, n));

        Ok(ObservedInvolvement {
            tx_ref: TxRef(row.get("transaction_id")?),
            txid: TxId::from_bytes(row.get("txid")?),
            mined_height: row
                .get::<_, Option<u32>>("mined_height")?
                .map(BlockHeight::from),
            observation_height: BlockHeight::from(row.get::<_, u32>("min_observed_height")?),
            tx_has_raw: row.get("tx_has_raw")?,
            address,
            account_uuid: AccountUuid::from_uuid(row.get("account_uuid")?),
            key_scope: KeyScope::decode(row.get("key_scope")?)?,
            item_index: row.get("item_index")?,
            involvement,
            value,
            prevout,
        })
    }
}

/// Checks the involvement index against the wallet's address book, and records everything a
/// match reveals.
///
/// This is the second delta of the recognition join: involvement that was observed before the
/// wallet held the address it names becomes wallet state as soon as the address is added. It is
/// written entirely as idempotent upserts, so it may be run against any scope at any time, and
/// running it repeatedly records nothing further.
///
/// Returns the addresses that a match established to have received an output in a mined
/// transaction. Such an address moves its account's transparent address gap.
pub(crate) fn reconcile_observations<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    gap_limits: &GapLimits,
    scope: ReconcileScope<'_>,
) -> Result<BTreeSet<TransparentAddress>, SqliteClientError> {
    let involvements = match scope {
        ReconcileScope::AllAddresses => {
            let mut stmt = conn.prepare(&format!(
                "SELECT {OBSERVED_INVOLVEMENT_COLUMNS} {OBSERVED_INVOLVEMENT_SOURCE}"
            ))?;
            stmt.query_and_then([], |row| ObservedInvolvement::from_row(params, row))?
                .collect::<Result<Vec<_>, _>>()?
        }
        ReconcileScope::Addresses(addresses) => {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {OBSERVED_INVOLVEMENT_COLUMNS} {OBSERVED_INVOLVEMENT_SOURCE}
                 WHERE o.address = :address"
            ))?;
            let mut rows = vec![];
            for address in addresses {
                rows.extend(
                    stmt.query_and_then(
                        named_params! { ":address": address.encode(params) },
                        |row| ObservedInvolvement::from_row(params, row),
                    )?
                    .collect::<Result<Vec<_>, _>>()?,
                );
            }
            rows
        }
    };

    let mut used = BTreeSet::new();
    for involvement in involvements {
        let used_address = match involvement.involvement {
            Involvement::Output => reconcile_output(conn, params, gap_limits, &involvement)?,
            Involvement::Input => reconcile_input(conn, params, gap_limits, &involvement)?,
        };

        used.extend(used_address);
    }

    Ok(used)
}

/// Checks the involvement index against a range of addresses just stored for one account and
/// key scope, and records everything a match reveals.
///
/// Returns [`ReconcileOutcome::AddressesUsed`] with the highest child index in `added` whose
/// address a match established to have received an output in a mined transaction, and
/// [`ReconcileOutcome::Unchanged`] if there is no such address.
pub(crate) fn reconcile_address_range<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    gap_limits: &GapLimits,
    added: &[(Address, TransparentAddress, NonHardenedChildIndex)],
) -> Result<ReconcileOutcome, SqliteClientError> {
    let addresses = added.iter().map(|(_, taddr, _)| *taddr).collect::<Vec<_>>();
    let used = reconcile_observations(
        conn,
        params,
        gap_limits,
        ReconcileScope::Addresses(&addresses),
    )?;

    Ok(added
        .iter()
        .filter(|(_, taddr, _)| used.contains(taddr))
        .map(|(_, _, index)| *index)
        .max()
        .map_or(ReconcileOutcome::Unchanged, ReconcileOutcome::AddressesUsed))
}

/// Records a transaction output that pays a wallet address as received, and queues the work that
/// discovery of a received output implies.
///
/// Returns the address if the output was received in a mined transaction.
fn reconcile_output<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    gap_limits: &GapLimits,
    involvement: &ObservedInvolvement,
) -> Result<Option<TransparentAddress>, SqliteClientError> {
    // The table's `involvement_data_consistency` constraint makes this unreachable for a row
    // this crate wrote. It is kept as a read-path guard, in the same spirit as the other
    // `CorruptedData` checks here, so that a row from a hand-edited database is reported rather
    // than silently mis-read.
    let Some(value) = involvement.value else {
        return Err(SqliteClientError::CorruptedData(format!(
            "Transparent address observation for output {} of transaction {} records no value",
            involvement.item_index, involvement.txid
        )));
    };

    // The address determines the `scriptPubKey` that paid it, for both address kinds the wallet
    // recognizes, so the output can be reconstructed without the transaction's own bytes.
    let output = WalletTransparentOutput::from_parts(
        OutPoint::new(involvement.txid.into(), involvement.item_index),
        TxOut::new(value, involvement.address.script().into()),
        involvement.mined_height,
        Some(involvement.account_uuid),
        involvement.key_scope.as_transparent(),
        None,
    )
    .ok_or_else(|| {
        SqliteClientError::CorruptedData(format!(
            "Transparent address observation names the unspendable address {}",
            involvement.address.encode(params)
        ))
    })?;

    // The gap is left to the caller: the reconciliation this is part of is itself driven by a
    // walk over successive gap windows, and advancing the gap here would re-enter that walk once
    // per recognized output.
    put_transparent_output(
        conn,
        params,
        gap_limits,
        &output,
        involvement.observation_height,
        false,
        GapAdvance::Deferred,
    )?;

    // A transparent spend is only found when the wallet knows which outpoint to watch, so an
    // output recognized here must be added to the watch set.
    queue_transparent_spend_detection(
        conn,
        params,
        TransparentReceiver::from(involvement.address),
        involvement.tx_ref,
        involvement.item_index,
    )?;

    // The transaction now has wallet outputs, so the transactions that funded it are part of the
    // wallet's transparent history and its fee becomes computable. Both need the transaction's
    // inputs: read them from its own data when the wallet holds it, and otherwise ask for that
    // data first.
    if involvement.tx_has_raw {
        queue_prevout_retrieval(conn, involvement.tx_ref)?;
        recompute_dependent_fees(conn, involvement.tx_ref)?;
    } else {
        queue_tx_retrieval(conn, std::iter::once(involvement.txid), None)?;
    }

    Ok(involvement.mined_height.map(|_| involvement.address))
}

/// Records a transaction input that spends from a wallet address as a spend, and recovers the
/// output it spent.
///
/// An input observation is the only evidence the wallet has that a transaction spends its funds
/// when the spent output was never recognized: the `scriptSig` reveals the address, but the value
/// and the receiving transaction are in the prior transaction. This is what makes a transaction
/// that only spends from the wallet — with no output paying it — wallet-involving.
///
/// Returns the address if the spent output was recovered and was received in a mined
/// transaction.
fn reconcile_input<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    gap_limits: &GapLimits,
    involvement: &ObservedInvolvement,
) -> Result<Option<TransparentAddress>, SqliteClientError> {
    let Some(prevout) = involvement.prevout.as_ref() else {
        return Err(SqliteClientError::CorruptedData(format!(
            "Transparent address observation for input {} of transaction {} records no outpoint",
            involvement.item_index, involvement.txid
        )));
    };

    // The spent output is the authority on which address it paid, so where the wallet holds a
    // readable copy of the transaction that created it, check the `scriptSig` reading against
    // that output before anything is recorded. A reading that disagrees names an address the
    // wallet was not paid at. Stored bytes that do not parse leave the output unrecoverable
    // here, which is the same position as not holding the transaction at all.
    let prevout_txout = match stored_transaction(conn, TxId::from_bytes(*prevout.hash()))? {
        Some(prevout_tx) => {
            let txout = prevout_tx
                .transparent_bundle()
                .and_then(|bundle| bundle.output(prevout.n()))
                .and_then(|output| output.legacy())
                .cloned();

            match txout {
                // The reading agrees with the output, so the wallet was paid here.
                Some(txout) if txout.recipient_address() == Some(involvement.address) => {
                    Some(txout)
                }
                // Either the prior transaction has no such output, or that output paid someone
                // else. This is chain data the wallet did not produce, so it is skipped rather
                // than treated as a wallet inconsistency.
                _ => return Ok(None),
            }
        }
        None => None,
    };

    // The transaction spends the wallet's funds, so the wallet was active when it was mined,
    // whether or not the output it spent can be recovered. Recovering the output records it
    // through `put_transparent_output`, which accounts for the height at which it was received.
    if let Some(height) = involvement.mined_height {
        lower_account_birthday(conn, params, involvement.account_uuid, height)?;
    }

    // Record the spend. If the spent output is not yet held, this records the spend against the
    // outpoint so that it is linked when the output is recovered, whether that happens below or
    // later.
    //
    // Linking the spend establishes that a wallet account funded this transaction, which is what
    // makes its outputs the wallet's sends; the transaction was stored before that was knowable,
    // so nothing recorded them then. Where the link is deferred to the recovery below, the
    // attribution is deferred with it, and `put_transparent_output` replays it at the moment the
    // link is made.
    link_spend(conn, params, involvement.tx_ref, || {
        mark_transparent_utxo_spent(conn, involvement.tx_ref, prevout)
    })?;

    // Recover the spent output from the transaction that created it, if the wallet holds that
    // transaction; otherwise ask for it. The spend recorded above is what links the two, so the
    // order in which they arrive does not matter.
    let Some(txout) = prevout_txout else {
        queue_tx_retrieval(
            conn,
            std::iter::once(TxId::from_bytes(*prevout.hash())),
            Some(involvement.tx_ref),
        )?;
        return Ok(None);
    };

    let prevout_mined_height = mined_height(conn, TxId::from_bytes(*prevout.hash()))?;
    let output = WalletTransparentOutput::from_parts(
        prevout.clone(),
        txout,
        prevout_mined_height,
        Some(involvement.account_uuid),
        involvement.key_scope.as_transparent(),
        None,
    )
    .ok_or_else(|| {
        SqliteClientError::CorruptedData(format!(
            "Transparent address observation names the unspendable address {}",
            involvement.address.encode(params)
        ))
    })?;

    put_transparent_output(
        conn,
        params,
        gap_limits,
        &output,
        prevout_mined_height.unwrap_or(involvement.observation_height),
        false,
        GapAdvance::Deferred,
    )?;

    Ok(prevout_mined_height.map(|_| involvement.address))
}

/// Returns the height at which the given transaction was mined, if the wallet knows it.
fn mined_height(
    conn: &rusqlite::Connection,
    txid: TxId,
) -> Result<Option<BlockHeight>, SqliteClientError> {
    Ok(conn
        .query_row(
            "SELECT mined_height FROM transactions WHERE txid = :txid",
            named_params! { ":txid": txid.as_ref() },
            |row| row.get::<_, Option<u32>>(0),
        )
        .optional()?
        .flatten()
        .map(BlockHeight::from))
}

/// Requests the transactions that created the transparent inputs of the given transaction, so
/// that the wallet can trace its transparent history and compute its fee.
fn queue_prevout_retrieval(
    conn: &rusqlite::Transaction<'_>,
    tx_ref: TxRef,
) -> Result<(), SqliteClientError> {
    let Some(raw) = conn
        .query_row(
            "SELECT raw FROM transactions WHERE id_tx = :id_tx",
            named_params! { ":id_tx": tx_ref.0 },
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten()
    else {
        return Ok(());
    };

    let Some(tx) = parse_stored(&raw) else {
        return Ok(());
    };

    if let Some(bundle) = tx.transparent_bundle()
        && !is_coinbase(&tx)
    {
        queue_tx_retrieval(
            conn,
            bundle
                .prevouts()
                .map(|prevout| TxId::from_bytes(*prevout.hash())),
            Some(tx_ref),
        )?;
    }

    Ok(())
}

/// Sets the fee of each transaction that spends a transparent output of the given transaction
/// and whose fee could not previously be computed.
///
/// Recognizing an output supplies the value of an input to every transaction that spends it,
/// which may be the last value such a transaction's fee computation was missing.
fn recompute_dependent_fees(
    conn: &rusqlite::Transaction<'_>,
    tx_ref: TxRef,
) -> Result<(), SqliteClientError> {
    // This deliberately does not reuse `get_txs_spending_transparent_outputs_of`, which resolves
    // each transaction's consensus branch ID and fails on bytes it cannot parse. A transaction
    // whose stored bytes do not parse has no computable fee, so it is skipped; see
    // [`parse_stored`] for why nothing in this module may fail on such a row.
    let spending_txs = {
        let mut stmt = conn.prepare_cached(
            "SELECT DISTINCT t.id_tx, t.raw
             FROM transactions t
             JOIN transparent_received_output_spends ts ON ts.transaction_id = t.id_tx
             JOIN transparent_received_outputs tro
                ON tro.id = ts.transparent_received_output_id
             WHERE tro.transaction_id = :transaction_id
             AND t.fee IS NULL
             AND t.raw IS NOT NULL",
        )?;

        stmt.query_map(named_params! { ":transaction_id": tx_ref.0 }, |row| {
            Ok((TxRef(row.get(0)?), row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };

    for (spending_tx_ref, raw) in spending_txs {
        let Some(spending_tx) = parse_stored(&raw) else {
            continue;
        };

        // A migration runs this function before `transparent_received_outputs` has a `coin_kind`
        // column, so it reads only the value of each spent output.
        let fee = match spending_tx.fee_paid(|outpoint| get_received_output_value(conn, outpoint)) {
            Ok(fee) => fee,
            // A stored transaction whose value balances do not sum within range has no fee to
            // compute. That is bad data of the same kind as bytes that do not parse, and is
            // skipped for the same reason; a storage error raised while reading the value of a
            // spent output is a real failure and still propagates.
            Err(SqliteClientError::BalanceError(_)) => continue,
            Err(e) => return Err(e),
        };

        if let Some(fee) = fee {
            update_tx_fee(conn, spending_tx_ref, fee)?;
        }
    }

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use ::transparent::{
        address::{Script, TransparentAddress},
        bundle::{Authorized as TransparentAuthorized, OutPoint, TxIn, TxOut},
    };
    use assert_matches::assert_matches;
    use proptest::{collection::vec, option, prelude::*, test_runner::TestRunner};
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use rusqlite::named_params;
    use transparent::{
        builder::TransparentSigningSet,
        bundle::{Bundle, pq, testing::arb_outpoint},
    };
    use zcash_client_backend::{
        data_api::{
            Account as _, AccountBirthday, AccountPurpose, SentTransaction, WalletWrite,
            chain::ChainState,
            scanning::{ScanPriority, ScanRange},
            testing::{AddressType, TestBuilder, TestState},
            wallet::TargetHeight,
        },
        wallet::{
            TransparentAddressObservation, TransparentInvolvement, transparent_address_observations,
        },
    };
    use zcash_keys::keys::transparent::{
        IncomingViewingKey as _, NonHardenedChildIndex, TransparentKeyScope,
        testing::arb_non_hardened_child_index,
        window::{
            SETTLEMENT_DEPTH, Window,
            testing::{INDEX_BOUND, MAX_INDEX_SET_LEN, arb_window_size},
        },
    };
    use zcash_keys::{
        address::TransparentReceiver,
        encoding::AddressCodec,
        keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey},
    };
    use zcash_primitives::{
        block::BlockHash,
        transaction::{
            Authorized, Transaction, TransactionData, TxVersion,
            builder::{BuildConfig, Builder, BundlePadding},
            fees::zip317,
        },
    };
    use zcash_protocol::{
        PoolType, ShieldedPool, TxId,
        consensus::{
            self, BlockHeight, BranchId, NetworkUpgrade, Parameters as _, testing::arb_block_height,
        },
        local_consensus::LocalNetwork,
        memo::MemoBytes,
        value::{MAX_MONEY, ZatBalance, Zatoshis, testing::arb_zatoshis},
    };
    use zcash_script::script;
    use zip32::{AccountId, DiversifierIndex};

    use super::{
        Involvement, ReconcileScope, backfill_observations, put_observations,
        reconcile_observations,
    };
    use crate::{
        GapLimits, TxRef,
        error::SqliteClientError,
        testing::{
            BlockCache,
            db::{TestDb, TestDbFactory},
        },
        wallet::{
            chain_tip_height,
            encoding::{KeyScope, pool_code},
            get_account_ref,
            scanning::{
                insert_queue_entries, priority_code, suggest_scan_ranges, update_chain_tip,
            },
            transparent::{
                generate_address_range, generate_gap_addresses, issue_window,
                reconcile_and_extend_gaps, select_addrs_to_reserve, settled_at_or_below,
                watch_window,
            },
        },
    };

    #[cfg(feature = "transparent-key-import")]
    use secp256k1::SecretKey;

    /// A validly-encoded compressed public key: the `0x02` prefix followed by 32 bytes.
    fn pubkey_bytes() -> Vec<u8> {
        let mut bytes = vec![0x02];
        bytes.extend_from_slice(&[0x11; 32]);
        bytes
    }

    /// Builds a push-only script from the given data pushes, each at most 75 bytes so that the
    /// single-byte length encoding applies.
    fn push_script(pushes: &[&[u8]]) -> Script {
        let mut code = vec![];
        for data in pushes {
            code.push(u8::try_from(data.len()).expect("test pushes are shorter than 76 bytes"));
            code.extend_from_slice(data);
        }
        Script(script::Code(code))
    }

    /// A transaction with the given transparent inputs and outputs, and no shielded bundles.
    fn transaction(
        vin: Vec<TxIn<TransparentAuthorized>>,
        vout: Vec<TxOut<Zatoshis>>,
    ) -> Transaction {
        let bundle = Bundle::<TransparentAuthorized, Zatoshis>::from_legacy_parts(
            vin,
            vout,
            TransparentAuthorized,
        );

        TransactionData::<Authorized>::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            BlockHeight::from(0),
            Some(bundle),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .expect("transaction data is complete")
    }

    /// A transaction paying `recipient` and spending `prevout` with a P2PKH `scriptSig`.
    fn test_transaction(recipient: TransparentAddress, prevout: OutPoint) -> Transaction {
        paying_tx(recipient, 100_000, prevout)
    }

    /// An observation row as read back for comparison: the involvement direction, the item
    /// index, the encoded address, the value, and the prevout index.
    type ObservationRow = (i64, u32, String, Option<i64>, Option<u32>);

    /// Reads back every observation row for a transaction.
    fn stored_observations(conn: &rusqlite::Connection, tx_ref: TxRef) -> Vec<ObservationRow> {
        let mut stmt = conn
            .prepare(
                "SELECT involvement, item_index, address, value_zat, prevout_output_index
                 FROM transparent_tx_address_observations
                 WHERE transaction_id = :transaction_id
                 ORDER BY involvement, item_index",
            )
            .unwrap();
        stmt.query_map(named_params! { ":transaction_id": tx_ref.0 }, |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
    }

    /// The index state does not depend on the order in which a transaction is observed, nor on
    /// how many times it is observed.
    ///
    /// A compact-block scan can express only the output direction, since a compact input
    /// carries no `scriptSig`; a full block and stored complete transaction data express both.
    /// Every feed writes the same output rows, so any sequence that includes a complete-data
    /// feed converges to the complete state, and a later compact observation cannot undo it.
    #[test]
    fn feed_order_is_confluent() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();

        let recipient = TransparentAddress::PublicKeyHash([0x22; 20]);
        let tx = test_transaction(recipient, OutPoint::new([0x33; 32], 7));

        // The complete-data feed, shared by full-block scanning and enhancement.
        let complete = transparent_address_observations(&tx);
        assert_eq!(complete.len(), 2);

        // The compact-block feed, which sees each output's value and script but no `scriptSig`.
        let compact = complete
            .iter()
            .filter(|o| matches!(o.involvement(), TransparentInvolvement::Output(_)))
            .cloned()
            .collect::<Vec<TransparentAddressObservation>>();
        assert_eq!(compact.len(), 1);

        let conn = st.wallet().db().conn.unchecked_transaction().unwrap();

        // Each feed sequence is applied against its own transaction row, so that the resulting
        // index states can be compared directly.
        let apply = |tx_ref: TxRef, feeds: &[&[TransparentAddressObservation]]| {
            conn.execute(
                "INSERT INTO transactions (id_tx, txid, min_observed_height)
                 VALUES (:id_tx, :txid, 1)",
                named_params! { ":id_tx": tx_ref.0, ":txid": vec![u8::try_from(tx_ref.0).unwrap()] },
            )
            .unwrap();
            for feed in feeds {
                put_observations(&conn, &network, tx_ref, feed).unwrap();
            }
            stored_observations(&conn, tx_ref)
        };

        let compact_only = apply(TxRef(1), &[&compact]);
        let complete_only = apply(TxRef(2), &[&complete]);
        let compact_then_complete = apply(TxRef(3), &[&compact, &complete]);
        let complete_then_compact = apply(TxRef(4), &[&complete, &compact]);
        let repeated = apply(TxRef(5), &[&complete, &complete, &compact, &complete]);

        // Every sequence that includes a complete-data feed reaches the same state.
        assert_eq!(compact_then_complete, complete_only);
        assert_eq!(complete_then_compact, complete_only);
        assert_eq!(repeated, complete_only);

        // The compact feed writes exactly the output rows of the complete feed.
        assert_eq!(
            compact_only,
            complete_only
                .iter()
                .filter(|row| row.0 == Involvement::Output.encode())
                .cloned()
                .collect::<Vec<_>>()
        );

        assert_eq!(complete_only.len(), 2);
        assert_eq!(complete_only[0].0, Involvement::Output.encode());
        assert_eq!(complete_only[0].2, recipient.encode(&network));
        assert_eq!(complete_only[0].3, Some(100_000));
        assert_eq!(complete_only[1].0, Involvement::Input.encode());
        assert_eq!(complete_only[1].4, Some(7));

        conn.commit().unwrap();
    }

    /// The backfill records the observations of every transaction for which complete data is
    /// already stored, and ignores rows whose stored bytes do not parse.
    #[test]
    fn backfill_records_stored_transactions() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();

        let recipient = TransparentAddress::PublicKeyHash([0x55; 20]);
        let tx = test_transaction(recipient, OutPoint::new([0x66; 32], 3));
        let mut raw = vec![];
        tx.write(&mut raw).unwrap();

        let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
        conn.execute(
            "INSERT INTO transactions (id_tx, txid, raw, expiry_height, min_observed_height)
             VALUES (1, :txid, :raw, 0, 1)",
            named_params! { ":txid": tx.txid().as_ref(), ":raw": raw },
        )
        .unwrap();
        // A transaction whose stored bytes are not a transaction at all.
        conn.execute(
            "INSERT INTO transactions (id_tx, txid, raw, expiry_height, min_observed_height)
             VALUES (2, X'0102', X'DEADBEEF', 0, 1)",
            [],
        )
        .unwrap();
        // A transaction with no stored data at all.
        conn.execute(
            "INSERT INTO transactions (id_tx, txid, min_observed_height) VALUES (3, X'0103', 1)",
            [],
        )
        .unwrap();

        backfill_observations(&conn, &network).unwrap();

        let recorded = stored_observations(&conn, TxRef(1));
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].2, recipient.encode(&network));
        assert!(stored_observations(&conn, TxRef(2)).is_empty());
        assert!(stored_observations(&conn, TxRef(3)).is_empty());

        conn.commit().unwrap();
    }

    /// Inserts a transaction into the wallet as though its complete data had been stored, and
    /// records the address observations that data yields.
    pub(crate) fn store_tx<P: consensus::Parameters>(
        conn: &rusqlite::Transaction<'_>,
        params: &P,
        tx: &Transaction,
        mined_height: Option<u32>,
    ) -> TxRef {
        let mut raw = vec![];
        tx.write(&mut raw).unwrap();

        let tx_ref = conn
            .query_row(
                "INSERT INTO transactions (txid, raw, expiry_height, mined_height,
                                           min_observed_height)
                 VALUES (:txid, :raw, 0, :mined_height, :observed_height)
                 RETURNING id_tx",
                named_params! {
                    ":txid": tx.txid().as_ref(),
                    ":raw": raw,
                    ":mined_height": mined_height,
                    ":observed_height": mined_height.unwrap_or(1),
                },
                |row| row.get::<_, i64>(0).map(TxRef),
            )
            .unwrap();

        put_observations(conn, params, tx_ref, &transparent_address_observations(tx)).unwrap();

        tx_ref
    }

    /// A transaction paying `value` to `recipient`, spending a single P2PKH input.
    pub(crate) fn paying_tx(
        recipient: TransparentAddress,
        value: u64,
        prevout: OutPoint,
    ) -> Transaction {
        transaction(
            vec![TxIn::from_parts(
                prevout,
                push_script(&[&[0x30; 71], &pubkey_bytes()]),
                0,
            )],
            vec![TxOut::new(
                Zatoshis::const_from_u64(value),
                Script::from(&recipient.script()),
            )],
        )
    }

    /// A transaction spending `prevout` with a `scriptSig` that reveals `pubkey`, and paying its
    /// whole value to an address the wallet does not control.
    #[cfg(feature = "transparent-key-import")]
    fn spending_tx(pubkey: &secp256k1::PublicKey, prevout: OutPoint, value: u64) -> Transaction {
        transaction(
            vec![TxIn::from_parts(
                prevout,
                push_script(&[&[0x30; 71], &pubkey.serialize()]),
                0,
            )],
            vec![TxOut::new(
                Zatoshis::const_from_u64(value),
                Script::from(&TransparentAddress::PublicKeyHash([0xEE; 20]).script()),
            )],
        )
    }

    /// The transparent address derived for the given account UFVK at the given external child
    /// index.
    pub(crate) fn external_address(ufvk: &UnifiedFullViewingKey, index: u32) -> TransparentAddress {
        ufvk.p2pkh()
            .expect("the test account has a transparent key")
            .derive_external_ivk()
            .expect("the external scope is derivable")
            .derive_address(NonHardenedChildIndex::from_index(index).expect("valid index"))
            .expect("the address is derivable")
    }

    /// The transparent change address derived for the given account UFVK at the given internal
    /// child index.
    fn internal_address(ufvk: &UnifiedFullViewingKey, index: u32) -> TransparentAddress {
        ufvk.p2pkh()
            .expect("the test account has a transparent key")
            .derive_internal_ivk()
            .expect("the internal scope is derivable")
            .derive_address(NonHardenedChildIndex::from_index(index).expect("valid index"))
            .expect("the address is derivable")
    }

    /// A transaction spending `prevout` and paying each `(recipient, value)` in order. Its
    /// `scriptSig` reveals an address no test wallet controls, so the transaction is recognized
    /// only through the output it spends.
    fn spending_tx_paying(prevout: OutPoint, outputs: &[(TransparentAddress, u64)]) -> Transaction {
        transaction(
            vec![TxIn::from_parts(
                prevout,
                push_script(&[&[0x30; 71], &pubkey_bytes()]),
                0,
            )],
            outputs
                .iter()
                .map(|(recipient, value)| {
                    TxOut::new(
                        Zatoshis::const_from_u64(*value),
                        Script::from(&recipient.script()),
                    )
                })
                .collect(),
        )
    }

    /// Reads the transparent rows of `v_tx_outputs` for the given transaction, as
    /// `(output_index, from_account_uuid, to_account_uuid)`.
    pub(crate) fn tx_output_accounts(
        conn: &rusqlite::Connection,
        txid: TxId,
    ) -> Vec<(u32, Option<uuid::Uuid>, Option<uuid::Uuid>)> {
        let mut stmt = conn
            .prepare(
                "SELECT output_index, from_account_uuid, to_account_uuid
                 FROM v_tx_outputs
                 WHERE txid = :txid
                 AND output_pool IN (:legacy_transparent, :pq_transparent)
                 ORDER BY output_index",
            )
            .unwrap();
        let params = named_params! {
            ":txid": txid.as_ref(),
            ":legacy_transparent": pool_code(PoolType::LEGACY_TRANSPARENT),
            ":pq_transparent": pool_code(PoolType::ZIP273_TRANSPARENT),
        };
        stmt.query_map(params, |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    /// The transparent outputs an external-receipt consumer selects: those the wallet received
    /// for which it holds no record of a sender, and which are not flagged as change.
    pub(crate) fn unattributed_receipts(conn: &rusqlite::Connection) -> Vec<(Vec<u8>, u32)> {
        let mut stmt = conn
            .prepare(
                "SELECT t.txid, ro.output_index
                 FROM v_received_outputs ro
                 JOIN transactions t ON t.id_tx = ro.transaction_id
                 WHERE ro.pool IN (:legacy_transparent, :pq_transparent)
                 AND ro.sent_note_id IS NULL AND ro.is_change = 0
                 ORDER BY t.txid, ro.output_index",
            )
            .unwrap();
        let params = named_params! {
            ":legacy_transparent": pool_code(PoolType::LEGACY_TRANSPARENT),
            ":pq_transparent": pool_code(PoolType::ZIP273_TRANSPARENT),
        };
        stmt.query_map(params, |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    /// Reads the transparent outputs the wallet has recorded as received, as
    /// `(address, value, is_spent)`.
    fn received_outputs(conn: &rusqlite::Connection) -> Vec<(String, i64, bool)> {
        let mut stmt = conn
            .prepare(
                "SELECT tro.address, tro.value_zat,
                        EXISTS (
                            SELECT 1 FROM transparent_received_output_spends s
                            WHERE s.transparent_received_output_id = tro.id
                        )
                 FROM transparent_received_outputs tro
                 ORDER BY tro.address, tro.value_zat",
            )
            .unwrap();
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    /// Reads the txids for which the wallet has recorded an intent to retrieve complete
    /// transaction data.
    fn enhancement_queue(conn: &rusqlite::Connection) -> Vec<Vec<u8>> {
        let mut stmt = conn
            .prepare("SELECT txid FROM tx_retrieval_queue WHERE query_type = 1 ORDER BY txid")
            .unwrap();
        stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    /// Reads the outpoints the wallet is watching for a transparent spend.
    fn spend_search_queue(conn: &rusqlite::Connection) -> Vec<(Vec<u8>, u32)> {
        let mut stmt = conn
            .prepare(
                "SELECT t.txid, q.output_index
                 FROM transparent_spend_search_queue q
                 JOIN transactions t ON t.id_tx = q.transaction_id
                 ORDER BY t.txid, q.output_index",
            )
            .unwrap();
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    /// Importing an account recognizes transactions the wallet already stored that pay the
    /// account's addresses. This is the case the index exists for: the transactions were checked
    /// against the address book when they were stored, at which point the account did not exist,
    /// and nothing checked them again.
    #[test]
    fn account_import_recognizes_stored_involvement() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let birthday = st.test_account().unwrap().birthday().clone();

        // An account the wallet does not hold, whose first two external addresses are paid by
        // transactions the wallet stores.
        let usk = UnifiedSpendingKey::from_seed(&network, &[0x5A; 32], AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let addr0 = external_address(&ufvk, 0);
        let addr1 = external_address(&ufvk, 1);

        let mined_height = u32::from(birthday.height()) + 10;
        let funding0 = OutPoint::new([0xA0; 32], 0);
        let funding1 = OutPoint::new([0xA1; 32], 1);
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(
                &conn,
                &network,
                &paying_tx(addr0, 100_000, funding0.clone()),
                Some(mined_height),
            );
            store_tx(
                &conn,
                &network,
                &paying_tx(addr1, 200_000, funding1.clone()),
                Some(mined_height + 1),
            );
            conn.commit().unwrap();
        }

        // Before the import, none of this is wallet state.
        assert!(received_outputs(&st.wallet().db().conn).is_empty());

        let account = st
            .wallet_mut()
            .import_account_ufvk("imported", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap();

        let conn = &st.wallet().db().conn;

        // Both outputs are now held by the imported account.
        assert_eq!(received_outputs(conn), {
            let mut expected = vec![
                (addr0.encode(&network), 100_000, false),
                (addr1.encode(&network), 200_000, false),
            ];
            expected.sort();
            expected
        });

        // The gap has advanced past the highest recognized index.
        let tx = conn.unchecked_transaction().unwrap();
        let account_ref = get_account_ref(&tx, account.id()).unwrap();
        assert_eq!(
            watch_window(
                &tx,
                account_ref,
                TransparentKeyScope::EXTERNAL,
                GapLimits::default().external(),
            )
            .unwrap()
            .map(|w| w.start()),
            NonHardenedChildIndex::from_index(2),
        );
        drop(tx);

        // Each recognized output is watched for a spend, and the transactions that funded the
        // transactions paying the wallet are requested so that transparent history can be
        // traced.
        assert_eq!(spend_search_queue(conn).len(), 2);
        let mut expected_requests = vec![funding0.hash().to_vec(), funding1.hash().to_vec()];
        expected_requests.sort();
        assert_eq!(enhancement_queue(conn), expected_requests);
    }

    fn check_address_discovery(
        network: LocalNetwork,
        discover: impl FnOnce(
            &mut TestState<BlockCache, TestDb, LocalNetwork>,
            &UnifiedFullViewingKey,
            DiversifierIndex,
        ),
    ) {
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let ufvk = st
            .test_account()
            .unwrap()
            .usk()
            .to_unified_full_viewing_key();
        let (ua, index) = ufvk
            .find_address(
                DiversifierIndex::from(100u32),
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap();
        let late = *ua
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .unwrap();
        let known = external_address(&ufvk, 0);
        let payment = spending_tx_paying(
            OutPoint::new([0x91; 32], 0),
            &[(known, 60_000), (late, 40_000)],
        );
        let (height, _) = st.generate_next_block_from_tx(1, &payment);
        st.scan_cached_blocks(height, 1);
        zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(
            &network,
            st.wallet_mut(),
            &payment,
            Some(height),
        )
        .unwrap();

        assert_eq!(
            received_outputs(st.wallet().conn()),
            vec![(known.encode(&network), 60_000, false)],
        );
        assert!(
            all_observed_addresses(st.wallet().conn())
                .contains(&(Involvement::Output.encode(), late.encode(&network))),
        );
        assert!(
            st.wallet()
                .conn()
                .query_row(
                    "SELECT raw IS NOT NULL FROM transactions WHERE txid = :txid",
                    named_params! { ":txid": payment.txid().as_ref() },
                    |row| row.get::<_, bool>(0),
                )
                .unwrap(),
        );

        discover(&mut st, &ufvk, index);

        let mut expected = vec![
            (known.encode(&network), 60_000, false),
            (late.encode(&network), 40_000, false),
        ];
        expected.sort();
        assert_eq!(received_outputs(st.wallet().conn()), expected);
        assert_eq!(spend_search_queue(st.wallet().conn()).len(), 2);
    }

    #[test]
    fn explicit_address_generation_recognizes_stored_involvement() {
        check_address_discovery(TestBuilder::<(), ()>::DEFAULT_NETWORK, |st, _, index| {
            let account = st.test_account().unwrap().id();
            for _ in 0..2 {
                st.wallet_mut()
                    .get_address_for_index(account, index, UnifiedAddressRequest::AllAvailableKeys)
                    .unwrap()
                    .unwrap();
            }
        });
    }

    #[test]
    fn explicit_address_reconciliation_rolls_back_on_error() {
        check_address_discovery(TestBuilder::<(), ()>::DEFAULT_NETWORK, |st, _, index| {
            let account = st.test_account().unwrap().id();
            let outputs_before = received_outputs(st.wallet().conn());
            let searches_before = spend_search_queue(st.wallet().conn());
            let requests_before = enhancement_queue(st.wallet().conn());
            let result = st
                .wallet_mut()
                .db_mut()
                .transactionally::<_, (), SqliteClientError>(|wdb| {
                    wdb.get_address_for_index(
                        account,
                        index,
                        UnifiedAddressRequest::AllAvailableKeys,
                    )?;
                    assert_eq!(received_outputs(wdb.conn.0).len(), 2);
                    Err(SqliteClientError::ChainHeightUnknown)
                });
            assert_matches!(result, Err(SqliteClientError::ChainHeightUnknown));
            assert_eq!(received_outputs(st.wallet().conn()), outputs_before);
            assert_eq!(spend_search_queue(st.wallet().conn()), searches_before);
            assert_eq!(enhancement_queue(st.wallet().conn()), requests_before);
            let stored: u32 = st
                .wallet()
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM addresses WHERE transparent_child_index = :index",
                    named_params! { ":index": u32::try_from(index).unwrap() },
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(stored, 0);

            st.wallet_mut()
                .get_address_for_index(account, index, UnifiedAddressRequest::AllAvailableKeys)
                .unwrap()
                .unwrap();
        });
    }

    #[test]
    fn sapling_address_discovery_recognizes_stored_involvement() {
        check_address_discovery(TestBuilder::<(), ()>::DEFAULT_NETWORK, |st, ufvk, index| {
            let (height, _, _) = st.generate_next_block(
                ufvk.sapling().unwrap(),
                AddressType::DiversifiedExternal(index),
                Zatoshis::const_from_u64(10_000),
            );
            st.scan_cached_blocks(height, 1);
        });
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn orchard_address_discovery_recognizes_stored_involvement() {
        check_address_discovery(TestBuilder::<(), ()>::DEFAULT_NETWORK, |st, ufvk, index| {
            let (height, _, _) = st.generate_next_block(
                ufvk.orchard().unwrap(),
                AddressType::DiversifiedExternal(index),
                Zatoshis::const_from_u64(10_000),
            );
            st.scan_cached_blocks(height, 1);
        });
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn ironwood_address_discovery_recognizes_stored_involvement() {
        let activation = BlockHeight::from(100_000);
        let network = TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, activation)
            .expect("the activation heights are in activation order");
        check_address_discovery(network, |st, ufvk, index| {
            let (height, _, _) = st.generate_next_block(
                &zcash_client_backend::data_api::testing::IronwoodFvk(
                    ufvk.orchard().unwrap().clone(),
                ),
                AddressType::DiversifiedExternal(index),
                Zatoshis::const_from_u64(10_000),
            );
            st.scan_cached_blocks(height, 1);
        });
    }

    /// Returns `true` if the wallet has recorded a transparent output received at `address`.
    fn output_recorded_at(
        conn: &rusqlite::Connection,
        network: &LocalNetwork,
        address: &TransparentAddress,
    ) -> bool {
        received_outputs(conn)
            .iter()
            .any(|(recorded, _, _)| recorded == &address.encode(network))
    }

    /// Two mined payments to external indices of the test account: one to `hole`, whose stored
    /// address row is deleted before the payment is recorded, and one to `moving`, which moves
    /// the watch window past `hole`. The payment to `moving` is never settled; the payment to
    /// `hole` may be.
    ///
    /// Heights are relative to the account birthday: the chain tip lies `tip_offset` blocks above
    /// the first height at which both payments can lie below it, and each payment lies its depth
    /// below the tip.
    #[derive(Clone, Debug)]
    struct HoleScenario {
        tip_offset: Option<u32>,
        hole: NonHardenedChildIndex,
        moving: NonHardenedChildIndex,
        hole_depth: u32,
        moving_depth: u32,
        values: [Zatoshis; 2],
        prevouts: [OutPoint; 2],
    }

    /// Returns a strategy for a [`HoleScenario`] under the default external gap limit `W`:
    /// `hole < moving < W`. The wallet does not see the payment to `hole` until it stores that
    /// address again, so the watch window over the payment to `moving` starts after `moving`,
    /// past `hole`. The payment to `moving` is mined fewer than [`SETTLEMENT_DEPTH`] blocks
    /// below the tip.
    fn arb_hole_scenario() -> impl Strategy<Value = HoleScenario> {
        let size = GapLimits::default().external().get();
        let indices = (1..size).prop_flat_map(|moving| {
            (
                arb_non_hardened_child_index(moving),
                Just(NonHardenedChildIndex::const_from_index(moving)),
            )
        });
        (
            option::weighted(MOSTLY_KNOWN_TIP, arb_block_height().prop_map(u32::from)),
            indices,
            0..=MAX_PAYMENT_DEPTH,
            0..=SETTLEMENT_DEPTH - 2,
            [arb_zatoshis(), arb_zatoshis()],
            [arb_outpoint(), arb_outpoint()],
        )
            .prop_map(
                |(tip_offset, (hole, moving), hole_depth, moving_depth, values, prevouts)| {
                    HoleScenario {
                        tip_offset,
                        hole,
                        moving,
                        hole_depth,
                        moving_depth,
                        values,
                        prevouts,
                    }
                },
            )
    }

    /// The probability with which [`arb_hole_scenario`] makes the chain tip known; with an
    /// unknown tip, no payment is settled.
    const MOSTLY_KNOWN_TIP: f64 = 0.8;

    /// Selecting addresses to reserve stores every address of the issue window, including one
    /// missing below the watch window, recognizes the stored payments to them, computes the
    /// issue window again from the settled payments that it recognized, and selects exactly
    /// the addresses of that window that are neither exposed nor paid in a mined transaction,
    /// even when the receipt of a payment left the address unexposed.
    #[test]
    fn reservation_selects_the_unpaid_addresses_of_the_recomputed_issue_window() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let ufvk = account.usk().to_unified_full_viewing_key();
        let gap_limits = GapLimits::default();
        // The least tip at which both payments lie at or above the account birthday.
        let least_tip = account.birthday().height() + MAX_PAYMENT_DEPTH;

        TestRunner::default()
            .run(&arb_hole_scenario(), |scenario| {
                let tip = scenario.tip_offset.map(|offset| least_tip + offset);
                let reference_tip = tip.unwrap_or(least_tip);
                let hole_height = reference_tip - scenario.hole_depth;
                let moving_height = reference_tip - scenario.moving_depth;
                let paid = BTreeSet::from([scenario.hole, scenario.moving]);
                let settled = tip
                    .and_then(settled_at_or_below)
                    .filter(|h| hole_height <= *h)
                    .map(|_| BTreeSet::from([scenario.hole]))
                    .unwrap_or_default();
                let exp_issue_window = Window::compute(&settled, gap_limits.external())
                    .expect("the index space is open");

                // Each case runs in a transaction that is dropped, and so rolled back.
                let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
                let account_ref = get_account_ref(&conn, account.id()).unwrap();
                if let Some(tip) = tip {
                    update_chain_tip(&conn, &network, tip).unwrap();
                }
                prop_assert_eq!(chain_tip_height(&conn).unwrap(), tip);
                conn.execute(
                    "DELETE FROM addresses
                     WHERE account_id = :account_id AND key_scope = :key_scope
                     AND transparent_child_index = :index",
                    named_params![
                        ":account_id": account_ref.0,
                        ":key_scope": KeyScope::EXTERNAL.encode(),
                        ":index": scenario.hole.index(),
                    ],
                )
                .unwrap();
                let payments = [
                    (scenario.hole, hole_height),
                    (scenario.moving, moving_height),
                ];
                for (((index, height), value), prevout) in
                    payments.iter().zip(scenario.values).zip(&scenario.prevouts)
                {
                    store_tx(
                        &conn,
                        &network,
                        &paying_tx(
                            external_address(&ufvk, index.index()),
                            value.into_u64(),
                            prevout.clone(),
                        ),
                        Some(u32::from(*height)),
                    );
                }
                reconcile_and_extend_gaps(
                    &conn,
                    &network,
                    &gap_limits,
                    ReconcileScope::AllAddresses,
                )
                .unwrap();
                let hole_address = external_address(&ufvk, scenario.hole.index());
                prop_assert!(!output_recorded_at(&conn, &network, &hole_address));
                let watched = watch_window(
                    &conn,
                    account_ref,
                    TransparentKeyScope::EXTERNAL,
                    gap_limits.external(),
                )
                .unwrap()
                .unwrap();
                prop_assert!(watched.start() > scenario.hole);
                // A receipt path that does not set the exposure height leaves the row unexposed.
                conn.execute(
                    "UPDATE addresses SET exposed_at_height = NULL
                     WHERE account_id = :account_id AND key_scope = :key_scope
                     AND transparent_child_index = :index",
                    named_params![
                        ":account_id": account_ref.0,
                        ":key_scope": KeyScope::EXTERNAL.encode(),
                        ":index": scenario.moving.index(),
                    ],
                )
                .unwrap();

                let (issue_window, selected) = select_addrs_to_reserve(
                    &conn,
                    &network,
                    &gap_limits,
                    account_ref,
                    TransparentKeyScope::EXTERNAL,
                    usize::try_from(gap_limits.external().get()).unwrap(),
                )
                .unwrap();
                prop_assert!(output_recorded_at(&conn, &network, &hole_address));
                prop_assert_eq!(issue_window, exp_issue_window);

                let stored_in_window = |index: NonHardenedChildIndex| -> (bool, bool) {
                    conn.query_row(
                        "SELECT COUNT(*) > 0, COUNT(exposed_at_height) > 0 FROM addresses
                         WHERE account_id = :account_id AND key_scope = :key_scope
                         AND transparent_child_index = :index",
                        named_params![
                            ":account_id": account_ref.0,
                            ":key_scope": KeyScope::EXTERNAL.encode(),
                            ":index": index.index(),
                        ],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap()
                };
                let mut exp_selected = Vec::new();
                for index in (exp_issue_window.start().index()..=exp_issue_window.last().index())
                    .map(NonHardenedChildIndex::const_from_index)
                {
                    let (stored, exposed) = stored_in_window(index);
                    prop_assert!(stored, "the issue window index {:?} is stored", index);
                    if !exposed && !paid.contains(&index) {
                        exp_selected.push(index);
                    }
                }
                prop_assert_eq!(
                    selected
                        .iter()
                        .map(|(_, _, index, _, _)| *index)
                        .collect::<Vec<_>>(),
                    exp_selected
                );
                Ok(())
            })
            .unwrap();
    }

    /// Advancing the gap limit recognizes stored involvement with each address the advance
    /// exposes, and an address recognized in one window moves the gap far enough to expose the
    /// next, so a single call converges on involvement straddling several windows.
    #[test]
    fn gap_advance_reaches_a_fixpoint_across_windows() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let account_uuid = account.id();
        let birthday_height = u32::from(account.birthday().height());
        let ufvk = account.usk().to_unified_full_viewing_key();

        // With the default external gap limit of 10, these indices straddle three successive
        // windows: 0..10 exposes 3, whose use moves the gap to 4..14, which exposes 12, whose
        // use moves it to 13..23, which exposes 21.
        let involved_indices = [3u32, 12, 21];
        let addresses = involved_indices
            .iter()
            .map(|i| external_address(&ufvk, *i))
            .collect::<Vec<_>>();

        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            for (n, address) in addresses.iter().enumerate() {
                store_tx(
                    &conn,
                    &network,
                    &paying_tx(
                        *address,
                        10_000,
                        OutPoint::new([u8::try_from(n).unwrap(); 32], 0),
                    ),
                    Some(birthday_height + 10 + u32::try_from(n).unwrap()),
                );
            }
            conn.commit().unwrap();
        }

        // A gap advance with no import: nothing has changed but the wallet's own gap machinery.
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            let account_ref = get_account_ref(&conn, account_uuid).unwrap();
            generate_gap_addresses(
                &conn,
                &network,
                &GapLimits::default(),
                account_ref,
                TransparentKeyScope::EXTERNAL,
                UnifiedAddressRequest::ALLOW_ALL,
                false,
            )
            .unwrap();

            assert_eq!(
                watch_window(
                    &conn,
                    account_ref,
                    TransparentKeyScope::EXTERNAL,
                    GapLimits::default().external(),
                )
                .unwrap()
                .map(|w| w.start()),
                NonHardenedChildIndex::from_index(22),
                "the gap advanced past the highest recognized index",
            );
            conn.commit().unwrap();
        }

        let conn = &st.wallet().db().conn;
        let mut expected = addresses
            .iter()
            .map(|a| (a.encode(&network), 10_000, false))
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(received_outputs(conn), expected);
        assert_eq!(spend_search_queue(conn).len(), involved_indices.len());
    }

    /// The greatest number of blocks below the chain tip at which [`arb_payment_history`] mines
    /// a payment: twice the settlement depth, so that about half of the payments are settled.
    const MAX_PAYMENT_DEPTH: u32 = 2 * SETTLEMENT_DEPTH;

    /// A mined payment to an external address of the test account.
    #[derive(Clone, Debug)]
    struct ExternalPayment {
        index: NonHardenedChildIndex,
        mined_height: BlockHeight,
        value: Zatoshis,
        prevout: OutPoint,
    }

    /// Returns a strategy for a chain tip and payments mined at most [`MAX_PAYMENT_DEPTH`] blocks
    /// below it, to external indices below [`INDEX_BOUND`].
    fn arb_payment_history() -> impl Strategy<Value = (BlockHeight, Vec<ExternalPayment>)> {
        arb_block_height()
            .prop_map(|h| h + MAX_PAYMENT_DEPTH)
            .prop_flat_map(|tip| {
                let payment = (
                    arb_non_hardened_child_index(INDEX_BOUND),
                    0..=MAX_PAYMENT_DEPTH,
                    arb_zatoshis(),
                    arb_outpoint(),
                )
                    .prop_map(move |(index, depth, value, prevout)| {
                        ExternalPayment {
                            index,
                            mined_height: tip - depth,
                            value,
                            prevout,
                        }
                    });
                (Just(tip), vec(payment, 0..=MAX_INDEX_SET_LEN))
            })
    }

    /// The watch window is [`Window::compute`] over the indices that received a mined payment,
    /// and the issue window is [`Window::compute`] over those whose payment is settled at the
    /// chain tip, whatever the window size. A payment to an index past the first gap, including
    /// one that leaves a leading gap below it, does not move either window.
    #[test]
    fn stored_windows_are_the_computed_windows() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let ufvk = account.usk().to_unified_full_viewing_key();

        let strategy = (arb_payment_history(), arb_window_size());
        TestRunner::default()
            .run(&strategy, |((tip, payments), size)| {
                let used = payments.iter().map(|p| p.index).collect::<BTreeSet<_>>();
                let settled = payments
                    .iter()
                    .filter(|p| settled_at_or_below(tip).is_some_and(|h| p.mined_height <= h))
                    .map(|p| p.index)
                    .collect::<BTreeSet<_>>();
                let exp_watch_window = Window::compute(&used, size);
                let exp_issue_window = Window::compute(&settled, size);

                // Each case runs in a transaction that is dropped, and so rolled back.
                let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
                let account_ref = get_account_ref(&conn, account.id()).unwrap();
                if let Some(&last_paid) = used.last() {
                    generate_address_range(
                        &conn,
                        &network,
                        account_ref,
                        TransparentKeyScope::EXTERNAL,
                        UnifiedAddressRequest::ALLOW_ALL,
                        NonHardenedChildIndex::ZERO..=last_paid,
                        false,
                    )
                    .unwrap();
                }
                for payment in &payments {
                    store_tx(
                        &conn,
                        &network,
                        &paying_tx(
                            external_address(&ufvk, payment.index.index()),
                            payment.value.into_u64(),
                            payment.prevout.clone(),
                        ),
                        Some(u32::from(payment.mined_height)),
                    );
                }
                reconcile_observations(
                    &conn,
                    &network,
                    &GapLimits::default(),
                    ReconcileScope::AllAddresses,
                )
                .unwrap();

                prop_assert_eq!(
                    watch_window(&conn, account_ref, TransparentKeyScope::EXTERNAL, size).unwrap(),
                    exp_watch_window
                );
                prop_assert_eq!(
                    issue_window(
                        &conn,
                        account_ref,
                        TransparentKeyScope::EXTERNAL,
                        size,
                        Some(tip)
                    )
                    .unwrap(),
                    exp_issue_window
                );
                Ok(())
            })
            .unwrap();
    }

    /// A stored transaction that only spends from a wallet address is recognized through its
    /// input observation. When the wallet does not hold the transaction that created the spent
    /// output, it records an intent to retrieve it.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn input_involvement_requests_an_absent_prevout() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account_uuid = st.test_account().unwrap().id();
        let mined_height = u32::from(st.test_account().unwrap().birthday().height()) + 10;

        let secret_key = SecretKey::from_secret_bytes([0x2B; 32]).unwrap();
        let pubkey = secp256k1::PublicKey::from_secret_key(&secret_key);

        let prevout = OutPoint::new([0xC0; 32], 3);
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(
                &conn,
                &network,
                &spending_tx(&pubkey, prevout.clone(), 50_000),
                Some(mined_height),
            );
            conn.commit().unwrap();
        }

        st.wallet_mut()
            .import_standalone_transparent_pubkey(account_uuid, pubkey)
            .unwrap();

        let conn = &st.wallet().db().conn;

        // The spent output is not recoverable from anything the wallet holds, so it asks for the
        // transaction that created it.
        assert_eq!(enhancement_queue(conn), vec![prevout.hash().to_vec()]);
        assert!(received_outputs(conn).is_empty());
    }

    /// When the wallet does hold the transaction that created the spent output, the output and
    /// its spend are recovered from stored data, with no request to the network.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn input_involvement_recovers_a_stored_prevout() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account_uuid = st.test_account().unwrap().id();
        let mined_height = u32::from(st.test_account().unwrap().birthday().height()) + 10;

        let secret_key = SecretKey::from_secret_bytes([0x2B; 32]).unwrap();
        let pubkey = secp256k1::PublicKey::from_secret_key(&secret_key);
        let address = TransparentAddress::from_pubkey(&pubkey);

        // The transaction that paid the address, which the wallet stores but has never
        // recognized, and the transaction that spends its output.
        let funding_tx = paying_tx(address, 75_000, OutPoint::new([0xB0; 32], 0));
        let prevout = OutPoint::new(funding_tx.txid().into(), 0);
        let spend_tx = spending_tx(&pubkey, prevout.clone(), 70_000);
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(&conn, &network, &funding_tx, Some(mined_height));
            store_tx(&conn, &network, &spend_tx, Some(mined_height + 1));
            conn.commit().unwrap();
        }

        st.wallet_mut()
            .import_standalone_transparent_pubkey(account_uuid, pubkey)
            .unwrap();

        let conn = &st.wallet().db().conn;

        // The output is recovered from the stored transaction and recorded as spent.
        assert_eq!(
            received_outputs(conn),
            vec![(address.encode(&network), 75_000, true)]
        );

        // Nothing the wallet needs is missing, so it asks for nothing it already holds: the only
        // request is for the transaction that funded the one paying the wallet.
        assert_eq!(enhancement_queue(conn), vec![vec![0xB0; 32]]);
    }

    /// Reads the scan queue as `(start, end, priority)`, ordered by start height.
    fn scan_queue(conn: &rusqlite::Connection) -> Vec<(u32, u32, i64)> {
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

    /// Involvement mined below an account's birthday lowers the birthday to the earliest height
    /// at which the account is now known to have been active, and queues the range this widens
    /// for scanning in every pool.
    #[test]
    fn involvement_below_the_birthday_lowers_it() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let activation = u32::from(st.test_account().unwrap().birthday().height());

        // An account whose recorded birthday is later than its earliest activity.
        let claimed_birthday_height = activation + 100;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                BlockHeight::from(claimed_birthday_height - 1),
                BlockHash([1; 32]),
            ),
            None,
        );
        let usk = UnifiedSpendingKey::from_seed(&network, &[0x77; 32], AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        let earliest = activation + 20;
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            for (index, height) in [(0u32, activation + 40), (1, earliest)] {
                store_tx(
                    &conn,
                    &network,
                    &paying_tx(
                        external_address(&ufvk, index),
                        20_000,
                        OutPoint::new([u8::try_from(index).unwrap(); 32], 0),
                    ),
                    Some(height),
                );
            }
            conn.commit().unwrap();
        }

        let account = st
            .wallet_mut()
            .import_account_ufvk("imported", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap();

        let conn = &st.wallet().db().conn;

        // The birthday follows the earliest height at which the account is now known to have
        // been involved, not the later of the two.
        assert_eq!(
            crate::wallet::account_birthday(conn, account.id()).unwrap(),
            BlockHeight::from(earliest),
        );

        // The widened range is queued for scanning, at a priority that will advance the
        // fully-scanned height: `Historic`, except for the part of it in the chain-tip pruning
        // window, which has `Anchor` priority.
        let rescan_priorities = [
            priority_code(&ScanPriority::Historic),
            priority_code(&ScanPriority::Anchor),
        ];
        let queued = scan_queue(conn);
        let rescanned_from_earliest = queued
            .iter()
            .filter(|(_, _, priority)| rescan_priorities.contains(priority))
            .try_fold(earliest, |covered, (start, end, _)| {
                (*start <= covered).then_some(std::cmp::max(covered, *end))
            });
        assert!(
            rescanned_from_earliest.is_some_and(|end| end >= claimed_birthday_height),
            "the range from the lowered birthday to the claimed one is queued: {queued:?}",
        );
    }

    /// The index migration recovers involvement from a wallet that already holds complete
    /// transaction data: it populates the index from the stored transactions, then checks the
    /// whole index against the address book. Both steps are exercised here in the order the
    /// migration runs them, against a wallet whose stored transaction pays an address that was
    /// never recognized.
    #[test]
    fn migration_backfill_recovers_stored_involvement() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let birthday_height = u32::from(account.birthday().height());
        let ufvk = account.usk().to_unified_full_viewing_key();
        let address = external_address(&ufvk, 4);

        // A wallet as it stands before the migration: complete transaction data is stored, and
        // nothing records which addresses that data names.
        let tx = paying_tx(address, 31_000, OutPoint::new([0xE0; 32], 0));
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(&conn, &network, &tx, Some(birthday_height + 10));
            conn.execute("DELETE FROM transparent_tx_address_observations", [])
                .unwrap();
            conn.commit().unwrap();
        }
        assert!(received_outputs(&st.wallet().db().conn).is_empty());

        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            backfill_observations(&conn, &network).unwrap();
            reconcile_and_extend_gaps(
                &conn,
                &network,
                &GapLimits::default(),
                ReconcileScope::AllAddresses,
            )
            .unwrap();
            conn.commit().unwrap();
        }

        assert_eq!(
            received_outputs(&st.wallet().db().conn),
            vec![(address.encode(&network), 31_000, false)]
        );
    }

    /// Reconciliation is idempotent: running it again over the same addresses records nothing
    /// further, whatever the wallet has already recorded.
    #[test]
    fn reconciliation_is_idempotent() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let account_uuid = account.id();
        let birthday_height = u32::from(account.birthday().height());
        let ufvk = account.usk().to_unified_full_viewing_key();
        let address = external_address(&ufvk, 3);

        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(
                &conn,
                &network,
                &paying_tx(address, 42_000, OutPoint::new([0xD0; 32], 0)),
                Some(birthday_height + 10),
            );
            conn.commit().unwrap();
        }

        let snapshot = |st: &TestState<_, TestDb, _>| {
            let conn = &st.wallet().db().conn;
            (
                received_outputs(conn),
                enhancement_queue(conn),
                spend_search_queue(conn),
            )
        };

        let reconcile = |st: &mut TestState<_, TestDb, _>| {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            let account_ref = get_account_ref(&conn, account_uuid).unwrap();
            generate_gap_addresses(
                &conn,
                &network,
                &GapLimits::default(),
                account_ref,
                TransparentKeyScope::EXTERNAL,
                UnifiedAddressRequest::ALLOW_ALL,
                false,
            )
            .unwrap();
            conn.commit().unwrap();
        };

        reconcile(&mut st);
        let after_first = snapshot(&st);
        assert_eq!(after_first.0.len(), 1);

        reconcile(&mut st);
        assert_eq!(snapshot(&st), after_first);

        // An explicit whole-book pass, as an account import and the index backfill run, reaches
        // the same state.
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            reconcile_and_extend_gaps(
                &conn,
                &network,
                &GapLimits::default(),
                ReconcileScope::AllAddresses,
            )
            .unwrap();
            conn.commit().unwrap();
        }
        assert_eq!(snapshot(&st), after_first);
    }

    /// Reads back every observation row in the wallet, as `(involvement, address)`.
    fn all_observed_addresses(conn: &rusqlite::Connection) -> Vec<(i64, String)> {
        let mut stmt = conn
            .prepare(
                "SELECT involvement, address FROM transparent_tx_address_observations
                 ORDER BY involvement, address",
            )
            .unwrap();
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    /// Scanning a compact block that pays the wallet records the addresses paid by every output
    /// of that transaction, including those the wallet does not control. A compact input carries
    /// no `scriptSig`, so no input observation is available at this fidelity.
    #[test]
    fn compact_scan_feeds_the_index() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let ufvk = st
            .test_account()
            .unwrap()
            .usk()
            .to_unified_full_viewing_key();

        let wallet_address = external_address(&ufvk, 0);
        let other_address = TransparentAddress::PublicKeyHash([0x9E; 20]);

        let (h, _, _) = st.generate_next_block_transparent(
            &[OutPoint::new([0x77; 32], 1)],
            &[
                (wallet_address, Zatoshis::const_from_u64(60_000)),
                (other_address, Zatoshis::const_from_u64(40_000)),
            ],
        );
        st.scan_cached_blocks(h, 1);

        assert_eq!(
            all_observed_addresses(&st.wallet().db().conn),
            vec![
                (Involvement::Output.encode(), other_address.encode(&network)),
                (
                    Involvement::Output.encode(),
                    wallet_address.encode(&network)
                ),
            ]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>(),
        );
    }

    /// Storing complete transaction data records both involvement directions, for every address
    /// the data names.
    #[test]
    fn store_decrypted_tx_feeds_the_index() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let birthday_height = account.birthday().height();
        let ufvk = account.usk().to_unified_full_viewing_key();

        let wallet_address = external_address(&ufvk, 0);
        let prevout = OutPoint::new([0x88; 32], 2);
        let tx = paying_tx(wallet_address, 55_000, prevout.clone());

        // Recording a received output needs the wallet's view of the chain.
        st.wallet_mut()
            .db_mut()
            .update_chain_tip(birthday_height + 10)
            .unwrap();

        zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(
            &network,
            st.wallet_mut(),
            &tx,
            Some(birthday_height + 5),
        )
        .unwrap();

        let observed = all_observed_addresses(&st.wallet().db().conn);
        assert!(
            observed.contains(&(
                Involvement::Output.encode(),
                wallet_address.encode(&network)
            )),
            "the paid address is observed: {observed:?}",
        );
        assert!(
            observed
                .iter()
                .any(|(involvement, _)| *involvement == Involvement::Input.encode()),
            "the address the input's scriptSig reveals is observed: {observed:?}",
        );
    }

    #[test]
    fn storing_pq_spend_links_rolls_back_on_error() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let height = account.birthday().height() + 10;
        let address = external_address(&account.usk().to_unified_full_viewing_key(), 0);
        st.wallet_mut().db_mut().update_chain_tip(height).unwrap();

        let legacy = OutPoint::new([0x88; 32], 2);
        let pq = OutPoint::new([0x99; 32], 3);
        let coin_value = Zatoshis::const_from_u64(1000);
        // A payment to a recognized legacy address makes the mixed transaction
        // relevant to the wallet; both funding outpoints are not yet known to it.
        let bundle = Bundle::from_parts(
            vec![TxIn::from_parts(legacy, Script::default(), u32::MAX)],
            vec![TxOut::new(
                (coin_value + coin_value).unwrap(),
                Script::from(&address.script()),
            )],
            vec![pq::Input::new(pq.clone(), Script::default(), u32::MAX).unwrap()],
            vec![],
            TransparentAuthorized,
        );
        let tx = TransactionData::from_parts_v7(
            BranchId::Nu8,
            0,
            height + 100,
            ZatBalance::zero(),
            |_| Some(coin_value),
            Zatoshis::ZERO,
            Zatoshis::ZERO,
            Some(bundle),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap();

        let snapshot = |conn: &rusqlite::Connection| {
            let transaction_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM transactions", [], |row| row.get(0))
                .unwrap();
            let spend_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM transparent_spend_map", [], |row| {
                    row.get(0)
                })
                .unwrap();
            (transaction_count, spend_count, all_observed_addresses(conn))
        };
        let before = snapshot(&st.wallet().db().conn);
        st.wallet()
            .db()
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER reject_pq_spend BEFORE INSERT ON transparent_spend_map
             WHEN NEW.prevout_output_index = 3
             BEGIN SELECT RAISE(ABORT, 'test PQ spend rollback'); END",
            )
            .unwrap();
        let result = zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(
            &network,
            st.wallet_mut(),
            &tx,
            None,
        );
        assert_matches!(result, Err(SqliteClientError::DbError(err)) if err.to_string().contains("test PQ spend rollback"));
        assert_eq!(snapshot(&st.wallet().db().conn), before);

        let conn = &st.wallet().db().conn;
        conn.execute_batch("DROP TRIGGER reject_pq_spend").unwrap();
        zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(
            &network,
            st.wallet_mut(),
            &tx,
            None,
        )
        .unwrap();
        let after = snapshot(&st.wallet().db().conn);
        assert_eq!(after.0, before.0 + 1);
        assert_eq!(after.1, before.1 + 2);
    }

    /// A transaction the wallet itself created and stored for sending feeds the index too: the
    /// wallet holds its complete data, and it may pay an address no account has derived yet.
    #[test]
    fn store_transaction_to_be_sent_feeds_the_index() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let account_uuid = account.account().id();
        let target_height = TargetHeight::from(account.birthday().height() + 1);

        let recipient = TransparentAddress::PublicKeyHash([0xAB; 20]);
        let tx = paying_tx(recipient, 12_000, OutPoint::new([0x99; 32], 0));

        st.wallet_mut()
            .store_transactions_to_be_sent(&[SentTransaction::new(
                &tx,
                time::OffsetDateTime::now_utc(),
                target_height,
                account_uuid,
                &[],
                Zatoshis::const_from_u64(1_000),
                &[],
            )])
            .unwrap();

        let observed = all_observed_addresses(&st.wallet().db().conn);
        assert!(
            observed.contains(&(Involvement::Output.encode(), recipient.encode(&network))),
            "the address the wallet paid is observed: {observed:?}",
        );
    }

    /// Recording an empty set of observations touches nothing, so a caller may record the
    /// (empty) observations of a transaction whose row it has not created.
    #[test]
    fn empty_observations_touch_nothing() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();

        let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
        // `TxRef(1)` names no row, so a write here would violate the foreign key.
        put_observations(&conn, &network, TxRef(1), &[]).unwrap();
        assert!(all_observed_addresses(&conn).is_empty());
        conn.commit().unwrap();
    }

    /// Inserts a transaction row whose stored bytes are not a transaction, as a wallet that
    /// suffered partial data loss would hold.
    #[cfg(feature = "transparent-key-import")]
    fn store_truncated_tx(conn: &rusqlite::Transaction<'_>, txid: &[u8; 32], mined: u32) -> TxRef {
        conn.query_row(
            "INSERT INTO transactions (txid, raw, expiry_height, mined_height, min_observed_height)
             VALUES (:txid, X'DEADBEEF', 0, :mined, :mined)
             RETURNING id_tx",
            named_params! { ":txid": &txid[..], ":mined": mined },
            |row| row.get::<_, i64>(0).map(TxRef),
        )
        .unwrap()
    }

    /// Reconciliation must never fail on stored bytes it cannot parse. It runs inside the index
    /// migration, which cannot be reverted, so an error there would leave the wallet unable to
    /// open; the backfill that populates the index already skips such rows, and every path that
    /// reads them back has to agree.
    ///
    /// Two sites read stored transactions back: recovering the output an input spends, and
    /// recomputing the fee of a transaction that spends a recovered output. Both are lenient
    /// shared code, reached from either path, so each is exercised once here: the fee
    /// recomputation over the migration path, and the prevout recovery over the runtime paths
    /// (receiver import and gap advance), which are also shown to complete.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn unparseable_stored_transactions_do_not_abort_reconciliation() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::file_backed())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let account_uuid = account.account().id();
        let birthday_height = u32::from(account.birthday().height());
        let ufvk = account.usk().to_unified_full_viewing_key();

        let pubkey = secp256k1::PublicKey::from_secret_key(
            &SecretKey::from_secret_bytes([0x4D; 32]).unwrap(),
        );

        // Hazard 1: transaction B spends an output of transaction A, whose stored bytes are
        // truncated, and reveals an address the wallet is about to import.
        let truncated_txid = [0xA0; 32];
        let prevout = OutPoint::new(truncated_txid, 0);

        // Hazard 2: transaction C spends an output paying a derived address of this wallet, and
        // its own stored bytes are truncated. Recognizing that output triggers a fee
        // recomputation that must skip C rather than fail on it.
        let derived = external_address(&ufvk, 3);
        let funding_tx = paying_tx(derived, 90_000, OutPoint::new([0xB0; 32], 0));
        let funding_txid = funding_tx.txid();

        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_truncated_tx(&conn, &truncated_txid, birthday_height + 1);
            store_tx(
                &conn,
                &network,
                &spending_tx(&pubkey, prevout.clone(), 30_000),
                Some(birthday_height + 2),
            );
            store_tx(&conn, &network, &funding_tx, Some(birthday_height + 3));

            let unparseable_spender = store_truncated_tx(&conn, &[0xC0; 32], birthday_height + 4);
            conn.execute(
                "INSERT INTO transparent_spend_map
                    (spending_transaction_id, prevout_txid, prevout_output_index)
                 VALUES (:spending_tx, :prevout_txid, 0)",
                named_params! {
                    ":spending_tx": unparseable_spender.0,
                    ":prevout_txid": funding_txid.as_ref(),
                },
            )
            .unwrap();
            conn.commit().unwrap();
        }

        // The migration path: backfill, then check the whole index against the address book.
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            backfill_observations(&conn, &network).unwrap();
            reconcile_and_extend_gaps(
                &conn,
                &network,
                &GapLimits::default(),
                ReconcileScope::AllAddresses,
            )
            .expect("unparseable stored data does not abort the migration");
            conn.commit().unwrap();
        }

        // The derived address was recognized despite the unparseable transaction that spends it.
        assert!(
            received_outputs(&st.wallet().db().conn)
                .iter()
                .any(|(address, _, _)| *address == derived.encode(&network)),
        );

        // The runtime path: importing the receiver that transaction B's `scriptSig` reveals.
        st.wallet_mut()
            .import_standalone_transparent_pubkey(account_uuid, pubkey)
            .expect("unparseable stored data does not abort an import");

        // The unrecoverable prevout yields no received output, and no error. Reconciliation asks
        // for the transaction that created it, but `queue_tx_retrieval` records enhancement
        // intent only for a transaction whose data the wallet lacks, and this row does hold
        // data — unusable data. Re-requesting it is that helper's decision to make, not this
        // module's; what matters here is that the wallet neither fails nor invents an output.
        assert!(
            !received_outputs(&st.wallet().db().conn)
                .iter()
                .any(|(_, value, _)| *value == 30_000),
        );

        // And the runtime gap-advance path likewise completes.
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            let account_ref = get_account_ref(&conn, account_uuid).unwrap();
            generate_gap_addresses(
                &conn,
                &network,
                &GapLimits::default(),
                account_ref,
                TransparentKeyScope::EXTERNAL,
                UnifiedAddressRequest::ALLOW_ALL,
                false,
            )
            .expect("unparseable stored data does not abort a gap advance");
            conn.commit().unwrap();
        }

        // The wallet still opens: a fresh connection to the same file reads the schema back.
        let reopened = rusqlite::Connection::open(st.wallet().data_file_path()).unwrap();
        assert!(
            reopened
                .query_row(
                    "SELECT COUNT(*) FROM transparent_tx_address_observations",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
                > 0
        );
    }

    /// Recognizing involvement below Sapling activation still lowers the birthday — every height
    /// floor derived from it must follow the evidence — but queues no scanning below activation,
    /// where no shielded pool exists for the account to have history in.
    #[test]
    fn birthday_lowering_clamps_the_queued_range_to_activation() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let activation = u32::from(
            network
                .activation_height(NetworkUpgrade::Sapling)
                .expect("the test network activates Sapling"),
        );

        let claimed_birthday_height = activation + 100;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                BlockHeight::from(claimed_birthday_height - 1),
                BlockHash([1; 32]),
            ),
            None,
        );
        let usk = UnifiedSpendingKey::from_seed(&network, &[0x9C; 32], AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        let below_activation = activation - 5;
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(
                &conn,
                &network,
                &paying_tx(
                    external_address(&ufvk, 0),
                    17_000,
                    OutPoint::new([0xF0; 32], 0),
                ),
                Some(below_activation),
            );
            conn.commit().unwrap();
        }

        let account = st
            .wallet_mut()
            .import_account_ufvk("imported", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap();

        let conn = &st.wallet().db().conn;

        // The birthday follows the evidence, below activation.
        assert_eq!(
            crate::wallet::account_birthday(conn, account.id()).unwrap(),
            BlockHeight::from(below_activation),
        );

        // No scan work is queued below activation. The widened range is queued at `Historic`
        // priority, except for the part of it in the chain-tip pruning window, which has `Anchor`
        // priority.
        let rescan_priorities = [
            priority_code(&ScanPriority::Historic),
            priority_code(&ScanPriority::Anchor),
        ];
        let queued = scan_queue(conn);
        assert!(
            queued.iter().all(|(start, _, priority)| {
                !rescan_priorities.contains(priority) || *start >= activation
            }),
            "no rescan range starts below Sapling activation: {queued:?}",
        );
        let rescanned_from_activation = queued
            .iter()
            .filter(|(_, _, priority)| rescan_priorities.contains(priority))
            .try_fold(activation, |covered, (start, end, _)| {
                (*start == covered).then_some(*end)
            });
        assert!(
            rescanned_from_activation.is_some_and(|end| end >= claimed_birthday_height),
            "the range from activation to the claimed birthday is queued: {queued:?}",
        );
    }

    /// Lowering a birthday leaves no `Ignored` range between the new birthday and the previous
    /// one. An `Ignored` entry reaching above the previous birthday is queued in full: were only
    /// the part of it below that birthday queued, the remainder would survive as a region
    /// `suggest_scan_ranges` never offers, which no later lowering revisits because the birthday
    /// no longer sits above it.
    #[test]
    fn birthday_lowering_requeues_ignored_ranges_in_full() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let activation = u32::from(st.test_account().unwrap().birthday().height());

        let claimed_birthday_height = activation + 1000;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                BlockHeight::from(claimed_birthday_height - 1),
                BlockHash([4; 32]),
            ),
            None,
        );
        let usk = UnifiedSpendingKey::from_seed(&network, &[0xD3; 32], AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        let account = st
            .wallet_mut()
            .import_account_ufvk("imported", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap();
        let chain_end = claimed_birthday_height + 500;
        st.wallet_mut()
            .db_mut()
            .update_chain_tip(BlockHeight::from(chain_end - 1))
            .unwrap();

        // A queue whose ignored region reaches above the recorded birthday, as it does wherever
        // the wallet's scanning floor once stood higher than that birthday. The region is
        // recorded in two adjacent entries, the shape a queue takes when successive writers each
        // skipped their own part of it.
        let ignored_split = claimed_birthday_height + 100;
        let ignored_end = claimed_birthday_height + 200;
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            conn.execute("DELETE FROM scan_queue", []).unwrap();
            insert_queue_entries(
                &conn,
                [
                    ScanRange::from_parts(
                        BlockHeight::from(activation)..BlockHeight::from(ignored_split),
                        ScanPriority::Ignored,
                    ),
                    ScanRange::from_parts(
                        BlockHeight::from(ignored_split)..BlockHeight::from(ignored_end),
                        ScanPriority::Ignored,
                    ),
                    ScanRange::from_parts(
                        BlockHeight::from(ignored_end)..BlockHeight::from(chain_end),
                        ScanPriority::Scanned,
                    ),
                ]
                .iter(),
            )
            .unwrap();
            conn.commit().unwrap();
        }

        let earlier = claimed_birthday_height - 300;
        zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(
            &network,
            st.wallet_mut(),
            &paying_tx(
                external_address(&ufvk, 0),
                29_000,
                OutPoint::new([0xD3; 32], 0),
            ),
            Some(BlockHeight::from(earlier)),
        )
        .unwrap();

        let conn = &st.wallet().db().conn;
        assert_eq!(
            crate::wallet::account_birthday(conn, account.id()).unwrap(),
            BlockHeight::from(earlier),
        );

        // Every height from the new birthday through the end of the formerly-ignored region is
        // offered for scanning, so `sync` skips none of it.
        let offered = suggest_scan_ranges(conn, ScanPriority::Historic).unwrap();
        assert!(
            offered.iter().any(|range| {
                u32::from(range.block_range().start) <= earlier
                    && u32::from(range.block_range().end) >= ignored_end
            }),
            "the widened range covers the whole formerly-ignored region: {offered:?}",
        );

        // The queue outside that region is untouched: what lies below the new birthday is still
        // ignored, and what was scanned above the region is still recorded as scanned.
        let queued = scan_queue(conn);
        assert!(
            queued.contains(&(activation, earlier, priority_code(&ScanPriority::Ignored))),
            "the range below the new birthday is still ignored: {queued:?}",
        );
        assert!(
            queued.contains(&(
                ignored_end,
                chain_end,
                priority_code(&ScanPriority::Scanned)
            )),
            "the scanned range above the widened one is untouched: {queued:?}",
        );
    }

    /// Lowering a birthday re-establishes `Anchor` priority over the chain-tip pruning window. The
    /// forced `Historic` rewrite of the widened range un-scans whatever part of the window it
    /// reaches; that part is given `Anchor` priority, so the wallet rescans the window before the
    /// rest of the widened range, and the part of the range below the window stays `Historic`.
    #[test]
    fn birthday_lowering_gives_the_pruning_window_anchor_priority() {
        use zcash_client_backend::data_api::ll::wallet::PRUNING_DEPTH;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let activation = u32::from(st.test_account().unwrap().birthday().height());

        let claimed_birthday_height = activation + 1000;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                BlockHeight::from(claimed_birthday_height - 1),
                BlockHash([5; 32]),
            ),
            None,
        );
        let usk = UnifiedSpendingKey::from_seed(&network, &[0xA9; 32], AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        let account = st
            .wallet_mut()
            .import_account_ufvk("imported", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap();

        // The imported account's birthday lies inside the chain-tip pruning window, whose lowest
        // block is `chain_tip - PRUNING_DEPTH + 1`.
        let chain_tip = claimed_birthday_height + 50;
        let window_start = chain_tip - PRUNING_DEPTH + 1;
        st.wallet_mut()
            .db_mut()
            .update_chain_tip(BlockHeight::from(chain_tip))
            .unwrap();

        // The wallet has scanned everything from its birthday to the chain tip.
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            conn.execute("DELETE FROM scan_queue", []).unwrap();
            insert_queue_entries(
                &conn,
                [ScanRange::from_parts(
                    BlockHeight::from(activation)..BlockHeight::from(chain_tip + 1),
                    ScanPriority::Scanned,
                )]
                .iter(),
            )
            .unwrap();
            conn.commit().unwrap();
        }

        // Involvement below the window lowers the birthday so that the widened range straddles
        // the window's lower bound.
        let earlier = window_start - 30;
        zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(
            &network,
            st.wallet_mut(),
            &paying_tx(
                external_address(&ufvk, 0),
                31_000,
                OutPoint::new([0xA9; 32], 0),
            ),
            Some(BlockHeight::from(earlier)),
        )
        .unwrap();

        let conn = &st.wallet().db().conn;
        assert_eq!(
            crate::wallet::account_birthday(conn, account.id()).unwrap(),
            BlockHeight::from(earlier),
        );

        let queued = scan_queue(conn);
        assert_eq!(
            queued,
            vec![
                (activation, earlier, priority_code(&ScanPriority::Scanned)),
                (
                    earlier,
                    window_start,
                    priority_code(&ScanPriority::Historic)
                ),
                (
                    window_start,
                    claimed_birthday_height,
                    priority_code(&ScanPriority::Anchor)
                ),
                (
                    claimed_birthday_height,
                    chain_tip + 1,
                    priority_code(&ScanPriority::Scanned)
                ),
            ],
            "the widened range is rescanned, its part in the pruning window first",
        );
    }

    /// Store-time recognition lowers the birthday too, not only reconciliation: a transaction
    /// arriving for an address the wallet already holds is the same evidence of earlier activity
    /// as one recognized when the address arrives.
    #[test]
    fn store_time_recognition_lowers_the_birthday() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let activation = u32::from(st.test_account().unwrap().birthday().height());

        let claimed_birthday_height = activation + 100;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                BlockHeight::from(claimed_birthday_height - 1),
                BlockHash([2; 32]),
            ),
            None,
        );
        let usk = UnifiedSpendingKey::from_seed(&network, &[0xB7; 32], AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        // The account is imported first, so its addresses are already in the book: recognition
        // happens when the transaction arrives, not when the address does.
        let account = st
            .wallet_mut()
            .import_account_ufvk("imported", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
            .unwrap();
        st.wallet_mut()
            .db_mut()
            .update_chain_tip(BlockHeight::from(claimed_birthday_height + 10))
            .unwrap();

        let earlier = claimed_birthday_height - 40;
        let tx = paying_tx(
            external_address(&ufvk, 0),
            23_000,
            OutPoint::new([0xE1; 32], 0),
        );
        zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(
            &network,
            st.wallet_mut(),
            &tx,
            Some(BlockHeight::from(earlier)),
        )
        .unwrap();

        assert_eq!(
            crate::wallet::account_birthday(&st.wallet().db().conn, account.id()).unwrap(),
            BlockHeight::from(earlier),
        );
    }

    /// The cascade is confluent across trigger orders: importing an account and then advancing
    /// the gap reaches the same state as advancing the gap and then importing.
    #[test]
    fn cascade_is_confluent_across_trigger_orders() {
        let build = || {
            let st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_account_from_sapling_activation(BlockHash([0; 32]))
                .build();
            let network = *st.network();
            let account = st.test_account().unwrap();
            let birthday_height = u32::from(account.birthday().height());
            let host_ufvk = account.usk().to_unified_full_viewing_key();

            // One transaction pays an address of the wallet's existing account beyond its
            // current gap; another pays an address of an account not yet imported.
            let guest_usk =
                UnifiedSpendingKey::from_seed(&network, &[0x3F; 32], AccountId::ZERO).unwrap();
            let guest_ufvk = guest_usk.to_unified_full_viewing_key();

            {
                let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
                store_tx(
                    &conn,
                    &network,
                    &paying_tx(
                        external_address(&host_ufvk, 4),
                        11_000,
                        OutPoint::new([0x51; 32], 0),
                    ),
                    Some(birthday_height + 5),
                );
                store_tx(
                    &conn,
                    &network,
                    &paying_tx(
                        external_address(&guest_ufvk, 1),
                        22_000,
                        OutPoint::new([0x52; 32], 0),
                    ),
                    Some(birthday_height + 6),
                );
                conn.commit().unwrap();
            }

            (st, guest_ufvk)
        };

        let advance_gap = |st: &TestState<_, TestDb, _>, network: &LocalNetwork| {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            let mut stmt = conn.prepare("SELECT id FROM accounts").unwrap();
            let ids = stmt
                .query_map([], |row| row.get::<_, i64>(0).map(crate::AccountRef))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            drop(stmt);
            for account_ref in ids {
                generate_gap_addresses(
                    &conn,
                    network,
                    &GapLimits::default(),
                    account_ref,
                    TransparentKeyScope::EXTERNAL,
                    UnifiedAddressRequest::ALLOW_ALL,
                    false,
                )
                .unwrap();
            }
            conn.commit().unwrap();
        };

        let snapshot = |st: &TestState<_, TestDb, _>| {
            let conn = &st.wallet().db().conn;
            (
                received_outputs(conn),
                enhancement_queue(conn),
                spend_search_queue(conn),
                all_observed_addresses(conn),
            )
        };

        // Order A: import, then advance the gap.
        let (mut st_a, guest_ufvk) = build();
        let network = *st_a.network();
        let birthday = st_a.test_account().unwrap().birthday().clone();
        st_a.wallet_mut()
            .import_account_ufvk(
                "guest",
                &guest_ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap();
        advance_gap(&st_a, &network);

        // Order B: advance the gap, then import.
        let (mut st_b, guest_ufvk_b) = build();
        advance_gap(&st_b, &network);
        st_b.wallet_mut()
            .import_account_ufvk(
                "guest",
                &guest_ufvk_b,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap();

        assert_eq!(snapshot(&st_a), snapshot(&st_b));
        assert_eq!(snapshot(&st_a).0.len(), 2);
    }

    /// A cascade that fails partway leaves nothing behind: the reconciliation writes are many,
    /// and they are only ever issued inside a caller-provided transaction.
    #[test]
    fn cascade_rolls_back_on_error() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let birthday_height = u32::from(account.birthday().height());
        let ufvk = account.usk().to_unified_full_viewing_key();

        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(
                &conn,
                &network,
                &paying_tx(
                    external_address(&ufvk, 2),
                    64_000,
                    OutPoint::new([0x6A; 32], 0),
                ),
                Some(birthday_height + 7),
            );
            conn.commit().unwrap();
        }

        assert!(received_outputs(&st.wallet().db().conn).is_empty());

        let result = st
            .wallet_mut()
            .db_mut()
            .transactionally::<_, (), SqliteClientError>(|wdb| {
                reconcile_and_extend_gaps(
                    wdb.conn.0,
                    &network,
                    &GapLimits::default(),
                    ReconcileScope::AllAddresses,
                )?;
                // The cascade has written by this point; the error is what unwinds it.
                Err(SqliteClientError::ChainHeightUnknown)
            });

        assert_matches!(result, Err(SqliteClientError::ChainHeightUnknown));
        assert!(
            received_outputs(&st.wallet().db().conn).is_empty(),
            "no part of the cascade persisted",
        );
    }

    /// A stored transaction whose value balances do not sum within range parses cleanly but has
    /// no computable fee. Reconciliation recomputes the fee of every transaction that spends an
    /// output it recognizes, so such a transaction must be skipped there for the same reason
    /// unparseable bytes are: nothing in this module may fail on data the wallet already holds.
    #[test]
    fn fee_computation_overflow_does_not_abort_reconciliation() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let birthday_height = u32::from(account.birthday().height());
        let ufvk = account.usk().to_unified_full_viewing_key();

        let derived = external_address(&ufvk, 5);
        let funding_tx = paying_tx(derived, 90_000, OutPoint::new([0xD1; 32], 0));
        let funding_txid = funding_tx.txid();

        // Three outputs of the whole money supply sum past the representable range, so
        // `Transaction::fee_paid` reports an overflow rather than a fee.
        let overflow_tx = transaction(
            vec![TxIn::from_parts(
                OutPoint::new(funding_txid.into(), 0),
                push_script(&[&[0x30; 71], &pubkey_bytes()]),
                0,
            )],
            (0..3)
                .map(|_| {
                    TxOut::new(
                        Zatoshis::const_from_u64(MAX_MONEY),
                        Script::from(&TransparentAddress::PublicKeyHash([0xD2; 20]).script()),
                    )
                })
                .collect(),
        );

        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(&conn, &network, &funding_tx, Some(birthday_height + 3));
            let overflow_ref = store_tx(&conn, &network, &overflow_tx, Some(birthday_height + 4));
            // The spend is recorded against the outpoint, so recognizing the funding output
            // links it and brings the overflowing transaction into the fee recomputation.
            conn.execute(
                "INSERT INTO transparent_spend_map
                    (spending_transaction_id, prevout_txid, prevout_output_index)
                 VALUES (:spending_tx, :prevout_txid, 0)",
                named_params! {
                    ":spending_tx": overflow_ref.0,
                    ":prevout_txid": funding_txid.as_ref(),
                },
            )
            .unwrap();
            conn.commit().unwrap();
        }

        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            backfill_observations(&conn, &network).unwrap();
            reconcile_and_extend_gaps(
                &conn,
                &network,
                &GapLimits::default(),
                ReconcileScope::AllAddresses,
            )
            .expect("an uncomputable fee does not abort reconciliation");
            conn.commit().unwrap();
        }

        // The output was recognized, and the transaction with no computable fee still has none.
        let conn = &st.wallet().db().conn;
        assert!(
            received_outputs(conn)
                .iter()
                .any(|(address, _, _)| *address == derived.encode(&network)),
        );
        assert!(
            conn.query_row(
                "SELECT fee IS NULL FROM transactions WHERE txid = :txid",
                named_params! { ":txid": overflow_tx.txid().as_ref() },
                |row| row.get::<_, bool>(0),
            )
            .unwrap(),
            "the transaction with no computable fee still has none",
        );
    }

    /// The state a wallet is left in when a transaction reaches it before the output that
    /// transaction spends: the transaction is stored and its payment to a wallet account is
    /// recorded, but no account is known to have funded it, so the spend is held against the
    /// outpoint and nothing records which account paid for its outputs.
    ///
    /// Returns the spending transaction and the guest account's key.
    pub(crate) fn store_spend_before_its_prevout<C>(
        st: &mut TestState<C, TestDb, LocalNetwork>,
        host_address: TransparentAddress,
        stranger: TransparentAddress,
    ) -> (Transaction, UnifiedFullViewingKey) {
        let network = *st.network();
        let birthday_height = u32::from(st.test_account().unwrap().birthday().height());

        // An account the wallet has not yet imported, which funds the spending transaction.
        let guest_usk = UnifiedSpendingKey::from_seed(&network, &[0x2E; 32], AccountId::ZERO)
            .expect("the seed is a valid spending key seed");
        let guest_ufvk = guest_usk.to_unified_full_viewing_key();

        let funding_tx = paying_tx(
            external_address(&guest_ufvk, 0),
            400_000,
            OutPoint::new([0xF5; 32], 0),
        );
        let spend_tx = spending_tx_paying(
            OutPoint::new(funding_tx.txid().into(), 0),
            &[
                (internal_address(&guest_ufvk, 0), 250_000),
                (host_address, 100_000),
                (stranger, 40_000),
            ],
        );

        st.wallet_mut()
            .db_mut()
            .update_chain_tip(BlockHeight::from(birthday_height + 20))
            .unwrap();

        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(&conn, &network, &funding_tx, Some(birthday_height + 5));
            conn.commit().unwrap();
        }

        zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(
            &network,
            st.wallet_mut(),
            &spend_tx,
            Some(BlockHeight::from(birthday_height + 6)),
        )
        .unwrap();

        (spend_tx, guest_ufvk)
    }

    /// Recognizing the output a stored transaction spends links the spend, which is the moment
    /// the wallet learns which account funded that transaction. The funding attribution of its
    /// outputs has to be re-derived then: `store_decrypted_tx` derived none when the transaction
    /// was stored, because the spent output was not yet the wallet's, and nothing revisits a
    /// stored transaction on its own.
    ///
    /// The spending transaction's `scriptSig` names no wallet address here, so the only thing
    /// that recognizes it is the recovery of the output it spends.
    #[test]
    fn late_spend_linkage_attributes_the_spending_transaction() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let host = st.test_account().unwrap();
        let host_uuid = host.account().id().expose_uuid();
        let birthday = host.birthday().clone();
        let host_address = external_address(&host.usk().to_unified_full_viewing_key(), 0);
        let stranger = TransparentAddress::PublicKeyHash([0x77; 20]);

        let (spend_tx, guest_ufvk) =
            store_spend_before_its_prevout(&mut st, host_address, stranger);
        let spend_txid = spend_tx.txid();

        // The wallet holds the payment to the host account as a receipt from nobody: this is the
        // shape an external-receipt consumer misreads as a payment requiring a cost basis.
        assert_eq!(
            tx_output_accounts(&st.wallet().db().conn, spend_txid),
            vec![(1, None, Some(host_uuid))],
        );
        assert!(
            unattributed_receipts(&st.wallet().db().conn)
                .contains(&(spend_txid.as_ref().to_vec(), 1)),
        );

        // Importing the account that was paid by the spent output recognizes that output, which
        // links the spend and reveals which account funded the spending transaction.
        let guest_uuid = st
            .wallet_mut()
            .import_account_ufvk(
                "guest",
                &guest_ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap()
            .id()
            .expose_uuid();

        let conn = &st.wallet().db().conn;

        // Every output of the spending transaction now reports the account that funded it: the
        // change returned to that account, the transfer to another account of the same wallet,
        // and the payment to a recipient outside the wallet, which is a sent output with no
        // receiving account.
        assert_eq!(
            tx_output_accounts(conn, spend_txid),
            vec![
                (0, Some(guest_uuid), Some(guest_uuid)),
                (1, Some(guest_uuid), Some(host_uuid)),
                (2, Some(guest_uuid), None),
            ],
        );

        // Neither wallet-received output is an external receipt any longer.
        assert!(
            unattributed_receipts(conn)
                .iter()
                .all(|(txid, _)| txid != spend_txid.as_ref()),
            "no output of the spending transaction is reported as a receipt from nobody: {:?}",
            unattributed_receipts(conn),
        );
    }

    /// The attribution replay is idempotent, and runs only for the link that first makes the
    /// transaction wallet-funded. A later pass over an already-funded transaction replays
    /// nothing, even when its attribution is missing; restoring that state is the repair
    /// migration's job.
    #[test]
    fn attribution_replay_is_idempotent_and_runs_once() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let host = st.test_account().unwrap();
        let birthday = host.birthday().clone();
        let host_address = external_address(&host.usk().to_unified_full_viewing_key(), 0);
        let stranger = TransparentAddress::PublicKeyHash([0x77; 20]);

        let (spend_tx, guest_ufvk) =
            store_spend_before_its_prevout(&mut st, host_address, stranger);
        let spend_txid = spend_tx.txid();

        st.wallet_mut()
            .import_account_ufvk(
                "guest",
                &guest_ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap();

        let attributed = tx_output_accounts(&st.wallet().db().conn, spend_txid);
        assert_eq!(attributed.len(), 3);

        let reconcile = |st: &TestState<_, TestDb, _>| {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            reconcile_and_extend_gaps(
                &conn,
                &network,
                &GapLimits::default(),
                ReconcileScope::AllAddresses,
            )
            .unwrap();
            conn.commit().unwrap();
        };

        reconcile(&st);
        assert_eq!(
            tx_output_accounts(&st.wallet().db().conn, spend_txid),
            attributed,
            "a second pass records nothing further",
        );

        // A wallet whose spend was linked before the replay existed holds the linkage without
        // the attribution. Reconciliation leaves it so.
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            conn.execute(
                "DELETE FROM sent_notes
                 WHERE transaction_id = (SELECT id_tx FROM transactions WHERE txid = :txid)",
                named_params! { ":txid": spend_txid.as_ref() },
            )
            .unwrap();
            conn.commit().unwrap();
        }
        assert!(
            unattributed_receipts(&st.wallet().db().conn)
                .iter()
                .any(|(txid, _)| txid == spend_txid.as_ref()),
        );

        let stripped = tx_output_accounts(&st.wallet().db().conn, spend_txid);
        reconcile(&st);
        assert_eq!(
            tx_output_accounts(&st.wallet().db().conn, spend_txid),
            stripped,
            "a pass over an already-funded transaction replays nothing",
        );
    }

    /// A transaction recognized through the address its `scriptSig` reveals is attributed too:
    /// the direction in which the wallet learns of the spend does not change what the spend
    /// establishes about who funded the transaction.
    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn input_involvement_attributes_the_spending_transaction() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let account = st.test_account().unwrap();
        let account_uuid = account.account().id();
        let birthday_height = u32::from(account.birthday().height());

        let pubkey = secp256k1::PublicKey::from_secret_key(
            &SecretKey::from_secret_bytes([0x6C; 32]).unwrap(),
        );
        let address = TransparentAddress::from_pubkey(&pubkey);

        // The transaction that paid the standalone address, and the transaction that spends its
        // output; the wallet stores both without ever having recognized either.
        let funding_tx = paying_tx(address, 80_000, OutPoint::new([0xB4; 32], 0));
        let spend_tx = spending_tx(&pubkey, OutPoint::new(funding_tx.txid().into(), 0), 70_000);
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(&conn, &network, &funding_tx, Some(birthday_height + 3));
            store_tx(&conn, &network, &spend_tx, Some(birthday_height + 4));
            conn.commit().unwrap();
        }

        st.wallet_mut()
            .import_standalone_transparent_pubkey(account_uuid, pubkey)
            .unwrap();

        // The spend of the recovered output makes the spending transaction's own output a send
        // from the importing account to a recipient outside the wallet.
        assert_eq!(
            tx_output_accounts(&st.wallet().db().conn, spend_tx.txid()),
            vec![(0, Some(account_uuid.expose_uuid()), None)],
        );
    }

    /// The P2PKH output a test transaction spends: the key that controls it, the outpoint that
    /// names it, and its value.
    pub(crate) struct SpentP2pkh {
        signing_key: secp256k1::SecretKey,
        outpoint: OutPoint,
        value: u64,
    }

    /// The shielded output a test transaction pays, in whichever pool the test exercises.
    pub(crate) enum ShieldedPayment {
        Sapling(
            Option<sapling::keys::OutgoingViewingKey>,
            sapling::PaymentAddress,
            u64,
        ),
        #[cfg(feature = "orchard")]
        Orchard(
            Option<orchard::keys::OutgoingViewingKey>,
            orchard::Address,
            u64,
        ),
        #[cfg(feature = "orchard")]
        Ironwood(
            Option<orchard::keys::OutgoingViewingKey>,
            orchard::Address,
            u64,
        ),
    }

    impl ShieldedPayment {
        /// The value the output pays.
        fn value(&self) -> u64 {
            match self {
                ShieldedPayment::Sapling(_, _, value) => *value,
                #[cfg(feature = "orchard")]
                ShieldedPayment::Orchard(_, _, value) => *value,
                #[cfg(feature = "orchard")]
                ShieldedPayment::Ironwood(_, _, value) => *value,
            }
        }
    }

    /// Builds a transaction that spends `prevout` — a P2PKH output of `signing_key`'s address,
    /// worth `prevout_value` — paying a Sapling output and any number of transparent outputs, and
    /// returning what is left after the fee to `change_address`.
    ///
    /// The fee the builder requires is fixed by the shape of the transaction rather than by its
    /// values, so the same shape is assembled twice: once to measure the fee, and once with the
    /// change that balances it.
    pub(crate) fn shielding_tx(
        network: &LocalNetwork,
        target_height: BlockHeight,
        spent: &SpentP2pkh,
        shielded_output: &ShieldedPayment,
        transparent_outputs: &[(TransparentAddress, u64)],
        change_address: TransparentAddress,
    ) -> Transaction {
        let SpentP2pkh {
            signing_key,
            outpoint: prevout,
            value: prevout_value,
        } = spent;
        let (signing_key, prevout_value) = (*signing_key, *prevout_value);

        let assemble = |change_value: u64| {
            let mut signing_set = TransparentSigningSet::new();
            let pubkey = signing_set.add_key(signing_key);
            let source = TransparentAddress::from_pubkey(&pubkey);

            let mut builder = Builder::new(
                *network,
                target_height,
                BuildConfig::Standard {
                    sapling_anchor: Some(sapling::Anchor::empty_tree()),
                    orchard_anchor: Some(orchard::Anchor::empty_tree()),
                    ironwood_anchor: Some(orchard::Anchor::empty_tree()),
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            builder
                .add_transparent_p2pkh_input(
                    pubkey,
                    prevout.clone(),
                    TxOut::new(
                        Zatoshis::from_u64(prevout_value).unwrap(),
                        Script::from(&source.script()),
                    ),
                )
                .unwrap();
            match shielded_output {
                ShieldedPayment::Sapling(ovk, recipient, value) => builder
                    .add_sapling_output::<zip317::FeeError>(
                        *ovk,
                        *recipient,
                        Zatoshis::from_u64(*value).unwrap(),
                        MemoBytes::empty(),
                    )
                    .unwrap(),
                #[cfg(feature = "orchard")]
                ShieldedPayment::Orchard(ovk, recipient, value) => builder
                    .add_orchard_output::<zip317::FeeError>(
                        ovk.clone(),
                        *recipient,
                        Zatoshis::from_u64(*value).unwrap(),
                        MemoBytes::empty(),
                    )
                    .unwrap(),
                #[cfg(feature = "orchard")]
                ShieldedPayment::Ironwood(ovk, recipient, value) => builder
                    .add_ironwood_output::<zip317::FeeError>(
                        ovk.clone(),
                        *recipient,
                        Zatoshis::from_u64(*value).unwrap(),
                        MemoBytes::empty(),
                    )
                    .unwrap(),
            }
            for (address, value) in transparent_outputs {
                builder
                    .add_transparent_output(address, Zatoshis::from_u64(*value).unwrap())
                    .unwrap();
            }
            builder
                .add_transparent_output(&change_address, Zatoshis::from_u64(change_value).unwrap())
                .unwrap();

            (builder, signing_set)
        };

        let fee = u64::from(
            assemble(1)
                .0
                .get_fee(&zip317::FeeRule::standard())
                .expect("the fee of a balanced shape is computable"),
        );
        let paid =
            shielded_output.value() + transparent_outputs.iter().map(|(_, v)| v).sum::<u64>();
        let (builder, signing_set) = assemble(prevout_value - paid - fee);

        builder
            .mock_build(&signing_set, &[], &[], UnwrapErr(SysRng))
            .unwrap()
            .transaction()
            .clone()
    }

    /// The wallet's Sapling receiving address and outgoing viewing key for an account key.
    pub(crate) fn sapling_receiver(
        ufvk: &UnifiedFullViewingKey,
    ) -> (sapling::PaymentAddress, sapling::keys::OutgoingViewingKey) {
        let dfvk = ufvk.sapling().expect("the test account has a Sapling key");
        (dfvk.default_address().1, dfvk.fvk().ovk)
    }

    /// The reported shape: a transaction shielding a transparent account's funds, which reaches
    /// the wallet before the output it spends is recognized. Its Sapling output pays
    /// `sapling_recipient` under `sapling_ovk`, it pays the host account transparently so that
    /// the wallet stores it at all, and it returns change to the transparent account.
    ///
    /// Returns the shielding transaction, the height it is stored at, and the guest account's key.
    pub(crate) fn store_shielding_spend_before_its_prevout<C>(
        st: &mut TestState<C, TestDb, LocalNetwork>,
        host_address: TransparentAddress,
        shielded_output: &ShieldedPayment,
    ) -> (Transaction, BlockHeight, UnifiedFullViewingKey) {
        let network = *st.network();
        let birthday_height = u32::from(st.test_account().unwrap().birthday().height());
        let mined_height = BlockHeight::from(birthday_height + 6);

        // The transparent account whose funds are shielded, which the wallet does not yet hold.
        let guest_usk =
            UnifiedSpendingKey::from_seed(&network, &[0x9D; 32], AccountId::ZERO).unwrap();
        let guest_ufvk = guest_usk.to_unified_full_viewing_key();
        let signing_key = guest_usk
            .transparent()
            .expect("a key derived from a seed holds every component")
            .derive_external_secret_key(NonHardenedChildIndex::ZERO)
            .unwrap();

        let funding_tx = paying_tx(
            external_address(&guest_ufvk, 0),
            500_000,
            OutPoint::new([0xF9; 32], 0),
        );
        let spend_tx = shielding_tx(
            &network,
            mined_height,
            &SpentP2pkh {
                signing_key,
                outpoint: OutPoint::new(funding_tx.txid().into(), 0),
                value: 500_000,
            },
            shielded_output,
            &[(host_address, 100_000)],
            internal_address(&guest_ufvk, 0),
        );

        st.wallet_mut()
            .db_mut()
            .update_chain_tip(BlockHeight::from(birthday_height + 20))
            .unwrap();

        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(&conn, &network, &funding_tx, Some(birthday_height + 5));
            conn.commit().unwrap();
        }

        zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(
            &network,
            st.wallet_mut(),
            &spend_tx,
            Some(mined_height),
        )
        .unwrap();

        (spend_tx, mined_height, guest_ufvk)
    }

    /// Reads the rows of `v_tx_outputs` for the given transaction in the given pool, as
    /// `(output_index, from_account_uuid, to_account_uuid)`.
    pub(crate) fn pool_output_accounts(
        conn: &rusqlite::Connection,
        txid: TxId,
        pool: PoolType,
    ) -> Vec<(u32, Option<uuid::Uuid>, Option<uuid::Uuid>)> {
        let mut stmt = conn
            .prepare(
                "SELECT output_index, from_account_uuid, to_account_uuid
                 FROM v_tx_outputs
                 WHERE txid = :txid AND output_pool = :pool
                 ORDER BY output_index",
            )
            .unwrap();
        stmt.query_map(
            named_params! { ":txid": txid.as_ref(), ":pool": pool_code(pool) },
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
    }

    /// The `(from_account_uuid, to_account_uuid)` pairs `v_tx_outputs` reports for the given
    /// transaction in the given pool.
    ///
    /// The index is dropped because a shielded bundle is padded with dummy outputs, so the index
    /// of the real one is not fixed by the transaction's shape.
    pub(crate) fn pool_output_parties(
        conn: &rusqlite::Connection,
        txid: TxId,
        pool: PoolType,
    ) -> Vec<(Option<uuid::Uuid>, Option<uuid::Uuid>)> {
        pool_output_accounts(conn, txid, pool)
            .into_iter()
            .map(|(_, from, to)| (from, to))
            .collect()
    }

    /// The shielded outputs an external-receipt consumer selects: those the wallet received for
    /// which it holds no record of a sender, and which are not flagged as change.
    pub(crate) fn unattributed_shielded_receipts(
        conn: &rusqlite::Connection,
    ) -> Vec<(Vec<u8>, u32)> {
        let mut stmt = conn
            .prepare(
                "SELECT t.txid, ro.output_index
                 FROM v_received_outputs ro
                 JOIN transactions t ON t.id_tx = ro.transaction_id
                 WHERE ro.pool NOT IN (:legacy_transparent, :pq_transparent)
                 AND ro.sent_note_id IS NULL AND ro.is_change = 0
                 ORDER BY t.txid, ro.output_index",
            )
            .unwrap();
        let params = named_params! {
            ":legacy_transparent": pool_code(PoolType::LEGACY_TRANSPARENT),
            ":pq_transparent": pool_code(PoolType::ZIP273_TRANSPARENT),
        };
        stmt.query_map(params, |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    /// The reported case, end to end: a transaction shields a transparent account's funds into
    /// another account of the same wallet. Its principal output is the shielded one, and until
    /// the wallet recognizes the transparent output the transaction spends, nothing records who
    /// sent it — so a transfer between two of the wallet's own accounts reads as a payment from
    /// a stranger, for which a cost basis would have to be found.
    #[test]
    fn shielding_transfer_is_attributed_in_both_pools() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let host = st.test_account().unwrap();
        let host_uuid = host.account().id().expose_uuid();
        let birthday = host.birthday().clone();
        let host_ufvk = host.usk().to_unified_full_viewing_key();
        let host_address = external_address(&host_ufvk, 0);
        let (host_sapling, _) = sapling_receiver(&host_ufvk);

        let (spend_tx, _, guest_ufvk) = store_shielding_spend_before_its_prevout(
            &mut st,
            host_address,
            &ShieldedPayment::Sapling(None, host_sapling, 300_000),
        );
        let spend_txid = spend_tx.txid();

        // The wallet holds the Sapling output as a receipt from nobody: the shape that prompts
        // for a cost basis.
        assert_eq!(
            pool_output_parties(
                &st.wallet().db().conn,
                spend_txid,
                PoolType::Shielded(ShieldedPool::Sapling),
            ),
            vec![(None, Some(host_uuid))],
        );
        assert!(
            unattributed_shielded_receipts(&st.wallet().db().conn)
                .iter()
                .any(|(txid, _)| txid == spend_txid.as_ref()),
        );

        // Importing the transparent account recognizes the output the transaction spends, which
        // reveals which account funded it.
        let guest_uuid = st
            .wallet_mut()
            .import_account_ufvk(
                "guest",
                &guest_ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap()
            .id()
            .expose_uuid();

        let conn = &st.wallet().db().conn;

        // The Sapling output now reports the account that funded it, and the account it paid.
        assert_eq!(
            pool_output_parties(conn, spend_txid, PoolType::Shielded(ShieldedPool::Sapling)),
            vec![(Some(guest_uuid), Some(host_uuid))],
        );

        // So does every transparent output: the payment to the host account, and the change
        // returned to the transparent account.
        assert_eq!(
            tx_output_accounts(conn, spend_txid),
            vec![
                (0, Some(guest_uuid), Some(host_uuid)),
                (1, Some(guest_uuid), Some(guest_uuid)),
            ],
        );

        // Nothing of this transaction is an external receipt any longer.
        assert!(
            unattributed_shielded_receipts(conn)
                .iter()
                .chain(unattributed_receipts(conn).iter())
                .all(|(txid, _)| txid != spend_txid.as_ref()),
        );
    }

    /// A shielded output the wallet can open only with an outgoing viewing key is attributed to
    /// the account whose key opened it, which is not necessarily the account that funded the
    /// transaction. It pays a recipient outside the wallet, so it is a send with no receiving
    /// account.
    ///
    /// The two accounts are kept distinct here so that the recorded sender discriminates between
    /// them: an implementation that reported the funding account instead would pass a fixture in
    /// which one account plays both parts.
    #[test]
    fn outgoing_shielded_output_is_recovered_with_the_key_that_opens_it() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let host = st.test_account().unwrap();
        let birthday = host.birthday().clone();
        let host_address = external_address(&host.usk().to_unified_full_viewing_key(), 0);

        // The account whose outgoing viewing key the output was encrypted under, which is neither
        // the account that funded the transaction nor the account it pays.
        let sender_usk =
            UnifiedSpendingKey::from_seed(&network, &[0x4E; 32], AccountId::ZERO).unwrap();
        let sender_ufvk = sender_usk.to_unified_full_viewing_key();
        let (_, sender_ovk) = sapling_receiver(&sender_ufvk);
        let stranger_usk =
            UnifiedSpendingKey::from_seed(&network, &[0x1B; 32], AccountId::ZERO).unwrap();
        let (stranger_sapling, _) = sapling_receiver(&stranger_usk.to_unified_full_viewing_key());

        let (spend_tx, _, guest_ufvk) = store_shielding_spend_before_its_prevout(
            &mut st,
            host_address,
            &ShieldedPayment::Sapling(Some(sender_ovk), stranger_sapling, 300_000),
        );
        let spend_txid = spend_tx.txid();
        let sapling = PoolType::Shielded(ShieldedPool::Sapling);

        // No key the wallet holds opens the output, so it records nothing about it.
        assert!(pool_output_parties(&st.wallet().db().conn, spend_txid, sapling).is_empty());

        // Holding the key that opens it is not enough on its own: nothing has yet established
        // that a wallet account funded the transaction, so no replay has run.
        let sender_uuid = st
            .wallet_mut()
            .import_account_ufvk(
                "sender",
                &sender_ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap()
            .id()
            .expose_uuid();
        assert!(pool_output_parties(&st.wallet().db().conn, spend_txid, sapling).is_empty());

        // Recognizing the transparent output the transaction spends does establish it.
        let guest_uuid = st
            .wallet_mut()
            .import_account_ufvk(
                "guest",
                &guest_ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap()
            .id()
            .expose_uuid();

        assert_ne!(
            sender_uuid, guest_uuid,
            "the fixture separates the key holder from the funding account",
        );
        assert_eq!(
            pool_output_parties(&st.wallet().db().conn, spend_txid, sapling),
            vec![(Some(sender_uuid), None)],
            "the sender is the account whose key opened the output, not the one that funded it",
        );

        // The funding account is what the transparent outputs of the same transaction report, so
        // the two are both present and distinguishable.
        assert_eq!(
            tx_output_accounts(&st.wallet().db().conn, spend_txid)
                .iter()
                .map(|(_, from, _)| *from)
                .collect::<Vec<_>>(),
            vec![Some(guest_uuid), Some(guest_uuid)],
        );
    }

    /// The extended replay is idempotent, and runs only for the link that first makes the
    /// transaction wallet-funded. A later pass replays nothing over a transaction whose
    /// transparent outputs are attributed and whose shielded output is not; restoring that state
    /// is the repair migration's job.
    #[test]
    fn shielded_attribution_replay_is_idempotent_and_runs_once() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let network = *st.network();
        let host = st.test_account().unwrap();
        let host_uuid = host.account().id().expose_uuid();
        let birthday = host.birthday().clone();
        let host_ufvk = host.usk().to_unified_full_viewing_key();
        let host_address = external_address(&host_ufvk, 0);
        let (host_sapling, _) = sapling_receiver(&host_ufvk);

        let (spend_tx, _, guest_ufvk) = store_shielding_spend_before_its_prevout(
            &mut st,
            host_address,
            &ShieldedPayment::Sapling(None, host_sapling, 300_000),
        );
        let spend_txid = spend_tx.txid();

        st.wallet_mut()
            .import_account_ufvk(
                "guest",
                &guest_ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap();

        let sapling = PoolType::Shielded(ShieldedPool::Sapling);
        let guest_uuid = st
            .wallet()
            .db()
            .conn
            .query_row(
                "SELECT uuid FROM accounts WHERE name = 'guest'",
                [],
                |row| row.get::<_, uuid::Uuid>(0),
            )
            .unwrap();
        let attributed = pool_output_accounts(&st.wallet().db().conn, spend_txid, sapling);
        assert_eq!(
            attributed
                .iter()
                .map(|(_, from, to)| (*from, *to))
                .collect::<Vec<_>>(),
            vec![(Some(guest_uuid), Some(host_uuid))],
        );

        let reconcile = |st: &TestState<_, TestDb, _>| {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            reconcile_and_extend_gaps(
                &conn,
                &network,
                &GapLimits::default(),
                ReconcileScope::AllAddresses,
            )
            .unwrap();
            conn.commit().unwrap();
        };

        reconcile(&st);
        assert_eq!(
            pool_output_accounts(&st.wallet().db().conn, spend_txid, sapling),
            attributed,
            "a second pass records nothing further",
        );

        // The state the transparent repair alone reaches: shielded attribution absent, the rest
        // intact.
        {
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            conn.execute(
                "DELETE FROM sent_notes
                 WHERE output_pool NOT IN (:legacy_transparent, :pq_transparent)
                 AND transaction_id = (SELECT id_tx FROM transactions WHERE txid = :txid)",
                named_params! {
                    ":legacy_transparent": pool_code(PoolType::LEGACY_TRANSPARENT),
                    ":pq_transparent": pool_code(PoolType::ZIP273_TRANSPARENT),
                    ":txid": spend_txid.as_ref(),
                },
            )
            .unwrap();
            conn.commit().unwrap();
        }
        assert!(
            unattributed_shielded_receipts(&st.wallet().db().conn)
                .iter()
                .any(|(txid, _)| txid == spend_txid.as_ref()),
        );

        let stripped = pool_output_accounts(&st.wallet().db().conn, spend_txid, sapling);
        reconcile(&st);
        assert_eq!(
            pool_output_accounts(&st.wallet().db().conn, spend_txid, sapling),
            stripped,
            "a pass over an already-funded transaction replays nothing",
        );
    }

    /// The replay covers every shielded pool the wallet stores, not the Sapling pool alone. The
    /// classification is one generic function, but the pools are dispatched to it one by one, and
    /// a pool left out of that dispatch is a pool whose outputs are never attributed.
    #[test]
    #[cfg(feature = "orchard")]
    fn shielding_transfer_is_attributed_in_the_orchard_pool() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let host = st.test_account().unwrap();
        let host_uuid = host.account().id().expose_uuid();
        let birthday = host.birthday().clone();
        let host_ufvk = host.usk().to_unified_full_viewing_key();
        let host_address = external_address(&host_ufvk, 0);
        let host_orchard = host_ufvk
            .orchard()
            .expect("the test account has an Orchard key")
            .address_at(0u32, zip32::Scope::External);

        let (spend_tx, _, guest_ufvk) = store_shielding_spend_before_its_prevout(
            &mut st,
            host_address,
            &ShieldedPayment::Orchard(None, host_orchard, 300_000),
        );
        let spend_txid = spend_tx.txid();

        let orchard_pool = PoolType::Shielded(ShieldedPool::Orchard);
        assert_eq!(
            pool_output_parties(&st.wallet().db().conn, spend_txid, orchard_pool),
            vec![(None, Some(host_uuid))],
            "the wallet holds the output as a receipt from nobody",
        );

        let guest_uuid = st
            .wallet_mut()
            .import_account_ufvk(
                "guest",
                &guest_ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap()
            .id()
            .expose_uuid();

        assert_eq!(
            pool_output_parties(&st.wallet().db().conn, spend_txid, orchard_pool),
            vec![(Some(guest_uuid), Some(host_uuid))],
        );
        assert!(
            unattributed_shielded_receipts(&st.wallet().db().conn)
                .iter()
                .all(|(txid, _)| txid != spend_txid.as_ref()),
        );
    }

    /// The dispatch reaches the Ironwood pool as well. That pool is only present once NU6.3 has
    /// activated, which the default test network never does, so the wallet is built on a network
    /// that activates it alongside Sapling.
    #[test]
    #[cfg(feature = "orchard")]
    fn shielding_transfer_is_attributed_in_the_ironwood_pool() {
        let activation = BlockHeight::from_u32(100_000);
        let ironwood_active_network = TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, activation)
            .expect("the activation heights are in activation order");

        let mut st = TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let host = st.test_account().unwrap();
        let host_uuid = host.account().id().expose_uuid();
        let birthday = host.birthday().clone();
        let host_ufvk = host.usk().to_unified_full_viewing_key();
        let host_address = external_address(&host_ufvk, 0);
        let host_orchard = host_ufvk
            .orchard()
            .expect("the test account has an Orchard key")
            .address_at(0u32, zip32::Scope::External);

        let (spend_tx, _, guest_ufvk) = store_shielding_spend_before_its_prevout(
            &mut st,
            host_address,
            &ShieldedPayment::Ironwood(None, host_orchard, 300_000),
        );
        let spend_txid = spend_tx.txid();

        let ironwood = PoolType::Shielded(ShieldedPool::Ironwood);
        assert_eq!(
            pool_output_parties(&st.wallet().db().conn, spend_txid, ironwood),
            vec![(None, Some(host_uuid))],
            "the wallet holds the output as a receipt from nobody",
        );

        let guest_uuid = st
            .wallet_mut()
            .import_account_ufvk(
                "guest",
                &guest_ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
                None,
            )
            .unwrap()
            .id()
            .expose_uuid();

        assert_eq!(
            pool_output_parties(&st.wallet().db().conn, spend_txid, ironwood),
            vec![(Some(guest_uuid), Some(host_uuid))],
        );
        assert!(
            unattributed_shielded_receipts(&st.wallet().db().conn)
                .iter()
                .all(|(txid, _)| txid != spend_txid.as_ref()),
        );
    }
}
