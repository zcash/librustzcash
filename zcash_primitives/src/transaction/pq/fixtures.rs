//! Version 7 transactions with post-quantum (PQ) inputs and outputs, for tests.
//!
//! Each fixture is built here from explicit field values. Its expected digests are the
//! nodes of the same name in `tests/data/zip_0248/zip_0248.rs`, which a Python script
//! computes from the same field values; `tests/data/zip_0248/README.md` has the script.

use alloc::{string::String, vec, vec::Vec};

use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::Zatoshis,
};
use zcash_script::script;

use ::transparent::{
    address::Script,
    bundle::{Authorized, OutPoint},
};

use super::{PQ_FORMAT_0, PQ_SCHEME_BONSAI, PqCommitment, PqTxIn, PqTxOut};
use crate::transaction::{
    TxId, TxVersion,
    bytes::{
        CoinbaseBundleBytes, PqOutputBytes, TransactionBodyBytes, TransactionBytes,
        TransparentAuthBytes, TransparentEffectsBytes, TransparentInputAuthBytes,
        TransparentInputEffectingBytes, TransparentOutPointBytes, TransparentOutputBytes,
        TransparentOutputValueBytes, TransparentScriptBytes, TransparentSighashInfoBytes,
        V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes, ValuePoolDeltaBytes,
    },
    zip248::{BundleType, BundleVariant, LockboxId},
    zip248_vectors,
};

/// The lock time of every fixture with an input.
pub(crate) const LOCK_TIME: u32 = 2_999_990;

/// The expiry height of every fixture that is not a coinbase transaction.
const EXPIRY_HEIGHT: u32 = 100;

/// The block height, and so the expiry height, of the coinbase fixture.
const COINBASE_HEIGHT: u32 = 3_000_001;

/// The block subsidy of the coinbase fixture.
const COINBASE_SUBSIDY: u64 = 156_250_000;

/// The value that the coinbase fixture deposits into the deferred pool lockbox.
const COINBASE_DEPOSIT: u64 = 18_750_000;

/// The value that the coinbase fixture pays to its PQ output: the block subsidy less
/// the lockbox deposit.
const COINBASE_PAYOUT: i64 = 137_500_000;

/// The input script of the legacy input.
pub(crate) const LEGACY_SCRIPT_SIG: &[u8] = &[0x51];

/// The input scripts of the two PQ inputs. They are fixed bytes, not valid spends.
pub(crate) const PQ_SCRIPT_SIGS: [&[u8]; 2] = [&[0x02, 0xaa, 0xbb, 0x01, 0x51], &[0x01, 0x51]];

/// A version 7 transaction with PQ entries, and the name of its expected digests.
pub(crate) struct Fixture {
    /// The name of the fixture in `zip_0248.rs`.
    pub(crate) name: &'static str,
    /// The value pool deltas, as `(bundleType, value)` in map order.
    deltas: Vec<(u64, i64)>,
    /// The transparent effecting data.
    pub(crate) effects: TransparentEffectsBytes,
    /// The transparent authorizing data: present exactly when there is an input.
    pub(crate) auth: Option<TransparentAuthBytes>,
    /// The coinbase bundle, if the transaction is a coinbase transaction.
    coinbase: Option<CoinbaseBundleBytes>,
}

impl Fixture {
    /// Returns the expected digest of `node`, as lowercase hexadecimal.
    pub(crate) fn node(&self, node: &str) -> String {
        zip248_vectors::hex(&alloc::format!("{}.{node}", self.name))
    }

    /// Builds the transaction at the byte layer.
    pub(crate) fn transaction(&self) -> TransactionBytes {
        let deltas = self
            .deltas
            .iter()
            .map(|&(bundle_type, value)| {
                ValuePoolDeltaBytes::from_parts(
                    BundleType::from_u64(bundle_type),
                    BundleVariant::DEFAULT,
                    value,
                )
                .unwrap()
            })
            .collect();
        let effects = core::iter::once(V7EffectBundleBytes::Transparent(self.effects.clone()))
            .chain(self.coinbase.clone().map(V7EffectBundleBytes::Coinbase))
            .collect();
        let auth = self
            .auth
            .clone()
            .map(V7AuthBundleBytes::Transparent)
            .into_iter()
            .collect();
        let expiry_height = if self.coinbase.is_some() {
            COINBASE_HEIGHT
        } else {
            EXPIRY_HEIGHT
        };
        TransactionBytes::from_parts(
            TxVersion::V7,
            Some(u32::from(BranchId::Nu8)),
            self.effects.lock_time(),
            BlockHeight::from(expiry_height),
            TransactionBodyBytes::V7(
                V7TransactionBodyBytes::from_parts(deltas, effects, auth).unwrap(),
            ),
        )
        .unwrap()
    }
}

fn input(txid_byte: u8, index: u32, sequence: u32) -> TransparentInputEffectingBytes {
    TransparentInputEffectingBytes::from_parts(
        TransparentOutPointBytes::from_parts(TxId::from_bytes([txid_byte; 32]), index),
        sequence,
    )
}

fn record(script_sig: &[u8]) -> TransparentInputAuthBytes {
    TransparentInputAuthBytes::from_parts(
        TransparentSighashInfoBytes::v0(),
        TransparentScriptBytes::from_bytes(script_sig.to_vec()),
    )
}

fn legacy_output(value: i64, script_pubkey: u8) -> TransparentOutputBytes {
    TransparentOutputBytes::from_parts(
        TransparentOutputValueBytes::from_i64(value),
        TransparentScriptBytes::from_bytes(vec![script_pubkey]),
    )
}

fn pq_output(value: i64, commitment_byte: u8) -> PqOutputBytes {
    PqOutputBytes::from_parts(
        TransparentOutputValueBytes::from_i64(value),
        PQ_FORMAT_0,
        PQ_SCHEME_BONSAI,
        PqCommitment::new([commitment_byte; 32]),
    )
}

/// The one legacy input of the fixtures that have one.
pub(crate) fn legacy_inputs() -> Vec<TransparentInputEffectingBytes> {
    vec![input(0x01, 0, u32::MAX)]
}

/// The two legacy outputs of the `pq-mixed` fixture.
pub(crate) fn legacy_outputs() -> Vec<TransparentOutputBytes> {
    vec![legacy_output(300, 0x52), legacy_output(200, 0x53)]
}

/// The two PQ inputs of the `pq-mixed` and `pq-only` fixtures.
pub(crate) fn pq_inputs() -> Vec<TransparentInputEffectingBytes> {
    vec![input(0x02, 5, 0xffff_fffe), input(0x03, 1, 0)]
}

/// The two PQ outputs of the `pq-mixed` and `pq-only` fixtures.
pub(crate) fn pq_outputs() -> Vec<PqOutputBytes> {
    vec![pq_output(400, 0x11), pq_output(600, 0x22)]
}

/// The authorizing records of the two PQ inputs.
pub(crate) fn pq_records() -> Vec<TransparentInputAuthBytes> {
    PQ_SCRIPT_SIGS.iter().map(|script| record(script)).collect()
}

/// The coins that the two PQ inputs spend, in the order of the inputs.
pub(crate) fn pq_spent_coins() -> [PqTxOut; 2] {
    [(700, 0x33), (800, 0x44)]
        .map(|(value, commitment_byte)| typed_pq_output(value, commitment_byte))
}

/// The typed form of a PQ output of the fixtures: `value` to a commitment of 32
/// `commitment_byte` bytes, under format 0 and scheme 1.
pub(crate) fn typed_pq_output(value: u64, commitment_byte: u8) -> PqTxOut {
    PqTxOut::from_parts(
        Zatoshis::const_from_u64(value),
        PQ_FORMAT_0,
        PQ_SCHEME_BONSAI,
        PqCommitment::new([commitment_byte; 32]),
    )
}

/// The typed form of the two PQ inputs, written out field by field.
pub(crate) fn typed_pq_inputs() -> Vec<PqTxIn<Authorized>> {
    vec![
        PqTxIn::from_parts(
            OutPoint::new([0x02; 32], 5),
            Script(script::Code(PQ_SCRIPT_SIGS[0].to_vec())),
            0xffff_fffe,
        ),
        PqTxIn::from_parts(
            OutPoint::new([0x03; 32], 1),
            Script(script::Code(PQ_SCRIPT_SIGS[1].to_vec())),
            0,
        ),
    ]
}

/// A legacy input, two legacy outputs, two PQ inputs and two PQ outputs.
pub(crate) fn mixed() -> Fixture {
    Fixture {
        name: "pq-mixed",
        deltas: vec![(0, 1000), (5, -1000)],
        effects: TransparentEffectsBytes::from_parts_with_pq(
            legacy_inputs(),
            legacy_outputs(),
            pq_inputs(),
            pq_outputs(),
        )
        .with_lock_time(LOCK_TIME),
        auth: Some(TransparentAuthBytes::from_parts_with_pq(
            vec![record(LEGACY_SCRIPT_SIG)],
            pq_records(),
        )),
        coinbase: None,
    }
}

/// Two PQ inputs and two PQ outputs, with no legacy entry.
pub(crate) fn pq_only() -> Fixture {
    Fixture {
        name: "pq-only",
        deltas: vec![(0, 500), (5, -500)],
        effects: TransparentEffectsBytes::from_parts_with_pq(
            vec![],
            vec![],
            pq_inputs(),
            pq_outputs(),
        )
        .with_lock_time(LOCK_TIME),
        auth: Some(TransparentAuthBytes::from_parts_with_pq(
            vec![],
            pq_records(),
        )),
        coinbase: None,
    }
}

/// A legacy input that funds two PQ outputs.
pub(crate) fn pq_outputs_only() -> Fixture {
    Fixture {
        name: "pq-outputs",
        deltas: vec![(0, 100), (5, -100)],
        effects: TransparentEffectsBytes::from_parts_with_pq(
            legacy_inputs(),
            vec![],
            vec![],
            vec![pq_output(400, 0x55), pq_output(500, 0x66)],
        )
        .with_lock_time(LOCK_TIME),
        auth: Some(TransparentAuthBytes::from_parts(vec![record(
            LEGACY_SCRIPT_SIG,
        )])),
        coinbase: None,
    }
}

/// A coinbase transaction that pays one PQ output. It has no input, so it has no lock
/// time and no authorizing data.
pub(crate) fn coinbase() -> Fixture {
    Fixture {
        name: "pq-coinbase",
        deltas: vec![(0, -COINBASE_PAYOUT), (1, COINBASE_PAYOUT)],
        effects: TransparentEffectsBytes::from_parts_with_pq(
            vec![],
            vec![],
            vec![],
            vec![pq_output(COINBASE_PAYOUT, 0x77)],
        ),
        auth: None,
        coinbase: Some(
            CoinbaseBundleBytes::from_parts(
                BlockHeight::from(COINBASE_HEIGHT),
                COINBASE_SUBSIDY,
                vec![(LockboxId::DEFERRED_POOL, COINBASE_DEPOSIT)],
                vec![],
                vec![],
                None,
            )
            .unwrap(),
        ),
    }
}

/// Every fixture.
pub(crate) fn all() -> Vec<Fixture> {
    vec![mixed(), pq_only(), pq_outputs_only(), coinbase()]
}
