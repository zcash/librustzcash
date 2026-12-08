//! Probes a downstream consumer of protocol-independent transaction strategies.

#![no_std]

use zcash_primitives::transaction::testing::{arb_tx_version, arb_txid};
use zcash_protocol::consensus::BranchId;

pub fn probe() {
    let _ = arb_txid();
    let _ = arb_tx_version(BranchId::Nu8);
}
