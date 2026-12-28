//! *A crate for Zcash protocol constants and value types.*
//!
//! `zcash_protocol` contains Rust structs, traits and functions that provide the network constants
//! for the Zcash main and test networks, as well types for representing ZEC amounts and value
//! balances.
//!
//! ## Scope
//!
//! This crate provides constants and types that other Zcash crates share:
//!
//! - the consensus parameters for each network ([`consensus`]): network upgrades,
//!   activation heights, consensus branch IDs, block heights, and the target block
//!   spacing;
//! - the amount types [`value::Zatoshis`] and [`value::ZatBalance`], with their bounds;
//! - the memo types ([`memo`]);
//! - the transaction identifier [`TxId`];
//! - the value pool identifiers [`PoolType`] and [`ShieldedPool`];
//! - transaction version constants and SLIP 44 coin types ([`constants`]);
//! - the shielded action limits of [ZIP 218] ([`zip218`]);
//! - the parameters for [ZIP 318] pool migrations ([`zip318`]).
//!
//! None of these items needs a cryptographic dependency.
//!
//! The following belong in other crates:
//!
//! - transaction types and block types: `zcash_primitives`;
//! - key types: `zcash_keys`;
//! - address types: `zcash_address` and `zcash_keys`;
//! - the string-encoding prefixes for addresses: `zcash_address::constants`;
//! - the string-encoding prefixes for keys: `zcash_keys::constants`;
//! - every cryptographic operation.
//!
//! Most crates in this workspace depend on this crate. Among the crates of this
//! workspace, this crate depends on `zcash_encoding` only. This crate depends on no
//! payment protocol crate (`zcash_transparent`, `sapling-crypto`, or `orchard`).
//!
//! [ZIP 218]: https://zips.z.cash/zip-0218
//! [ZIP 318]: https://zips.z.cash/zip-0318
//!
//! ## Unrecognized consensus branches
//!
//! By default, [`consensus::BranchId`] represents only the consensus branches that this
//! crate recognizes. The `rustc` flag
//! `--cfg zcash_unrecognized_consensus_branch="allow"` adds the variant
//! `BranchId::Unrecognized`, so that a signer can sign for a network upgrade that is newer
//! than its build. The flag applies to every crate in a build. Do not set the flag for a
//! program that uses [`consensus::BranchId`] to decide whether a transaction is valid.
//!
#![cfg_attr(feature = "std", doc = "## Feature flags")]
#![cfg_attr(feature = "document-features", doc = document_features::document_features!())]
//!

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]

#[cfg_attr(any(test, feature = "test-dependencies"), macro_use)]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use core::fmt;

pub mod consensus;
pub mod constants;
#[cfg(feature = "local-consensus")]
pub mod local_consensus;
pub mod memo;
pub mod value;
pub mod zip218;
pub mod zip315;
pub mod zip318;

mod txid;
pub use txid::TxId;

/// A Zcash shielded pool.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShieldedPool {
    /// The Sapling pool
    Sapling,
    /// The Orchard pool
    Orchard,
    /// The Ironwood pool
    Ironwood,
}

#[deprecated(note = "Use `ShieldedPool` instead.")]
pub type ShieldedProtocol = ShieldedPool;

/// A value pool in the Zcash protocol.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PoolType {
    /// The transparent value pool
    Transparent,
    /// A shielded value pool.
    Shielded(ShieldedPool),
}

impl PoolType {
    pub const TRANSPARENT: PoolType = PoolType::Transparent;
    pub const SAPLING: PoolType = PoolType::Shielded(ShieldedPool::Sapling);
    pub const ORCHARD: PoolType = PoolType::Shielded(ShieldedPool::Orchard);
    pub const IRONWOOD: PoolType = PoolType::Shielded(ShieldedPool::Ironwood);
}

impl fmt::Display for PoolType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PoolType::Transparent => f.write_str("Transparent"),
            PoolType::Shielded(ShieldedPool::Sapling) => f.write_str("Sapling"),
            PoolType::Shielded(ShieldedPool::Orchard) => f.write_str("Orchard"),
            PoolType::Shielded(ShieldedPool::Ironwood) => f.write_str("Ironwood"),
        }
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::{Just, Strategy, prop_oneof};

    use super::ShieldedPool;

    pub use crate::txid::testing::arb_txid;

    /// A [`proptest`] strategy that yields a [`ShieldedPool`] variant uniformly at
    /// random.
    ///
    /// This is useful for properties that should hold for every shielded protocol, so that
    /// the protocol does not have to be hard-coded in each test.
    pub fn arb_protocol() -> impl Strategy<Value = ShieldedPool> {
        prop_oneof![Just(ShieldedPool::Sapling), Just(ShieldedPool::Orchard),]
    }
}
