//! *A crate for implementing Zcash light clients.*
//!
//! `zcash_client_backend` contains Rust structs and traits for creating shielded Zcash
//! light clients.
//!
//! # Scope
//!
//! This crate provides the parts of a Zcash wallet that do not depend on a storage
//! system:
//!
//! - the storage traits that a wallet backend implements ([`data_api`]), such as
//!   [`data_api::WalletRead`], [`data_api::WalletWrite`], [`data_api::InputSource`], and
//!   [`data_api::WalletCommitmentTrees`];
//! - block scanning ([`data_api::chain`], [`scanning`]);
//! - transaction decryption ([`decrypt_transaction`]);
//! - transaction proposals ([`proposal`]) and input selection
//!   ([`data_api::wallet::input_selection`]);
//! - change strategies ([`fees`]). A change strategy computes the change outputs of a
//!   transaction under a fee rule;
//! - transaction creation ([`data_api::wallet`]);
//! - types for the data that a wallet tracks, such as received notes ([`wallet`]);
//! - protobuf types for compact blocks and for the `lightwalletd` service ([`proto`]);
//! - behind feature flags: a gRPC client for `lightwalletd`, a wallet synchronization
//!   function, PCZT creation, and a Tor client;
//! - behind the `test-dependencies` feature flag: tests that run against any
//!   implementation of the storage traits.
//!
//! A wallet operation belongs in this crate when the result does not depend on the
//! storage system. Such an operation reads and writes wallet data only through the
//! storage traits. Every wallet backend then performs the operation in the same way.
//!
//! The following belong in other crates:
//!
//! - the implementation of the storage traits for one storage system. For example,
//!   `zcash_client_sqlite` implements the traits for SQLite;
//! - the transaction format, the transaction builder, and the fee rules:
//!   `zcash_primitives`;
//! - keys and addresses: `zcash_keys`;
//! - ZIP 321 payment requests: `zip321`;
//! - the PCZT format and the PCZT roles: `pczt`;
//! - the planning of a ZIP 318 pool migration: `zcash_pool_migration`.
//!
//! This crate depends on no database library.
//!
//! # Design
//!
//! ## Wallet sync
//!
//! The APIs in the [`data_api::chain`] module can be used to implement the following
//! synchronization flow:
//!
//! ```text
//!                          ┌─────────────┐  ┌─────────────┐
//!                          │Get required │  │   Update    │
//!                          │subtree root │─▶│subtree roots│
//!                          │    range    │  └─────────────┘
//!                          └─────────────┘         │
//!                                                  ▼
//!                                             ┌─────────┐
//!                                             │ Update  │
//!           ┌────────────────────────────────▶│chain tip│◀──────┐
//!           │                                 └─────────┘       │
//!           │                                      │            │
//!           │                                      ▼            │
//!    ┌─────────────┐        ┌────────────┐  ┌─────────────┐     │
//!    │  Truncate   │        │Split range │  │Get suggested│     │
//!    │  wallet to  │        │into batches│◀─│ scan ranges │     │
//!    │rewind height│        └────────────┘  └─────────────┘     │
//!    └─────────────┘               │                            │
//!           ▲                     ╱│╲                           │
//!           │      ┌ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─              │
//!      ┌────────┐         ┌───────────────┐       │             │
//!      │ Choose │  │      │Download blocks│                     │
//!      │ rewind │         │   to cache    │       │             │
//!      │ height │  │      └───────────────┘           .───────────────────.
//!      └────────┘                 │               │  ( Scan ranges updated )
//!           ▲      │              ▼                   `───────────────────'
//!           │               ┌───────────┐         │             ▲
//!  .───────────────┴─.      │Scan cached│    .─────────.        │
//! ( Continuity error  )◀────│  blocks   │──▶(  Success  )───────┤
//!  `───────────────┬─'      └───────────┘    `─────────'        │
//!                                 │               │             │
//!                  │       ┌──────┴───────┐                     │
//!                          ▼              ▼       │             ▼
//!                  │┌─────────────┐┌─────────────┐  ┌──────────────────────┐
//!                   │Delete blocks││   Enhance   ││ │Update wallet balance │
//!                  ││ from cache  ││transactions │  │  and sync progress   │
//!                   └─────────────┘└─────────────┘│ └──────────────────────┘
//!                  └ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─
//! ```
//!
//! ## Feature flags
#![doc = document_features::document_features!()]
//!

#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]
// To check that a future of the Tor HTTP client is `Send`, the compiler recurses through every
// future nested in it. That recursion is deeper than the default limit of 128.
#![recursion_limit = "256"]

// `test-dependencies` enables `zcash_proofs` for the test helpers that create proofs, and
// those helpers also need the `pczt` feature. Cargo cannot enable a dependency only when two
// features are enabled, so with `test-dependencies` alone the crate is linked but unused.
#[cfg(feature = "zcash_proofs")]
use zcash_proofs as _;

pub mod data_api;
mod decrypt;
pub mod fees;
pub mod proposal;
pub mod proto;
pub mod scan;
pub mod scanning;
pub mod util;
pub mod wallet;

#[cfg(any(feature = "sync", feature = "sync-decryptor"))]
pub mod sync;

#[cfg(feature = "unstable-serialization")]
pub mod serialization;

#[cfg(feature = "sync-decryptor")]
mod task;

#[cfg(feature = "tor-custom-provider")]
pub mod tor;

#[cfg(zcash_unrecognized_consensus_branch = "allow")]
compile_error!("zcash_client_backend does not yet support unrecognized consensus branches");

pub use decrypt::{DecryptedOutput, TransferType, decrypt_transaction};

#[deprecated(note = "This module is deprecated; use `::zcash_keys::address` instead.")]
pub mod address {
    pub use zcash_keys::address::*;
}
#[deprecated(note = "This module is deprecated; use `::zcash_keys::encoding` instead.")]
pub mod encoding {
    pub use zcash_keys::encoding::*;
}
#[deprecated(note = "This module is deprecated; use `::zcash_keys::keys` instead.")]
pub mod keys {
    pub use zcash_keys::keys::*;
}
#[deprecated(note = "use ::zcash_protocol::PoolType instead")]
pub type PoolType = zcash_protocol::PoolType;
#[deprecated(note = "use ::zcash_protocol::ShieldedPool instead")]
pub type ShieldedPool = zcash_protocol::ShieldedPool;
#[deprecated(note = "This module is deprecated; use the `zip321` crate instead.")]
pub mod zip321 {
    pub use zip321::*;
}

#[cfg(test)]
#[macro_use]
extern crate assert_matches;
