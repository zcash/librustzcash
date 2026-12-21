//! A backend-agnostic engine for migrating Zcash wallet funds between value pools. Zcash's first use
//! is the Orchard -> Ironwood migration enabled by NU6.3.
//!
//! The engine decomposes the migratable balance into self-funding denominations, builds and signs migration
//! transactions as PCZTs, schedules them by block height, and persists its state through a wallet
//! backend; the consuming application broadcasts the transactions and reports results back. See
//! [`denomination`] for the denomination planning.
//!
//! ## Scope
//!
//! This crate provides the planning and the execution of a [ZIP 318] pool migration, for
//! any wallet backend:
//!
//! - a planner for the amounts that cross between pools ([`denomination`]);
//! - a planner for the transactions that prepare notes with those amounts
//!   ([`preparation`]);
//! - a scheduler for the block heights at which the application broadcasts transactions
//!   ([`scheduling`]);
//! - the grouping of transactions into signing rounds ([`signing_rounds`]). A signing
//!   round holds the transactions that a signer signs in one interaction;
//! - migration state, and the changes to this state ([`state`], [`satisfiability`]);
//! - the migration engine ([`engine`]). The engine runs a migration through traits that a
//!   wallet backend implements;
//! - behind the `orchard` feature flag: functions that build and sign the migration
//!   transactions as PCZTs;
//! - behind the `sapling` feature flag: the Sapling pool as the source of a migration;
//! - behind the `wallet` feature flag: an implementation of the engine traits for any
//!   wallet backend that implements the `zcash_client_backend` storage traits.
//!
//! The following do not belong in this crate:
//!
//! - the ZIP 318 parameters, such as the denomination series. `zcash_protocol::zip318`
//!   provides them;
//! - storage for migration state. A storage crate implements
//!   [`engine::PoolMigrationRead`] and [`engine::PoolMigrationWrite`]. The
//!   `zcash_client_sqlite` crate implements both traits for SQLite;
//! - transaction broadcast, and the detection of mined transactions. The application does
//!   both, and reports the results to the engine.
//!
//! Without feature flags, this crate depends on `zcash_primitives` and `zcash_protocol`
//! among the crates of this workspace. This crate depends on `zcash_client_backend` only
//! behind the `wallet` feature flag.
//!
//! [ZIP 318]: https://zips.z.cash/zip-0318
//!
//! Inspired by an original implementation by Adam Tucker from ValarGroup, originally made
//! available in [Vizor Wallet](https://github.com/chainapsis/vizor-wallet).

#![no_std]
#![deny(rustdoc::broken_intra_doc_links)]

// The crate itself is `no_std` and needs only `alloc`; `macro_use` brings the `vec!` and `format!`
// macros into scope (the `build` module uses `format!`), and the tests link `std` for `proptest`.
#[macro_use]
extern crate alloc;
// The `wallet` adapter integrates with `zcash_client_backend`, which is a `std` crate; link `std`
// whenever that feature (or the test harness) is active. The `testing` module leans on `proptest`
// (a `std` crate), so its feature links `std` too.
#[cfg(any(test, feature = "wallet", feature = "test-dependencies"))]
extern crate std;

#[cfg(feature = "orchard")]
pub mod build;
pub mod denomination;
pub mod engine;
#[cfg(feature = "orchard")]
pub mod pczt_spends;
#[cfg(feature = "orchard")]
pub mod pczt_txid;
pub mod pools;
pub mod preparation;
pub mod satisfiability;
pub mod scheduling;
pub mod signing_rounds;
pub mod state;
#[cfg(feature = "wallet")]
pub mod wallet;

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing;
