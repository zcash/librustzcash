//! In-memory implementations of the [`zcash_pool_migration`] engine traits, **FOR TESTING
//! ONLY**.
//!
//! This crate provides in-memory implementations of the pool-migration engine traits
//! (`MigrationBackend`, [`PoolMigrationRead`], [`PoolMigrationWrite`], and `MigrationCrypto`) for
//! TESTING ONLY; it is not intended for production use. The mock backends hold their notes and
//! migration state in memory, hold the account's spending key, and
//! deterministically derive keys and note-commitment-tree witnesses from a seed. None of this is a
//! substitute for a real wallet backend.
//!
//! [`MemoryStore`] holds the migration of a real wallet, along any crossing.
//!
//! Behind the `orchard` feature, two mocks are provided: `MockBackend`, a note-values-and-store
//! backend for the planning and store tests, and `CommitMock`, which additionally holds the
//! account's key and note plaintexts so a test can sign, for the commit tests. The seed-derived
//! witness helpers (`single_note_witness`, `shared_anchor_witnesses`) build single-leaf and
//! shared-anchor Orchard witnesses.
//!
//! It mirrors how [`zcash_client_memory`] relates to `zcash_client_backend`: a shared, test-support
//! crate so several test suites can reuse the same mock implementations.
//!
//! ## Scope
//!
//! This crate provides implementations of the [`zcash_pool_migration`] engine traits for
//! use in tests. This crate is not published.
//!
//! A type or a function that an application can use does not belong in this crate. The
//! `zcash_pool_migration` crate provides the engine. A storage crate such as
//! `zcash_client_sqlite` provides storage for migration state.
//!
//! [`PoolMigrationRead`]: zcash_pool_migration::engine::PoolMigrationRead
//! [`PoolMigrationWrite`]: zcash_pool_migration::engine::PoolMigrationWrite
//! [`zcash_client_memory`]: https://docs.rs/zcash_client_memory

#[cfg(feature = "orchard")]
mod mocks;
mod store;

#[cfg(feature = "orchard")]
pub use mocks::*;
pub use store::MemoryStore;
