//! *General Zcash primitives.*
//!
//! `zcash_primitives` is a library that provides the core structs and functions necessary
//! for working with Zcash.
//!
//! ## Scope
//!
//! This crate provides the Zcash transaction as a whole, and the Zcash block:
//!
//! - transaction types for every transaction version ([`transaction::Transaction`],
//!   [`transaction::TransactionData`]), with their encodings;
//! - the encoding of each bundle in a transaction ([`transaction::components`]);
//! - a byte-level form of a transaction ([`transaction::bytes`]). This form holds each
//!   field as bytes, and does not convert a field into a type from a payment protocol
//!   crate (`zcash_transparent`, `sapling-crypto`, or `orchard`);
//! - the types for the [ZIP 248] transaction format ([`transaction::zip248`]);
//! - transaction identifiers and signature hashes ([`transaction::txid`],
//!   [`transaction::sighash`]);
//! - the transaction builder (`transaction::builder`). The builder calls the bundle
//!   builder in each payment protocol crate. The builder returns a transaction, or the
//!   parts of a PCZT;
//! - fee rules, including the [ZIP 317] fee rule and its constants
//!   ([`transaction::fees`]). A fee rule gives the fee that a transaction must pay;
//! - coinbase inputs, and the rules for coinbase transactions
//!   ([`transaction::coinbase`]);
//! - block types and block header types, with their encodings ([`block`]);
//! - encodings for note commitment trees ([`merkle_tree`]).
//!
//! The following belong in other crates:
//!
//! - the operations of one payment protocol, such as its notes, keys, proofs, and bundle
//!   builder: `zcash_transparent`, `sapling-crypto`, and `orchard`;
//! - consensus parameters, amount types, and memo types: `zcash_protocol`;
//! - key derivation, Unified keys, and Unified Addresses: `zcash_keys`;
//! - input selection and change computation for a transaction: `zcash_client_backend`;
//! - the loading of the Sapling proving parameters: `zcash_proofs`;
//! - the PCZT format and the PCZT roles: `pczt`.
//!
//! The functions in this crate check only a subset of the consensus rules. Only a Zcash
//! consensus node can check that a transaction or a block is valid.
//!
//! Among the crates of this workspace, this crate depends on `zcash_protocol`,
//! `zcash_encoding`, `equihash`, and `zcash_transparent`. This crate does not depend on
//! `zcash_keys` or on `zcash_address`.
//!
//! [ZIP 248]: https://zips.z.cash/zip-0248
//! [ZIP 317]: https://zips.z.cash/zip-0317
//!
//! ## Feature flags
#![cfg_attr(feature = "document-features", doc = document_features::document_features!())]
//!
//! ## Protocol domains and the byte layer
//!
//! The `sapling` and `orchard` features add native types for Sapling and for
//! Orchard and Ironwood, respectively. Both features are enabled by default.
//! The byte layer ([`transaction::bytes`], [`transaction::zip248`], and the
//! byte-level [`transaction::txid`] digest functions) can parse, preserve,
//! and digest transactions without either native protocol feature.
//!
//! The transaction builder requires both native protocol features. Building a PCZT
//! does not require `circuits`; building a transaction with proofs does.
//!

#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]
// Present to reduce refactoring noise from changing all the imports inside this crate for
// the `sapling` crate extraction.
#![allow(clippy::single_component_path_imports)]
#![no_std]

#[cfg(any(feature = "std", test))]
extern crate std;

#[macro_use]
extern crate alloc;

pub mod block;
pub(crate) mod encoding;
pub mod merkle_tree;
pub mod transaction;
