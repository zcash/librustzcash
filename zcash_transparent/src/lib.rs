//! # Zcash transparent protocol
//!
//! The value of a transparent output has a type `V` that the caller chooses; see
//! [`bundle::TxOut`].
//!
//! ## Scope
//!
//! This crate provides the transparent value-transfer protocol of Zcash:
//!
//! - transparent addresses and scripts ([`address`]);
//! - the components of a transparent bundle ([`bundle`]): outpoints, inputs, and outputs;
//! - the post-quantum inputs and outputs that [ZIP 273] specifies ([`bundle::pq`]);
//! - keys and signatures for the Bonsai signature scheme, which [ZIP 274] specifies;
//! - verification for spends of post-quantum outputs;
//! - a builder and a signer for transparent bundles ([`builder`]);
//! - signature hash types, and types that describe the input to a signature hash
//!   ([`sighash`]);
//! - the transparent bundle of a PCZT, with the operations on this bundle that the PCZT
//!   roles call ([`pczt`]).
//!
//! The following belong in other crates:
//!
//! - the encoding of transparent components in a transaction: `zcash_primitives`;
//! - the computation of signature hashes: `zcash_primitives`. A signature hash covers the
//!   whole transaction. A caller passes the computation to this crate as a closure;
//! - coinbase inputs, and the rules for coinbase transactions: `zcash_primitives`;
//! - fee computation: `zcash_primitives`;
//! - transparent key derivation, as BIP 44, ZIP 48, and ZIP 333 specify it: `zcash_keys`;
//! - string encodings for transparent addresses: `zcash_address` and `zcash_keys`;
//! - the PCZT format and the PCZT roles: `pczt`.
//!
//! This crate depends on no other crate in this workspace. An output therefore holds its
//! value in a type `V` that the caller chooses, and an outpoint holds a transaction
//! identifier as 32 bytes. This crate uses the types of the `zcash_script` crate for
//! scripts.
//!
//! [ZIP 273]: https://zips.z.cash/zip-0273
//! [ZIP 274]: https://zips.z.cash/zip-0274
//!
#![cfg_attr(feature = "std", doc = "## Feature flags")]
#![cfg_attr(feature = "std", doc = document_features::document_features!())]
//!

#![no_std]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]

#[cfg(feature = "std")]
extern crate std;

pub mod address;
pub mod builder;
pub mod bundle;
pub mod pczt;
pub mod sighash;
pub mod util;

#[macro_use]
extern crate alloc;
