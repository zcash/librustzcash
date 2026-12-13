//! *Zcash Rust APIs.*
//!
//! ## Scope
//!
//! This crate re-exports the `zcash_primitives` crate as `zcash::primitives`. This crate
//! defines no type and no function of its own.
//!
//! New functionality does not belong in this crate. New functionality belongs in the
//! crate whose "Scope" section covers the functionality. This crate can then re-export
//! that crate.
//!
//! ## Feature flags
#![doc = document_features::document_features!()]
//!

#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]
#![deny(missing_docs)]
#![deny(unsafe_code)]

pub use zcash_primitives as primitives;
