//! *A crate for Zcash key and address management.*
//!
//! `zcash_keys` contains Rust structs, traits and functions for creating Zcash spending
//! and viewing keys and addresses.
//!
//! ## Scope
//!
//! This crate provides the keys and the addresses that a wallet uses across payment
//! protocols:
//!
//! - the Unified Spending Key, the Unified Full Viewing Key, and the Unified Incoming
//!   Viewing Key (`keys`). A Unified key holds one key for each payment protocol:
//!   transparent, Sapling, and Orchard;
//! - the derivation of a Unified Spending Key from a seed (`keys`);
//! - the derivation of addresses from a Unified viewing key (`keys`);
//! - the Unified Address ([`address::UnifiedAddress`]). A Unified Address holds each
//!   receiver as an address type such as `sapling::PaymentAddress`, and not as bytes;
//! - the type [`address::Address`], for any address kind that a wallet can pay;
//! - string encodings for keys and addresses ([`encoding`]);
//! - the string-encoding prefixes for keys ([`constants`]);
//! - transparent account keys (`keys::transparent`): BIP 44 account keys and ZIP 48
//!   multisig keys;
//! - the derivation of Bonsai keys from a seed, as ZIP 333 specifies
//!   (`keys::zip273`). The `zcash_transparent` crate defines the Bonsai key types;
//! - the key batches and the wallet policies of post-quantum threshold wallets, and the
//!   check of a cosigner's own keys in a policy, as the draft Revision 1 of ZIP 48
//!   specifies (`keys::zip273::zip48`). The `zcash_transparent` crate defines the
//!   threshold body;
//! - the post-quantum P2SH items of Unified viewing keys: the derivation of their receivers,
//!   and the comparison and merge of the receivers and the authorized addresses of several
//!   viewing keys (`keys::zip273`);
//! - BIP 44 gap limits, and the key index windows that ZIP 333 specifies
//!   (`keys::transparent`). A wallet uses these rules to issue transparent addresses;
//! - the key formats that zcashd uses.
//!
//! The following belong in other crates:
//!
//! - the keys, the addresses, and the key derivation for one shielded protocol:
//!   `sapling-crypto` and `orchard`;
//! - the hierarchical derivation types that the payment protocols share: `zip32`;
//! - address string parsing that needs no payment protocol crate: `zcash_address`;
//! - the Unified containers: `zcash_address`;
//! - key storage and wallet account state: `zcash_client_backend`, and the crates that
//!   implement its storage traits.
//!
//! Among the crates of this workspace, this crate depends on `zcash_address`,
//! `zcash_protocol`, `zcash_encoding`, and `zcash_transparent`. This crate does not
//! depend on `zcash_primitives`.
//!
#![cfg_attr(feature = "std", doc = "## Feature flags")]
#![cfg_attr(feature = "std", doc = document_features::document_features!())]
//!

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]

#[macro_use]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

// The code that uses these crates is compiled only when a feature that enables them and a
// feature that enables the `keys` module are both enabled, for example `zcashd-compat` and
// `orchard`. Cargo cannot enable a dependency only when two features are enabled, so with one
// of them alone the crates are linked but unused.
use secrecy as _;
#[cfg(feature = "zcashd-compat")]
use {bip0039 as _, regex as _};

pub mod address;
pub mod constants;
pub mod encoding;

#[cfg(any(
    feature = "orchard",
    feature = "sapling",
    feature = "transparent-inputs"
))]
pub mod keys;
