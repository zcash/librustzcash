//! Parser for [EIP-681](https://eips.ethereum.org/EIPS/eip-681) transaction requests.
//!
//! This crate provides two levels of API:
//!
//! 1. **High-level API** (this module): [`TransactionRequest`], [`NativeRequest`], and
//!    [`Erc20Request`] for common use cases.
//! 2. **Low-level parsing API** ([`parse`] module): Direct access to the full EIP-681 grammar
//!    via [`parse::RawTransactionRequest`].
//!
//! ## Scope
//!
//! This crate provides, for the transaction requests that [EIP-681] specifies:
//!
//! - the parsing of a request from a URI, for the full EIP-681 grammar;
//! - typed requests for native token transfers and for ERC-20 token transfers;
//! - the rendering of a request to a URI.
//!
//! The following belong in other crates:
//!
//! - payment request URIs for other chains, such as Bitcoin and Solana: `payment_uri`.
//!   The `payment_uri` crate uses this crate for Ethereum-compatible chains;
//! - Zcash payment request URIs: `zip321`.
//!
//! This crate depends on no other crate in this workspace, and uses no Zcash type.
//!
//! [EIP-681]: https://eips.ethereum.org/EIPS/eip-681
//!
//! ## Quick Start
//!
//! ```rust
//! use eip681::TransactionRequest;
//!
//! let uri = "ethereum:0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359?value=2.014e18";
//! let request = TransactionRequest::parse(uri).unwrap();
//!
//! match request {
//!     TransactionRequest::NativeRequest(native) => {
//!         println!("Native transfer to {}", native.recipient_address());
//!     }
//!     TransactionRequest::Erc20Request(erc20) => {
//!         println!("ERC-20 transfer to {}", erc20.recipient_address());
//!     }
//!     TransactionRequest::Unrecognised(raw) => {
//!         println!("Other request: {}", raw);
//!     }
//! }
//! ```
//!
//! ## ABNF Syntax
//!
//! The underlying parser implements the following grammar:
//!
//! ```abnf
//! request          = schema_prefix target_address [ "@" chain_id ] [ "/" function_name ] [ "?" parameters ]
//! schema_prefix    = "ethereum" ":" [ "pay-" ]
//! target_address   = ethereum_address
//! chain_id         = 1*DIGIT
//! function_name    = STRING
//! ethereum_address = ( "0x" 40*HEXDIG ) / ENS_NAME
//! parameters       = parameter *( "&" parameter )
//! parameter        = key "=" value
//! key              = "value" / "gas" / "gasLimit" / "gasPrice" / TYPE
//! value            = number / ethereum_address / STRING
//! number           = [ "-" / "+" ] *DIGIT [ "." 1*DIGIT ] [ ( "e" / "E" ) [ 1*DIGIT ] ]
//! ```
//!
//! Where `TYPE` is a standard ABI type name, as defined in Ethereum Contract
//! ABI specification. `STRING` is a URL-encoded unicode string of arbitrary
//! length, where delimiters and the percentage symbol (%) are mandatorily
//! hex-encoded with a % prefix.
//!
//! For the syntax of `ENS_NAME`, please consult
//! [ERC-137](https://eips.ethereum.org/EIPS/eip-137) defining Ethereum Name Service.
//!
//! See
//! [ABNF core rules](https://en.wikipedia.org/wiki/Augmented_Backus%E2%80%93Naur_form#Core_rules)
//! for general information about the `ABNF` format.
pub use primitive_types::U256;

pub mod error;
pub mod parse;

mod request;
pub use request::{Erc20Request, NativeRequest, TransactionRequest};

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing;
