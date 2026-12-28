//! Wallet flows: tests that perform a user's task from start to finish, through the calls that a
//! wallet application makes. Read them as examples of how to use these crates.
//!
//! This is a separate crate from `zcash_client_sqlite`, so a flow can use only public API.
//!
//! An application in another language, such as Kotlin or Swift, makes these calls through
//! bindings. A flow therefore passes a value that the application holds between two calls, such
//! as a proposal, in its encoded form.
//!
//! [`support`] sets up a wallet with funds on a simulated chain. It stands for the chain and for
//! the light wallet server; an application has no equivalent of it.
#![cfg(all(
    feature = "orchard",
    feature = "pq-transparent-tests",
    feature = "test-dependencies"
))]

mod send_max_to_address;
mod send_max_to_pq;
mod support;
