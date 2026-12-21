//! Offline fixtures from the pinned `zcash-test-vectors` companion revision.

use alloc::string::String;

#[path = "tests/data/zip_0248/zip_0248.rs"]
mod generated;

/// Returns a named digest in raw hexadecimal byte order.
pub(super) fn hex(name: &str) -> String {
    let vectors = generated::TEST_VECTORS;
    let index = vectors
        .binary_search_by_key(&name, |vector| vector.name)
        .expect("named ZIP 248 fixture exists");
    hex::encode(vectors[index].digest)
}
