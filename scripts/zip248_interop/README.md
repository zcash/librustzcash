# ZIP 248 interoperability checks

The reference is `zakura-core/common` at
[`a50463f481bccb8eff0ac2429bb206293f22174d`](https://github.com/zakura-core/common/tree/a50463f481bccb8eff0ac2429bb206293f22174d).

`zcash_primitives/src/transaction/tests/data/zip_0248/zakura/vectors.rs` is an
unmodified copy of its
`crates/zcash_primitives/src/transaction/v7/tests/vectors.rs`.
They are distributed under the accompanying Apache-2.0 license. The interpreter
regressions in `rust/interoperability.rs` are adapted from the same revision's
`crates/zcash_script/src/interpreter.rs`, under that license.

## Offline corpus checks

```sh
RUSTFLAGS='--cfg zcash_unstable="nu8"' \
  cargo test -p zcash_primitives --all-features --lib -- zakura_vectors
```

The offline Rust test consumes `zip_0248_zakura.rs` from
`zcash_primitives/src/transaction/tests/data/zip_0248/`. It checks all five
transactions' byte and typed round-trips, txids, authorizing commitments, local
consensus checks, and all 24 signature digests. NU8 CI runs this test.

Generation and the pinned Python oracle are maintained in `zcash-test-vectors`
at `44b26aed0eb2bc06090a7d3b55c17a684d0144e3`. The generator validates the
unmodified original answers before applying the explicit draft adjustments.
Regeneration and provenance are documented in the fixture directory's `README.md`.

The revisions do not have the same wire format. This implementation follows
`zcash/zips` revision `d9a4404fa35331f41c07dba34a0cd7aabad74dc2`.
The adapter:

- substitutes this repository's provisional version group ID and its NU8
  branch ID;
- moves lock time out of the common header and into transparent effecting data
  exactly when transparent inputs exist;
- uses `ZTxIdHeadersH_v7` and `ZTxIdTranspaH_v7`.
- translates the scalar coinbase deposit into an empty map when zero, or a
  single deposit into lockbox identifier 0 otherwise; the coinbase hash domain
  remains `ZTxIdCoinbasHash`.

Non-coinbase bundle payloads apart from transparent lock time, value deltas,
authorizing bytes, previous-output values,
scripts, and signature positions are preserved. The frozen proofs and signatures
are not valid; these are digest and structural/transaction-local checks, not proof
verification or network compatibility evidence.

The frozen `zip_0248_zakura.rs` was generated with the placeholder branch ID
`0xfffffffb`, before `BranchId::Nu8` was assigned `0x42e13092`. Until it is
regenerated, the offline test above fails, and so does
`live_implementations_agree_on_bundle_digests` below, whose adapter writes the
assigned ID and compares the result with the frozen bytes. The other live
checks do not read the frozen file. The fixture directory's `README.md` lists
what regeneration takes.

## Live implementation and interpreter checks

```sh
RUSTFLAGS='--cfg zcash_unstable="nu8"' \
  cargo +stable test --locked --manifest-path scripts/zip248_interop/rust/Cargo.toml
```

This standalone, unpublished test crate requires Rust 1.97 or newer because the
pinned Zakura crates require it. It has its own lockfile and does not change the
workspace MSRV or production dependencies. Its first build fetches the pinned
reference crates.

It compares our bundle commitments with Zakura's native implementations by
supplying our digests to its envelope combiner. For transparent effects, it
compares the unchanged prevout, sequence, and output digests through the reference
draft's transparent root. It compares all authorizing bundle digests directly.
Coinbase comparison uses an explicit projection back to the reference's scalar
format; the new deposit-map commitment is checked against the adapted Python
oracle, not claimed as direct interoperability with the old implementation.
Zakura's native roots must also match its original frozen expectations.
Both validators must accept every source vector and reject matching mutations for
null prevouts, disabled Orchard-family bundles, coinbase Orchard actions, and
transparent output accounting.

The interpreter tests cover failed checks followed by `NOT`, skipped multisig
signatures, both `VERIFY` opcodes, P2SH, empty signatures, dummy elements, and
unexecuted branches. An additional test verifies a real transparent transaction
signed by our builder, then changes only its ECDSA hash-type byte: Zakura's
interpreter accepts the signature without the v7 flag and rejects it with
`SigHashAllOnly`.

The dedicated ZIP 248 interoperability workflow runs these live checks on relevant
pull requests and can also be started manually.

These tests exercise the consumer's script-enforcement responsibility using
Zakura's interpreter. They do not add that flag to the production `zcash_script`
dependency, and do not make `TransactionBytes::validate_v7` execute scripts.
