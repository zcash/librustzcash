# ZIP 248 interoperability checks

The reference is `zakura-core/common` at
[`704335f4778d4054889c8dba18e9c24c8d1078fa`](https://github.com/zakura-core/common/tree/704335f4778d4054889c8dba18e9c24c8d1078fa).

`zcash_primitives/src/transaction/tests/data/zip_0248/zakura/vectors.rs` is an
unmodified copy of its
`crates/zcash_primitives/src/transaction/v7/tests/vectors.rs`.
They are distributed under the accompanying Apache-2.0 license. The interpreter
regressions in `rust/interoperability.rs` are adapted from
`crates/zcash_script/src/interpreter.rs` of the same repository at revision
`a50463f481bccb8eff0ac2429bb206293f22174d`, under that license.

## Status

The reference revision and this repository read and write the same version 7
transaction bytes, so the harness gives each reference transaction to both
implementations unchanged. Both follow ZIP 248 as amended by
[zcash/zips pull request 1518](https://github.com/zcash/zips/pull/1518), with
the version group ID `0x8787a320`.

The reference transactions that the harness reads have no post-quantum inputs
or outputs. The harness does not yet compare transactions that have them.
The offline test `zcash_primitives/src/transaction/zakura_tests.rs` compares
the five transactions of the reference's `pq_vectors.rs`, from the values that
the reference pins. Four of the five have post-quantum outputs, and two of
those four also have post-quantum inputs; the fifth has legacy entries only.

## Live implementation and interpreter checks

```sh
RUSTFLAGS='--cfg zcash_unstable="nu8"' \
  cargo +stable test --locked --manifest-path scripts/zip248_interop/rust/Cargo.toml
```

This standalone, unpublished test crate requires Rust 1.97 or newer because the
pinned Zakura crates require it. It has its own lockfile and does not change the
workspace MSRV or production dependencies. Its first build fetches the pinned
reference crates.

For each reference transaction it compares our transaction ID and authorizing
data commitment with those that the reference computes, and with the frozen
answers of the vector file. It also supplies our digest of each effecting and
each authorizing bundle to the reference's combiner, which must then give the
reference's own roots, so that a difference is traced to one bundle.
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
