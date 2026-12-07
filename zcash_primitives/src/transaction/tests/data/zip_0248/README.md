# ZIP 248 digest fixtures

`zip_0248.rs` holds 151 named digest nodes. They are computed by the Python
generator `zcash_test_vectors/zip_0248.py` of `zcash-test-vectors` revision
`44b26aed0eb2bc06090a7d3b55c17a684d0144e3`:

https://github.com/nullcopy/zcash-test-vectors/tree/44b26aed0eb2bc06090a7d3b55c17a684d0144e3

with the two identifiers below replaced while it runs. `signature_effects.txt`
is an unmodified copy of that revision's
`zcash_test_vectors/zip_0248_data/signature_effects.txt`.

Generation does not inspect a librustzcash checkout. Ordinary Rust tests require
neither Python nor network access. Rust digest bytes are in raw order, not
reversed txid display order.

## Identifiers

| Field | Value here | Value in the generator at that revision |
| --- | --- | --- |
| Version group ID | `0x8787a320` | `0x6e755f38` |
| Consensus branch ID (`BranchId::Nu8`) | `0x42e13092` | `0xfffffffb` |

The generator's own `test-vectors/rust/zip_0248.rs` therefore differs from the
file here in 77 nodes: every `*.header`, `*.txid`, `*.txid-input` and `*.auth`
node, and every signature digest. The other 74 nodes commit to neither
identifier and are equal.

## Regenerating

In a checkout of that revision, save the script below as
`regenerate_zip_0248.py` and run:

```sh
PYTHONPATH=. python3 regenerate_zip_0248.py | rustfmt --edition 2021 > zip_0248.rs
```

```python
import contextlib
import io
import sys

from zcash_test_vectors import zip_0248 as g

# The generator's own frozen answers hold before anything is replaced.
g.checked_nodes(g.generate())

g.VERSION_GROUP_ID = 0x8787A320
g.BRANCH_ID = 0x42E13092

nodes = sorted(
    (
        {"name": f"{fixture}.{node}", "digest": digest}
        for fixture, fixture_nodes in g.generate().items()
        for node, digest in fixture_nodes.items()
    ),
    key=lambda node: node["name"],
)
sys.argv = [sys.argv[0], "-t", "rust"]
out = io.StringIO()
with contextlib.redirect_stdout(out):
    g.render_tv(
        g.render_args(),
        "zcash_test_vectors/zip_0248",
        (("name", "&'static str"), ("digest", "[u8; 32]")),
        nodes,
    )
sys.stdout.write(out.getvalue())
```

The generator reads `VERSION_GROUP_ID` and `BRANCH_ID` each time it builds a
header or a personalization, so replacing the two module values is enough. Its
`EXPECTED`, `PREIMAGE_EXPECTED`, `SIGNATURE_EXPECTED` and
`NULL_PREVOUT_EXPECTED` tables are for its own identifiers; the script checks
them before the replacement, and nothing checks the 77 changed nodes against a
frozen table afterwards.

Expected values come from this Python computation. Do not replace them with
Rust digest output.

## Source and scope

The digest algorithms and field encodings follow
[ZIP 248 at revision `d9a4404fa35331f41c07dba34a0cd7aabad74dc2`](https://raw.githubusercontent.com/zcash/zips/d9a4404fa35331f41c07dba34a0cd7aabad74dc2/zips/zip-0248.rst).
The common header has four fields. Lock time is encoded and committed in
transparent effecting data exactly when transparent inputs are present.
Coinbase effects commit the CompactSize deposit count followed by each
CompactSize lockbox identifier and little-endian value, under `ZTxIdCoinbasHash`.
The fixed coinbase inputs deposit 31,250,000 zatoshis into identifier 0.
That revision of the ZIP requires a nonzero version group ID and assigns none.
`0x8787a320` is the value proposed for it.

Fixtures use the exact field values in
`zcash_primitives/src/transaction/tests.rs` and
`zcash_primitives/src/transaction/bytes/tests.rs`, plus the null-prevout fixture
in `zcash_primitives/src/transaction/sighash.rs`. Repeated ciphertext, proof,
and signature bytes are constructed, not copied as large hex blobs. In
particular, the single-output Sapling fixture's `(cv, cmu)` is `(0x55, 0x66)`,
while the directional/multi-element fixtures use `(0x66, 0x55)`.

This is a separately executable Python transcription using `hashlib.blake2b`,
not a guarantee of independently developed or independently reviewed consensus
logic. It does not validate curves, proofs, signatures, transaction balance,
bundle activation, or contextual consensus rules. Some fixtures intentionally
are not valid transactions. Mock supplied-digest domains for unknown bundles
belong to the tests, not to ZIP 248; opaque payloads cannot generally be hashed
directly to obtain bundle digests.

## Coverage

The Rust consumers read by name the 42 nodes that the generator's frozen tables
cover. The existing preimage tests also remain.

| Python fixture | Rust test / constants |
| --- | --- |
| `empty`, `fee` | `v7_empty_transaction_matches_zip248_digests`, `v7_fee_delta_matches_zip248_digests`, and their byte-layer counterparts: txid/auth and fee txid |
| `transparent` | `transparent_effects_and_auth_match_independent_digests`: both leaves, txid, auth |
| `sapling` | `sapling_effects_and_auth_match_independent_digests`: both leaves and txid; `v7_sapling_spends_digest_hashes_cv_and_rk_under_the_v6_personalization`: spends digest; the same leaf/txid constants in `sapling_effects_digest_needs_no_anchor` |
| `orchard`, `ironwood` | `orchard_and_ironwood_effects_match_independent_digests`: both pools' leaves, txids, auth commitments |
| `coinbase`, `coinbase-signals` | `coinbase_effects_match_independent_digest`, `multi_signal_coinbase_matches_independent_digest`: both leaves and txids |
| `unknown-indexer`, `unknown-keys` | `v7_indexer_round_trips_unknown_bundle_without_typed_conversion`, `unknown_bundle_keys_match_independent_digests`: both txids and auth commitments |
| `signature-mixed` | `v7_variant0_signature_digests_match_independent_vectors`: all eleven `expected_digest` signatures |
| `signature-null-prevout` | `sighash.rs`'s `context_tests::v7_null_prevout_commits_input_amounts_and_scripts`: S.2 txid, S.3 amounts, S.4 scripts, and Sapling binding sighash |

The generator also covers T.1/T.2/T.3/A.1 for the byte-layer
`multi_bundle_txid_and_auth_match_independent_preimages`,
`sapling_spend_only_matches_independent_preimages`,
`sapling_output_only_auth_omits_the_anchor`,
`transparent_input_only_matches_independent_preimages`,
`transparent_output_only_omits_the_auth_entry`, and
`multi_byte_compact_size_keys_match_independent_preimages` fixtures.
Their handwritten preimages and named Python-generated roots are both checked.
`signature-no-inputs` covers the two S.1–S.7 preimages in
`v7_signature_without_transparent_inputs_uses_empty_input_digests`.

`signature-null-prevout` recomputes S.2 from the full explicit envelope:
the identifiers above; zero lock/expiry heights; one transparent input
with null outpoint and maximal sequence; no outputs, deltas, or shielded
bundles. Its S.3/S.4 inputs are one spent coin worth 7000 zatoshis with an
empty script; S.7 is the empty Sapling binding context. Both this and
`signature-mixed` derive S.2 from explicit effect fields.

`signature-encoding` checks eleven S.1–S.7 encodings: two transparent input
contexts; Sapling spends 0/1 and binding; Orchard actions 0/1 and binding;
Ironwood actions 0/1 and binding. Its S.3/S.4/S.7 inputs exactly match
`v7_signature_digest_vectors`; S.2 is computed from an explicitly specified
transparent-only envelope. Shielded contexts here are encoding-only inputs;
they do not claim that the envelope contains those shielded bundles.

### Seeded signature input provenance

`signature_effects.txt` contains the complete Sapling, Orchard, and
Ironwood effecting payloads of `v7_signature_digest_vectors::sighash_tx()`,
using proptest seed `0x5a17` and the locked dependencies. Each named line is
hex wire data, not a hash. Sapling records counts and the `(cv, nullifier, rk)`
spends and `(cv, cmu, ephemeralKey, encCiphertext, outCiphertext)` outputs.
Orchard and Ironwood record the action count, every action's
`(cv, nullifier, rk, cmx, ephemeralKey, encCiphertext, outCiphertext)`, and flags.
No anchors, proofs, signatures, or production-derived digests are stored.

The Rust signature-vector test checks that its generated effects match this
fixed input file. Python decodes those explicit fields, derives their
effecting leaves and T.1–T.3, computes S.2, and then recomputes S.1–S.7.
All eleven signature expectations are derived from these fields. This is a
separate transcription over identical inputs, not an external implementation
or an independently developed consensus oracle.

Changing the seeded strategy or its dependencies can require an explicit
input-fixture update. Do not replace expected signatures with production
digest output.

Pre-v7 constants, property-test-generated inputs, and builder/PCZT signing
integration fixtures are outside this generator's scope.

## Zakura reference material

`zakura/vectors.rs` is an unmodified copy of
`crates/zcash_primitives/src/transaction/v7/tests/vectors.rs` from
`zakura-core/common` revision `a50463f481bccb8eff0ac2429bb206293f22174d`
(SHA-256 `cacc9fea8b74e8e290ace9f78146e40795b18354d555d1bc4792671b3fc96145`).
`zakura/COPYRIGHT` and `zakura/LICENSE-APACHE` cover it.

That revision implements an earlier draft of the v7 format, with other
identifiers and with the lock time in the common header, so its transactions do
not parse here and no test in this workspace reads the file.

The live harness in `scripts/zip248_interop/` is stale: it is pinned to the same
revision. It reads this file, rewrites each transaction to this repository's
format, and compares bundle digests and transaction rules with that revision's
code. It no longer reads `zip_0248_zakura.rs`, an adaptation of the corpus to
the placeholder identifiers, which is not in this directory any more. It
compares no whole transaction ID until it is pinned to a current revision.
