# ZIP 248 digest fixtures

These offline fixtures are generated from `zcash-test-vectors` revision
`9442c6032b8693671c531b20ecddf5bbbbf4c43b`, with its local branch identifier
overridden by the assigned NU8 identifier `0x42E13092`:

https://github.com/nullcopy/zcash-test-vectors/tree/9442c6032b8693671c531b20ecddf5bbbbf4c43b

With that revision checked out separately, regenerate from the librustzcash
repository root using Python 3 and `rustfmt`:

```sh
PYTHONPATH=/path/to/zcash-test-vectors python3 - <<'PY'
import contextlib
import io
from pathlib import Path
import subprocess
import sys
from zcash_test_vectors import zip_0248 as fixed, zip_0248_zakura as zakura

# Check the generator's original frozen answers before changing the branch ID.
fixed.checked_nodes(fixed.generate())
fixed.BRANCH_ID = zakura.BRANCH_ID = 0x42E13092
sys.argv = ['regenerate', '-t', 'rust']
out = Path('zcash_primitives/src/transaction/tests/data/zip_0248')
for name in ['zip_0248', 'zip_0248_zakura']:
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        if name == 'zip_0248':
            nodes = [
                {'name': f'{fixture}.{node}', 'digest': digest}
                for fixture, values in fixed.generate().items()
                for node, digest in values.items()
            ]
            fixed.render_tv(
                fixed.render_args(), 'zcash_test_vectors/zip_0248',
                (('name', "&'static str"), ('digest', '[u8; 32]')),
                sorted(nodes, key=lambda node: node['name']),
            )
        else:
            zakura.main()
    formatted = subprocess.run(
        ['rustfmt', '--edition', '2021'], input=stream.getvalue(),
        text=True, check=True, capture_output=True,
    ).stdout
    (out / f'{name}.rs').write_text(formatted)
PY
```

`signature_effects.txt` is copied unchanged from
`zcash_test_vectors/zip_0248_data/signature_effects.txt`. Generation does not
inspect a librustzcash checkout. Ordinary Rust tests require neither Python nor
network access. Rust digest bytes are in raw order, not reversed txid display order.

`zip_0248.rs` contains 151 named digest nodes. Its frozen expectations include
the 42 constants and directional/multi-element preimages listed below.
`zip_0248_zakura.rs` retains five adapted transactions, prevout amounts/scripts
and all 24 signature contexts/digests. The unmodified original answers and
Python oracle are retained in the companion's
`zcash_test_vectors/zip_0248_data/zakura/` directory. The accompanying `COPYRIGHT`
and Apache-2.0 license cover the Zakura-derived fixture material.

## Source and scope

The digest algorithms and field encodings follow
[ZIP 248 at revision `d9a4404fa35331f41c07dba34a0cd7aabad74dc2`](https://raw.githubusercontent.com/zcash/zips/d9a4404fa35331f41c07dba34a0cd7aabad74dc2/zips/zip-0248.rst).
The common header has four fields. Lock time is encoded and committed in
transparent effecting data exactly when transparent inputs are present.
Coinbase effects commit the CompactSize deposit count followed by each
CompactSize lockbox identifier and little-endian value, under `ZTxIdCoinbasHash`.
The fixed coinbase inputs deposit 31,250,000 zatoshis into identifier 0.
The Zakura adaptation converts its scalar deposit to an empty map if zero or
to a deposit into identifier 0 otherwise. Its original fixtures remain unchanged.
The version group ID `0x8787A320` follows the assignment in
[ZIP 248 revision `1432c91`](https://github.com/zcash/zips/blob/1432c91f22958d102e8c7f0ae03d7ebb21520962/zips/zip-0248.rst).
The branch ID is the assigned NU8 identifier `0x42E13092`.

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

The Rust consumers use named generated expectations for the 42 frozen constants.
The existing preimage tests also remain.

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
the provisional version group ID and assigned NU8 branch ID; zero lock/expiry
heights; one transparent input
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

## Zakura draft adaptation

The original reference is `zakura-core/common` revision
`a50463f481bccb8eff0ac2429bb206293f22174d`. The external generator verifies
SHA-256 `cacc9fea8b74e8e290ace9f78146e40795b18354d555d1bc4792671b3fc96145`
for the original Rust vectors and
`d4df29d61743bfbcf10fb8889e453560da2effc3e718ae86081597d59c770fb3`
for its unmodified Python oracle.

The adaptation substitutes the provisional version group ID and assigned NU8
branch ID, moves lock time from the
header into transparent effects iff inputs exist, and uses `ZTxIdHeadersH_v7`
and `ZTxIdTranspaH_v7`. It translates the scalar coinbase deposit into the
lockbox deposit map described above. All other payloads, deltas, authorization
bytes, previous outputs and signature positions are preserved. Frozen
proofs/signatures are not valid; these fixtures do not establish proof validity
or network compatibility.
The live Rust interoperability harness, script-interpreter checks, workflow, and
unmodified reference corpus are maintained in the `zcash-test-vectors` companion.
The harness code compatible with these APIs is pinned at revision
`c7ce22a2cc55f5c166b139cc4f79004e899fc4c6`:

https://github.com/nullcopy/zcash-test-vectors/tree/c7ce22a2cc55f5c166b139cc4f79004e899fc4c6

From a checkout of that revision:

```sh
python3 scripts/zip248_interop/run.py --librustzcash /path/to/librustzcash
```

That harness uses the companion's local branch identifier, so it requires the
same NU8 identifier override before comparing these fixtures or testing this
checkout. It requires an explicitly selected librustzcash source checkout.
The workflow's default source pin
is separate from this harness-code pin; select the intended librustzcash
repository and full commit SHA explicitly when dispatching it.
The harness does not change the generated fixtures here. Ordinary Rust
tests consume only the generated files here and have no Zakura dependency:

```sh
cargo test -p zcash_primitives --all-features --lib -- zakura_vectors
```
