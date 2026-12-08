# ZIP 248 digest fixtures

`zip_0248.rs` holds 213 named digest nodes. They are computed by the Python
generator `zcash_test_vectors/zip_0248.py` of `zcash-test-vectors` revision
`44b26aed0eb2bc06090a7d3b55c17a684d0144e3`:

https://github.com/nullcopy/zcash-test-vectors/tree/44b26aed0eb2bc06090a7d3b55c17a684d0144e3

run through the script under [Regenerating](#regenerating), which replaces two
identifiers and three functions of the generator and adds four fixtures.
`signature_effects.txt` is an unmodified copy of that revision's
`zcash_test_vectors/zip_0248_data/signature_effects.txt`.

Generation does not inspect a librustzcash checkout. Ordinary Rust tests require
neither Python nor network access. Rust digest bytes are in raw order, not
reversed txid display order.

## Differences from the generator at that revision

| What | Value here | Value in the generator |
| --- | --- | --- |
| Version group ID | `0x8787a320` | `0x6e755f38` |
| Consensus branch ID (`BranchId::Nu8`) | `0x42e13092` | `0xfffffffb` |
| Transparent effects digest (T.3.0) | commits to `pq_effects_digest` (T.3.0d) after the outputs digest | three sub-digests |
| Transparent auth digest (A.1.0) | ends with `pq_auth_digest` (A.1.0c) | the records of the inputs only |
| Signature digest | commits to `pq_spent_outputs_digest` (S.4b) after S.4 | no S.4b |

The last three rows are the post-quantum (PQ) transparent inputs and outputs
that [zcash/zips pull request 1518](https://github.com/zcash/zips/pull/1518)
adds to ZIP 248. They change transactions that have no PQ entry: every
transparent bundle encodes two PQ counts, and the three digests exist with
empty lists.

Of the generator's 151 nodes, 89 differ from its own
`test-vectors/rust/zip_0248.rs`: every `*.header`, `*.txid`, `*.txid-input`
and `*.auth` node, every signature digest, and the `effects-leaf`,
`auth-leaf`, `effects-bundles` and `auth-bundles` nodes of the fixtures with a
transparent bundle. The other 62 are equal.

The other 62 nodes belong to the four fixtures that the script adds:
`pq-mixed`, `pq-only`, `pq-outputs` and `pq-coinbase`. Their field values, and
the coins that their inputs spend, are those of the `MIXED`, `PQ_ONLY`,
`PQ_OUTPUTS` and `COINBASE` transactions of
`crates/zcash_primitives/src/transaction/v7/tests/pq_vectors.rs` in
`zakura-core/common` at revision `704335f4778d4054889c8dba18e9c24c8d1078fa`.
The values that file pins (four transaction IDs, four authorizing data
commitments, the four inner transparent digests of `MIXED`, and the signature
digests of the two legacy inputs and the four PQ inputs) are equal to the nodes
computed here. That file pins no signature digest of a shielded signer, so the
nine `*-binding` nodes of these fixtures have no counterpart in it.
`zakura_tests.rs` checks that each of the four fixtures, built from its field
values, is byte for byte the transaction of that file; see
[Zakura reference material](#zakura-reference-material).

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

# The identifiers.
g.VERSION_GROUP_ID = 0x8787A320
g.BRANCH_ID = 0x42E13092

# The post-quantum (PQ) lists of the transparent bundle and their three digests.
h, le, cs, vector = g.h, g.le, g.compact_size, g.vector


def pq_lists(pq_inputs=(), pq_outputs=()):
    """pq_in_count, the PQ inputs, pq_out_count and the PQ outputs, as serialized."""
    return (
        cs(len(pq_inputs))
        + b"".join(prevout + le(sequence, 4) for prevout, sequence in pq_inputs)
        + cs(len(pq_outputs))
        + b"".join(pq_outputs)
    )


def pq_output(value, commitment_byte, pq_format=0, scheme=1):
    """The 42-byte encoding of a PQ output, which is also that of a PQ coin."""
    return le(value, 8, signed=True) + bytes([pq_format, scheme]) + g.repeat(commitment_byte)


def pq_auth(pq_scripts=()):
    """A.1.0c: the authorizing records of the PQ inputs, with no count."""
    return h(b"ZTxAuthPqTrnHash", b"".join(g.SIGHASH_INFO + vector(s) for s in pq_scripts))


def transparent_effects(inputs, outputs, lock_time=g.LOCK_TIME, pq_inputs=(), pq_outputs=()):
    """T.3.0: a, b, c, d, then the lock time iff there is an input of either kind."""
    return h(
        b"ZTxIdTranspaH_v7",
        h(b"ZTxIdPrevoutHash", b"".join(prevout for prevout, _ in inputs))
        + h(b"ZTxIdSequencHash", b"".join(le(sequence, 4) for _, sequence in inputs))
        + h(
            b"ZTxIdOutputsHash",
            b"".join(le(value, 8, signed=True) + vector(script) for value, script in outputs),
        )
        + h(b"ZTxIdPqTrnspHash", pq_lists(pq_inputs, pq_outputs))
        + (le(lock_time, 4) if inputs or pq_inputs else b""),
    )


def transparent_auth(scripts, pq_scripts=()):
    """A.1.0: the records of the legacy inputs, then A.1.0c once."""
    return h(
        b"ZTxAuthTransHash",
        b"".join(g.SIGHASH_INFO + vector(script) for script in scripts) + pq_auth(pq_scripts),
    )


def signature_vectors(txid, values, scripts, contexts, pq_spent=()):
    """S.1 to S.7, with S.4b (the spent PQ coins) between S.4 and S.5."""
    amounts = h(b"ZTxTrAmountsHash", b"".join(le(v, 8, signed=True) for v in values))
    scriptkeys = h(b"ZTxTrScriptsHash", b"".join(vector(s) for s in scripts))
    spent = h(b"ZTxPqSpentOutHsh", b"".join(pq_spent))
    nodes = {"txid-input": txid, "amounts": amounts, "scriptpubkeys": scriptkeys}
    for name, kind, context in contexts:
        preimage = b"\x00" + txid + amounts + scriptkeys + spent
        preimage += cs(kind) + cs(0) + context
        nodes[name] = h(b"ZcashSigHash_v7_", preimage)
    return nodes


g.transparent_effects = transparent_effects
g.transparent_auth = transparent_auth
g.signature_vectors = signature_vectors

fixtures = g.generate()

# Fixtures with PQ entries. The field values are those of the `MIXED`, `PQ_ONLY`,
# `PQ_OUTPUTS` and `COINBASE` transactions of zakura-core/common's `pq_vectors.rs`.
PQ_LOCK_TIME = 2_999_990
LEGACY_INPUT = (g.outpoint(0x01, 0), 0xFFFFFFFF)
LEGACY_SCRIPT_SIG = b"\x51"
LEGACY_OUTPUTS = [(300, b"\x52"), (200, b"\x53")]
PQ_INPUTS = [(g.outpoint(0x02, 5), 0xFFFFFFFE), (g.outpoint(0x03, 1), 0)]
PQ_SCRIPT_SIGS = [bytes.fromhex("02aabb0151"), bytes.fromhex("0151")]
PQ_OUTPUTS = [pq_output(400, 0x11), pq_output(600, 0x22)]
# Height 3,000,001, subsidy 156,250,000, one deposit of 18,750,000 into lockbox 0, no
# miner data and no signals.
COINBASE_HEIGHT = 3_000_001
COINBASE_PAYLOAD = (
    le(COINBASE_HEIGHT, 4) + le(156_250_000, 8) + cs(1) + cs(0) + le(18_750_000, 8) + cs(0) + cs(0)
)


def pq_fixture(
    deltas, inputs, outputs, pq_inputs, pq_outputs, scripts, pq_scripts,
    other_effects=(), expiry_height=g.EXPIRY_HEIGHT,
):
    effects = transparent_effects(inputs, outputs, PQ_LOCK_TIME, pq_inputs, pq_outputs)
    auth = transparent_auth(scripts, pq_scripts) if inputs or pq_inputs else None
    nodes = g.transaction(
        deltas,
        [(0, 0, effects), *other_effects],
        [] if auth is None else [(0, 0, auth)],
        expiry_height,
    )
    nodes["effects-leaf"] = effects
    nodes["pq-effects-leaf"] = h(b"ZTxIdPqTrnspHash", pq_lists(pq_inputs, pq_outputs))
    if auth is not None:
        nodes["auth-leaf"] = auth
        nodes["pq-auth-leaf"] = pq_auth(pq_scripts)
    return nodes


fixtures["pq-mixed"] = pq_fixture(
    [(0, 0, 1000), (5, 0, -1000)],
    [LEGACY_INPUT], LEGACY_OUTPUTS, PQ_INPUTS, PQ_OUTPUTS, [LEGACY_SCRIPT_SIG], PQ_SCRIPT_SIGS,
)
fixtures["pq-only"] = pq_fixture(
    [(0, 0, 500), (5, 0, -500)], [], [], PQ_INPUTS, PQ_OUTPUTS, [], PQ_SCRIPT_SIGS,
)
fixtures["pq-outputs"] = pq_fixture(
    [(0, 0, 100), (5, 0, -100)],
    [LEGACY_INPUT], [], [], [pq_output(400, 0x55), pq_output(500, 0x66)], [LEGACY_SCRIPT_SIG], [],
)
fixtures["pq-coinbase"] = pq_fixture(
    [(0, 0, -137_500_000), (1, 0, 137_500_000)],
    [], [], [], [pq_output(137_500_000, 0x77)], [], [],
    other_effects=[(1, 0, h(b"ZTxIdCoinbasHash", COINBASE_PAYLOAD))],
    expiry_height=COINBASE_HEIGHT,
)

# Signature digests of the PQ fixtures that have an input. The legacy input spends 1,000
# zatoshis locked by script 51. The PQ inputs spend the two coins below, in order.
LEGACY_COIN = (1000, b"\x51")
PQ_COINS = [pq_output(700, 0x33), pq_output(800, 0x44)]


def pq_signature_nodes(txid, inputs, pq_inputs):
    """S.3, S.4, S.4b and the digest of every signer: each legacy input (S.7), each PQ
    input (P.1 to P.8), and the binding signature of each shielded pool."""
    value, script = LEGACY_COIN
    pq_spent = PQ_COINS[: len(pq_inputs)]
    contexts = [
        (
            f"transparent-{index}",
            0,
            prevout + le(value, 8, signed=True) + vector(script) + le(sequence, 4) + le(index, 2),
        )
        for index, (prevout, sequence) in enumerate(inputs)
    ]
    contexts += [
        (
            f"pq-input-{index}",
            0,
            b"ZTxPqSigContext_" + prevout + coin + le(sequence, 4) + le(index, 2),
        )
        for index, ((prevout, sequence), coin) in enumerate(zip(pq_inputs, pq_spent))
    ]
    contexts += [
        (f"{pool}-binding", kind, b"")
        for kind, pool in ((2, "sapling"), (3, "orchard"), (4, "ironwood"))
    ]
    nodes = signature_vectors(
        txid, [value] * len(inputs), [script] * len(inputs), contexts, pq_spent
    )
    del nodes["txid-input"]
    nodes["pq-spent-outputs"] = h(b"ZTxPqSpentOutHsh", b"".join(pq_spent))
    return nodes


for name, inputs, pq_inputs in (
    ("pq-mixed", [LEGACY_INPUT], PQ_INPUTS),
    ("pq-only", [], PQ_INPUTS),
    ("pq-outputs", [LEGACY_INPUT], []),
):
    fixtures[name].update(pq_signature_nodes(fixtures[name]["txid"], inputs, pq_inputs))

nodes = sorted(
    (
        {"name": f"{fixture}.{node}", "digest": digest}
        for fixture, fixture_nodes in fixtures.items()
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

The generator looks up `VERSION_GROUP_ID`, `BRANCH_ID`, `transparent_effects`,
`transparent_auth` and `signature_vectors` in its module each time it uses
them, so replacing the five module values is enough. Its `EXPECTED`,
`PREIMAGE_EXPECTED`, `SIGNATURE_EXPECTED` and `NULL_PREVOUT_EXPECTED` tables
are for its own identifiers and digests; the script checks them before the
replacement, and nothing checks the changed and the added nodes against a
frozen table afterwards.

Expected values come from this Python computation. Do not replace them with
Rust digest output.

## Source and scope

The digest algorithms and field encodings follow ZIP 248 as amended by
zcash/zips pull request 1518, read at its commit
`0a150a665ae03131999416af4b74490a6a3b7f04`: `zips/zip-0248.rst`, and
`zips/draft-valargroup-post-quantum-transparent-protocol.md` for the encoding
of a PQ output.
The common header has four fields. The transparent effecting data is the legacy
inputs, the legacy outputs, the PQ inputs and the PQ outputs, each list behind
its count. Lock time is encoded and committed in transparent effecting data
exactly when legacy or PQ inputs are present. The transparent authorizing data
is one record per legacy input, then one per PQ input.
Coinbase effects commit the CompactSize deposit count followed by each
CompactSize lockbox identifier and little-endian value, under `ZTxIdCoinbasHash`.
The fixed coinbase inputs deposit 31,250,000 zatoshis into identifier 0.
That text requires a nonzero version group ID and assigns none.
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
cover, and 40 nodes of the PQ fixtures. The existing preimage tests also remain.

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
| `pq-mixed`, `pq-only`, `pq-outputs`, `pq-coinbase` | `bytes/pq.rs`'s `pq_fixtures_match_independent_digests`: T.3.0, T.3.0d, A.1.0, A.1.0c, txid, auth; `transparent_digest_preimages_have_the_pq_digests`: the handwritten preimages of `pq-only` and `pq-mixed` |
| `pq-mixed` | `pq/digest.rs`'s `digests_of_the_mixed_fixture_match_independent_values`: T.3.0d and A.1.0c over typed and byte-layer lists, and S.4b |
| `pq-mixed`, `pq-only`, `pq-outputs`, `pq-coinbase` | `pq/transaction_tests.rs`'s `fixtures_read_write_and_digest_through_the_typed_layer`: txid and auth through the typed reader |
| `pq-mixed`, `pq-only`, `pq-outputs` | `pq/transaction_tests.rs`'s `fixture_signature_digests_match_independent_values`: the 15 signature digests, of each legacy input, each PQ input and the three binding signatures |
| `pq-mixed` | `pq/transaction_tests.rs`'s `pq_signature_context_is_p1_to_p8_under_the_transparent_bundle_type`: the handwritten S.1 to S.7 preimage of the second PQ input, from the S.2, S.3, S.4 and S.4b nodes |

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

The PQ fixtures are built in `zcash_primitives/src/transaction/pq/fixtures.rs`
from the same field values as in the script. `pq-mixed` has one legacy input,
two legacy outputs, two PQ inputs and two PQ outputs; `pq-only` has the PQ
entries alone, so its legacy sub-digests are over empty lists and its lock time
is committed because of a PQ input; `pq-outputs` has one legacy input and two
PQ outputs; `pq-coinbase` is a coinbase transaction that pays one PQ output,
with no lock time and no authorizing data. The PQ input scripts are fixed bytes,
not valid spends.

The three PQ fixtures with an input also have signature digest nodes. The
legacy input spends a coin of 1,000 zatoshis locked by the script `51`. The two
PQ inputs spend coins of 700 and 800 zatoshis, format 0 and scheme 1, with
commitments of `0x33` and `0x44` bytes. `amounts`, `scriptpubkeys` and
`pq-spent-outputs` are S.3, S.4 and S.4b of those coins. `transparent-0` is the
digest of the legacy input, with the S.7 context of a legacy input.
`pq-input-0` and `pq-input-1` are the digests of the PQ inputs, with the
context P.1 to P.8 under bundle type 0; the index in P.8 is the position among
the PQ inputs. `sapling-binding`, `orchard-binding` and `ironwood-binding` are
the digests that a binding signature of each pool would sign: no fixture has
such a bundle, and the nodes show that a shielded signer commits to the spent
PQ coins through S.4b.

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

Three files in `zakura/` come from `zakura-core/common` at revision
`704335f4778d4054889c8dba18e9c24c8d1078fa`, directory
`crates/zcash_primitives/src/transaction/v7/tests/`:

| File here | Source file | SHA-256 of the source file | What is copied |
| --- | --- | --- | --- |
| `zakura/vectors.rs` | `vectors.rs` | `92dd771f40e8407ace5b2021d5ed840f2df2f8cff36a11ebff7c2a004203151b` | the whole file, unmodified |
| `zakura/envelope_vectors.rs` | `envelope_vectors.rs` | `0488268efe995c9e605739aa54cc2262775fd29fcaf3bd40998d2cf52ccabb05` | the whole file, unmodified |
| `zakura/pq_vectors.rs` | `pq_vectors.rs` | `710b66a2104c3d61899475b5809394433561932b2d125315d41c8d9809d0b65f` | lines 48 to 160, the constants, unchanged |

`zakura/COPYRIGHT` is that revision's `crates/zcash_primitives/COPYRIGHT`
(SHA-256 `66a37c64425c75c46078bc33a55484b48a1477c9b376080184dbac55fb066eb4`).
It and the Apache-2.0 license in `zakura/LICENSE-APACHE` cover the
Zakura-derived material. No adaptation is applied to any transaction or
expected value.

The rest of the source `pq_vectors.rs` is Rust code written against the types
of `zakura-core/common`, so `zakura/pq_vectors.rs` is not a whole copy. It has
a header that names the source, and a marker line before and after the copied
constants. In a checkout of that revision,

```sh
sed -n 48,160p crates/zcash_primitives/src/transaction/v7/tests/pq_vectors.rs | sha256sum
```

prints `fed214d8017cc7c839dfc79eb53fabb4534cb835f639d58e43afb2a356caa75d`,
and so does this, for the lines between the markers:

```sh
sed -n '/^\/\/ ---- Copied/,/^\/\/ ---- End/p' zakura/pq_vectors.rs | sed '1d;$d' | sha256sum
```

What follows the second marker was written for this repository: a table that
names the constants for the tests, and the coins that the inputs spend, which
the source file has in its code (`transparent_spent` and `pq_spent`). Each
legacy input spends 1,000 zatoshis locked by the script `51`. The two PQ inputs
spend coins of 700 and 800 zatoshis, format 0 and scheme 1, with commitments of
`0x33` and `0x44` bytes.

`zcash_primitives/src/transaction/zakura_tests.rs` reads the three files. Its
code was written for this repository.

| Test | File | What it compares |
| --- | --- | --- |
| `zakura_vectors_match_byte_and_typed_digests_and_all_signatures` | `zakura/vectors.rs` | Five transactions with shielded bundles and no PQ entry. Bytes, transaction ID and authorizing data commitment through the byte layer and through the typed layer, and the 23 signature digests. |
| `zakura_pq_vectors_match_bytes_digests_and_signature_digests` | `zakura/pq_vectors.rs` | `LEGACY`, `MIXED`, `PQ_ONLY`, `PQ_OUTPUTS` and `COINBASE`. The same values through both layers; every legacy and PQ entry, the lock time and the coinbase bundle of the typed transaction; the 3 digests of legacy inputs and the 4 digests of PQ inputs; T.3.0, A.1.0, T.3.0d and A.1.0c of `MIXED`; the output indices 2 and 3 of the PQ outputs of `MIXED`. `MIXED`, `PQ_ONLY`, `PQ_OUTPUTS` and `COINBASE` are also compared with the `pq-mixed`, `pq-only`, `pq-outputs` and `pq-coinbase` fixtures, byte for byte. |
| `zakura_envelope_vectors_match_byte_layer_digests_and_are_refused` | `zakura/envelope_vectors.rs` | Six edits of two transactions of `zakura/vectors.rs` that are not valid transactions. The byte layer reads each, writes the same bytes and gives the pinned transaction ID and authorizing data commitment. `validate_v7` and `Transaction::read` refuse each. |

The six envelope vectors and the refusal of `validate_v7` for each:

| Scenario | Refusal |
| --- | --- |
| Sapling effects without authorizing data | `MissingShieldedAuth` |
| transparent inputs and Ironwood without authorizing data | `MissingTransparentAuth` |
| transparent input with sighash variant 1 | `InvalidBundle` |
| Ironwood action with sighash variant 2 | `InvalidBundle` |
| Sapling binding signature with associated data | `InvalidBundle` |
| unknown consensus branch ID | `UnrecognizedBranchId` |

The byte layer keeps a `sighashInfo` field as it is written and hashes it as
given, and computes the authorizing data commitment over the authorizing
bundles that are present. Typed data has sighash variant 0 only, so the
conversion to it refuses the third, fourth and fifth vectors.

What these vectors do not show: the PQ input scripts are fixed bytes, not valid
spends, and no signature or proof verifies; every PQ output has format 0 and
scheme 1; no transaction has a shielded signer beside a PQ input (the
`*-binding` nodes of the PQ fixtures cover that digest); no list is long enough
for a count of more than one byte.

The live harness in `scripts/zip248_interop/` is pinned to the same revision.
It reads `zakura/vectors.rs` only.
