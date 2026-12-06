# ZIP 248 digest fixtures

These offline fixtures are copied from `zcash-test-vectors` revision
`44b26aed0eb2bc06090a7d3b55c17a684d0144e3`:

https://github.com/nullcopy/zcash-test-vectors/tree/44b26aed0eb2bc06090a7d3b55c17a684d0144e3

In a checkout of that revision, regenerate with:

```sh
./regenerate.sh all zip_0248
./regenerate.sh all zip_0248_zakura
python3 -m unittest discover -s tests
```

Copy `test-vectors/rust/{zip_0248,zip_0248_zakura}.rs` and
`zcash_test_vectors/zip_0248_data/signature_effects.txt` here. Generation does not
inspect a librustzcash checkout. Ordinary Rust tests require neither Python nor
network access. Rust digest bytes are in raw order, not reversed txid display order.

`zip_0248.rs` contains 151 named digest nodes. Its frozen expectations include
the 42 constants and directional/multi-element preimages listed below.
`zip_0248_zakura.rs` retains five adapted transactions, prevout amounts/scripts
and all 24 signature contexts/digests. `zakura/vectors.rs` retains the unmodified
original answers. The accompanying copyright and Apache-2.0 license cover that
reference material.

## Branch ID status

These fixtures were generated with the placeholder consensus branch ID
`0xfffffffb`. `BranchId::Nu8` has since been assigned `0x42e13092`, and the
fixtures have not been regenerated for it. Until they are:

- In `zip_0248.rs`, every `*.header`, `*.txid`, `*.txid-input` and `*.auth`
  node, and every signature digest computed from one of those txids, is for the
  placeholder. The leaf, `*.value-pool-deltas`, `*.effects-bundles`,
  `*.auth-bundles`, `*.amounts` and `*.scriptpubkeys` nodes do not commit to the
  branch ID and are still valid.
- All five `zip_0248_zakura.rs` transactions carry the placeholder in their
  header, and their txids, authorizing commitments and signature digests are
  computed for it. `TransactionBytes::validate_v7` rejects them as an
  unrecognized branch ID.
- With `--cfg zcash_unstable="nu8"`, the tests that compare a transaction built
  for `BranchId::Nu8` with those nodes fail. So do
  `zakura_vectors_match_byte_and_typed_digests_and_all_signatures` and, in
  `scripts/zip248_interop/`, `live_implementations_agree_on_bundle_digests`,
  which fails the ZIP 248 interoperability workflow.
- Three tests still pass the placeholder as a raw value, which keeps them
  consistent with these fixtures:
  `v7_indexer_round_trips_unknown_bundle_without_typed_conversion` (in its
  `WIRE` constant), `sapling_effects_digest_needs_no_anchor` and
  `orchard_effects_digest_does_not_depend_on_authorizing_data`.

Regenerating for the assigned ID takes more than the commands above:

1. Set `BRANCH_ID = 0x42E13092` in the generator's
   `zcash_test_vectors/zip_0248.py` and `zcash_test_vectors/zip_0248_zakura.py`.
2. `zip_0248.py` refuses to emit output that differs from its frozen `EXPECTED`,
   `PREIMAGE_EXPECTED`, `SIGNATURE_EXPECTED` and `NULL_PREVOUT_EXPECTED`
   constants. Update the entries that commit to the branch ID from the Python
   computation, not from Rust output.
3. Run the commands above. Keep the `all` target: the generator's unit tests
   compare its output with its own `test-vectors/json` files.
4. Copy the three files here, change the three raw values named above to
   `0x42e1_3092`, and remove this section and the other places that describe
   the branch ID as a placeholder or as provisional, in this file and in
   `scripts/zip248_interop/README.md`.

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
The version group ID `0x6e755f38` is a provisional value used by the
repository's Nu8 fixtures, not an assignment made by that ZIP. The branch ID
`0xfffffffb` is the placeholder that the fixtures were generated with; see
[Branch ID status](#branch-id-status).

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
Nu8 provisional identifiers; zero lock/expiry heights; one transparent input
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

The adaptation substitutes the provisional identifiers, moves lock time from the
header into transparent effects iff inputs exist, and uses `ZTxIdHeadersH_v7`
and `ZTxIdTranspaH_v7`. All other payloads, deltas, authorization bytes, previous
outputs and signature positions are preserved. Frozen proofs/signatures are
not valid; these fixtures do not establish proof validity or network compatibility.
The separate live Rust and interpreter checks remain in `scripts/zip248_interop/`.
