# Downstream protocol acceptance

Run `scripts/check-protocol-additivity.sh` from a repository checkout. The script
stages this workspace with absolute dependency paths and copies the pinned ZIP 248
effect and digest fixtures. It resolves the copied seed lockfile for all features
of the staged workspace and fetches the locked dependencies before running the
probes with `--locked --offline`.

The subject's features select its representation. A separate sibling only adds
native implementations to the shared primitives dependency. Neither package uses
the primitives defaults for runtime acceptance.

| Subject | Sibling | Required runtime cases |
| --- | --- | ---: |
| neither | neither | 9 |
| neither | Sapling | 9 |
| neither | Orchard | 9 |
| neither | both | 9 |
| Sapling | neither | 11 |
| Sapling | Orchard | 11 |
| Orchard | neither | 12 |
| Orchard | Sapling | 12 |
| both | neither | 14 |

The runner checks each complete test-name inventory before execution and requires
96 passed executions with no ignored cases. Missing, unexpected, ignored, and
zero-execution results fail. `python3 scripts/fixtures/protocol-additivity/harness_test.py`
tests these runner checks with a fake Cargo command; these are harness tests, not
Rust acceptance executions.

Each row emits a fingerprint of a populated selection's canonical transaction,
transaction identifier, authorization commitment, and seven signature hashes.
The runner requires equality between a subject's baseline and its sibling-feature
rows. This tests cross-build feature invariance; the fingerprint is not an
independent golden-vector oracle. The separate empty-transaction digest assertions
use the existing pinned ZIP 248 vectors.

The acceptance module exercises parsing, checked representation conversion,
independent authorization mapping, projection, signing commitments, validation,
and selected-representation block I/O. Conversions compare complete canonical
slot data, including authorization, without supplying accounting or a UTXO
provider. Coinbase and retained-data cases additionally compare their exact
transaction state. Retained uninterpreted data need not be serializable as a
complete checked transaction.

The downstream transparent wrapper supplies canonical input and output effect
views. Accounting and legacy-signing fields are derived from those views; V7
signature-hash declarations are forwarded separately. Runtime acceptance compares
the wrapper's effects and derived fields with the built-in byte representation.

Shielded effect fields come from the shared seeded fixture. Authorization has
well-shaped placeholder proofs and signatures. These cases exercise canonical
native field checks, not proof or signature verification. Structural/local rules
and full native field validation are tested separately. Full field validation
must explicitly fail when a required native implementation is unavailable, even
when the selected representation retains its bytes.

Native shielded projection cases use nonzero anchors. They check V5 retention and
V6/V7 removal directly, and compare complete reconstructed canonical slot fields
plus optional anchor state before and after a second projection. Ironwood is
included only in formats that support it.
