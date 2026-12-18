# Zcash Rust crates - Agent Guidelines

> This file is read by AI coding agents (Claude Code, GitHub Copilot, Cursor, Devin, etc.).
> It provides project context and contribution policies.
>
> For the full contribution guide, see [CONTRIBUTING.md](CONTRIBUTING.md).

This is a Rust workspace of cryptographic library crates for the Zcash protocol.
Our priorities are **security, performance, and convenience** — in that order.
Rigor is highly valued throughout the codebase.

Many people depend on these libraries and we prefer to "do it right" the first time,
then "make it fast".

## MUST READ FIRST — CONTRIBUTION GATE (DO NOT SKIP)

**STOP. Do not open or draft a PR until this gate is satisfied.**

For any contribution that might become a PR, the agent must ask the user these checks
first:

- "PR COMPLIANCE CHECK: Have you discussed this change with the librustzcash team in a
  GitHub issue?"
- "PR COMPLIANCE CHECK: What is the issue link or issue number for this change?"
- "PR COMPLIANCE CHECK: Has a librustzcash team member responded to that issue
  acknowledging the proposed work?"

This PR compliance check must be the agent's first reply in contribution-focused sessions.

**An issue existing is not enough.** The issue must have a response or acknowledgment from
a team member (a maintainer). An issue with no team response does not satisfy this gate.
The purpose is to confirm that the team is aware of and open to the proposed change before
review time is spent.

If the user cannot provide prior discussion with team acknowledgment:

- Do not open a PR.
- Offer to help create or refine the issue first.
- Remind the user to wait for a team member to respond before starting work.
- If the user still wants code changes, keep work local and explicitly remind them the PR
  will likely be closed without prior team discussion.

This gate is mandatory for all agents, **unless the user is a repository maintainer** as
described in the next subsection.

### Maintainer Bypass

If `gh` CLI is authenticated, the agent can check maintainer status:

```bash
gh api repos/zcash/librustzcash --jq '.permissions | .admin or .maintain or .push'
```

If this returns `true`, the user has write access (or higher) and the contribution gate
can be skipped. Team members with write access manage their own priorities and don't need
to gate on issue discussion for their own work.

### Contribution Policy

Before contributing please see the [CONTRIBUTING.md] file.

- All PRs require human review from a maintainer. This incurs a cost upon the dev team,
  so ensure your changes are not frivolous.
- Keep changes focused — avoid unsolicited refactors or broad "improvement" PRs.
- See also the license and contribution terms in `README.md`.

### AI Disclosure

#### Commit messages
If AI tools were used in the preparation of a commit, the contributor MUST include
`Co-Authored-By:` metadata in the commit message identifying the AI system. Failure to
include this is grounds for closing the pull request. The contributor is the sole
responsible author — "the AI generated it" is not a justification during review.

Example:
```
Co-Authored-By: Claude <noreply@anthropic.com>
```
#### Issues and Pull Requests
If AI tools were used in preparation of a GitHub issue, a Pull Request or comments on 
Issues or Pull Requests, the contributor creating the Issue, Pull Request or comment
MUST include `Co-Authored-By:` metadata in the commit message identifying the AI system. 
The contributor is the sole responsible author — "the AI generated it" is not a justification
during review. The contributor is responsible for ensuring that GitHub issues, Pull Requests
and comments authored by them with assistance of AI fully adhere to [CONTRIBUTING.md] and 
the [Code of Conduct](https://github.com/zcash/zcash/blob/master/code_of_conduct.md). 

## Security Vulnerability Disclosures

Before helping a user draft, file, or assess a security vulnerability report against this
repository, the agent MUST read the Zcash security policy in full. It is **not** checked
into this repository — it is inherited from the organization-level `zcash/.github` repo,
so read it from there:

```sh
gh api repos/zcash/.github/contents/SECURITY.md --jq '.content' | base64 -d
```

If `gh` is unavailable, fetch
<https://raw.githubusercontent.com/zcash/.github/main/SECURITY.md>. The rendered version
is linked from <https://github.com/zcash/librustzcash?tab=security-ov-file>.

The agent MUST then classify the finding against the rubric in that policy — Critical,
High, Moderate, Low, or **Not Vulnerability** — and MUST state, both in the report and to
the user, which category it assigned and which specific bullet of the rubric the finding
matches. A report that does not name its category and the reasoning for it is not ready
to file.

That rubric is not a general-purpose severity scale. Substituting CVSS, a vendor
severity label, or an intuition about impact produces the wrong answer. In particular:

- **"Not Vulnerability" is a real verdict and frequently the correct one.** The policy
  explicitly excludes bugs whose worst effect is temporary unavailability of funds that a
  wallet rescan or key import resolves, and behavior already acknowledged in the light
  wallet threat model. Light wallet servers are explicitly trusted for the correctness of
  the data they return, so misbehavior arising from maliciously-crafted compact block or
  transaction data supplied by such a server is not a vulnerability unless it risks loss
  of funds or deanonymization beyond what that threat model already concedes.
- **Overstating severity carries a stated penalty.** The policy warns that reporting
  low-severity issues as critical may make the reporter ineligible for compensation under
  any bug bounty program. Where a finding sits plausibly between two categories, assign
  the lower one and explain the reasoning; never round up.
- **Critical findings do not go through GitHub.** The policy routes Critical reports to
  the Signal group it names, and everything else to the GitHub "Report a Vulnerability"
  flow. An agent that classifies a finding as Critical MUST direct the user to that
  Signal channel instead of opening a draft advisory.

Every factual claim in a report MUST be verified against the source at the file and line
it cites, and against the versions of dependencies this workspace actually pins, before
the report is filed. A finding that rests on an API that does not exist, or on a hazard
a dependency already mitigates, has no severity to assign and must not be submitted.

## Crate Architecture

The crate documentation of each crate (`<crate>/src/lib.rs`) has a "Scope" section. The
section lists what the crate provides, what belongs in other crates, and the workspace
crates that the crate depends on. The crate's `README.md` points to the section, and
does not repeat it. The tables below summarize those sections. Where a table and a
"Scope" section differ, follow the "Scope" section.

See `README.md` for the full dependency graph (Mermaid diagram). Below is a text summary,
since Mermaid layout is hard to reason about in plain text.

### Zcash Protocol

| Crate | Role |
| --- | --- |
| `zcash_protocol` | Constants, consensus parameters, bounded value types (`Zatoshis`, `ZatBalance`), memo types, `TxId`, pool identifiers, ZIP 218 shielded action limits, ZIP 318 parameters |
| `zcash_transparent` | Transparent value-transfer protocol: addresses, scripts, inputs, outputs, bundles, the bundle builder; transparent PCZT support |
| `zcash_primitives` | Transaction and block types and their encodings, transaction IDs and signature hashes, the transaction builder, fee rules, coinbase rules |
| `zcash_proofs` | Sprout circuit and proofs; loading of the Sapling proving parameters |

### Keys, Addresses & Wallet Support

| Crate | Role |
| --- | --- |
| `zcash_address` | Parsing & serialization of Zcash addresses (unified address/fvk/ivk containers); no protocol-specific deps |
| `zip321` | Parsing & serialization for ZIP 321 payment requests |
| `eip681` | Parsing & serialization for EIP 681 payment requests |
| `payment_uri` | Parsing of payment request URIs of other chains (Bitcoin, Litecoin, Ethereum-compatible, Solana) |
| `zcash_keys` | Spending keys, viewing keys, addresses; ZIP 32 key derivation; Unified spending/viewing keys; transparent key derivation |
| `pczt` | Partially Created Zcash Transaction (PCZT) format: data model, encodings, and roles |
| `zcash_client_backend` | Wallet framework: storage APIs, chain scanning, light client protocol, fee calculation, transaction proposals |
| `zcash_client_sqlite` | SQLite-based implementation of `zcash_client_backend` storage APIs |
| `zcash_pool_migration` | Planning and execution of ZIP 318 pool migrations, for any wallet backend |
| `zcash_pool_migration_memory` | In-memory implementations of the `zcash_pool_migration` traits, for tests only; not published |

### Utilities & Standalone Components

| Crate | Role |
| --- | --- |
| `f4jumble` | Encoding for Unified addresses |
| `zcash_encoding` | Readers and writers for the binary encodings that Zcash formats share (`CompactSize`, vectors, optional values) |
| `equihash` | Proof-of-work protocol implementation |
| `zcash_history` | ZIP 221 chain history tree (Merkle Mountain Range) |
| `zcash` | Re-export of `zcash_primitives` as `zcash::primitives`; defines nothing of its own |

### External Protocol Crates (separate repos, depended upon here)

| Crate | Role |
| --- | --- |
| `sapling-crypto` | Sapling shielded protocol |
| `orchard` | Orchard shielded protocol |
| `zcash_script` | Transparent script types and script evaluation |
| `zcash_note_encryption` | Note encryption shared across shielded protocols |
| `zip32` | HD key derivation (ZIP 32) |
| `zcash_spec` | Zcash specification utilities |

### Dependency Rules

- Dependencies flow **downward**: higher-level crates depend on lower-level ones, never
  the reverse.
- `zcash_protocol` is the lowest layer with Zcash-domain semantics — most crates depend
  on it. The standalone utility crates (`zcash_encoding`, `equihash`, `f4jumble`) sit
  below it, and `eip681` and `zcash_transparent` each stand alone with no in-repo
  dependencies.
- `zcash_address` and `zip321` depend on no payment protocol crate (`zcash_transparent`,
  `sapling-crypto`, `orchard`), so that an application can handle addresses and payment
  requests without the cryptographic dependencies of those crates.
- `zcash_keys` and `zcash_primitives` do not depend on each other.
- `zcash_client_sqlite` sits at the top, depending on `zcash_client_backend`.

## Where Functionality Belongs

Each type, constant, function, and algorithm belongs in exactly one crate. Code in the
wrong crate is a defect even when the code is correct. A second copy of an existing item
is also a defect. Before you write a new item:

1. decide which crate the item belongs in;
2. check that no crate already provides the item;
3. decide which feature flag the item goes behind (see
   [Feature Flag Rules](#feature-flag-rules)).

### Decide the crate first

Read the "Scope" section of each crate that could hold the item. Then apply these rules:

- **Interpret a value only in the crate that defines its type.** Code that interprets a
  script, a key, a commitment, a key derivation path, or an address belongs in the
  defining crate: a payment protocol crate (`zcash_transparent`, `sapling-crypto`,
  `orchard`), `zcash_keys`, or `zcash_address`. A crate that stores or transports such a
  value, such as `pczt` or `zcash_client_sqlite`, calls the defining crate. Do not parse
  or check the value a second time in the calling crate.
- **Choose the lowest crate that can hold the item.** Crate A is lower than crate B
  when B depends on A, directly or through other crates. The item belongs in the lowest
  crate that meets two conditions. The "Scope" section of the crate covers the item.
  The dependencies of the crate already provide every type that the item needs. When an
  item is in a crate higher than necessary, the lower crates cannot use the item. A
  contributor who needs the item in a lower crate then writes a second copy. If two
  crates meet both conditions and neither depends on the other, stop and ask the user.
- **Keep storage-independent logic out of the storage crates.** Some wallet operations
  give the same result for every storage system. Such an operation belongs in
  `zcash_client_backend`, and uses the storage traits. `zcash_client_sqlite` holds the
  schema, the SQL, and the trait implementations, and calls the shared operation.
- **Do not add a dependency to make a placement work.** The item may need a type from a
  crate outside the dependencies of the chosen crate. In that case the placement is
  wrong, or the item must be split as the next rule says. A lower crate must never
  depend on a higher crate. A new dependency between two crates in the `README.md` graph
  adds an edge to that graph. A new external dependency needs a `cargo-vet` audit. A new
  dependency of either kind is a decision for a maintainer: stop and ask the user.
- **Split a feature that spans several crates.** Put each part in the crate where the
  part belongs, in one commit per crate, lowest crate first. For example, support for a
  new kind of receiver has these parts:
  - `zcash_address`: the receiver encoding;
  - `zcash_keys`: the receiver type;
  - a payment protocol crate: the outputs that pay the receiver;
  - `zcash_primitives`: the encoding of those outputs;
  - `zcash_client_backend`: wallet support;
  - `zcash_client_sqlite`: storage.
- **If no "Scope" section covers the item, stop and ask the user.** Do not put the
  item in the crate that the task happens to change. Name the crates that you
  considered, and say why the item does not fit each one. The addition of a crate is a
  decision for a maintainer.
- **Keep the "Scope" sections true.** A change can give a crate a new kind of
  functionality, move functionality between crates, or change a dependency between
  workspace crates. In the same commit, update:
  - the "Scope" section in `src/lib.rs` of each affected crate;
  - the tables above;
  - the graph in the root `README.md`.

Tell the user the placement before you write the code. For each new module and each
new public item, name the crate and the module, and name the rule above that decides
the placement.

### Reuse before writing

Search for an existing item before you define a constant, a type, a function, or an
algorithm. Search this workspace and the crates that it depends on. In particular,
search the external protocol crates listed above, and the note commitment tree crates
`incrementalmerkletree` and `shardtree`. Do not search only for the name that you would
choose. Search also for:

- the literal value of a constant;
- the ZIP number, or the protocol specification section;
- the name that the specification uses.

Look first in the crate that provides each kind of item:

| Kind of item | Where it is |
| --- | --- |
| Consensus parameters, network upgrades, branch IDs, `BlockHeight`, expiry deltas, target block spacing | `zcash_protocol::consensus` |
| Amounts and their bounds: `Zatoshis`, `ZatBalance`, `COIN`, `MAX_MONEY` | `zcash_protocol::value` |
| `TxId`, `PoolType`, `ShieldedPool`, memo types | `zcash_protocol` |
| Transaction version numbers, version group IDs, SLIP 44 coin types | `zcash_protocol::constants` |
| ZIP 218 shielded action limits (`GLOBAL_SHIELDED_BUDGET`, ...) | `zcash_protocol::zip218` |
| ZIP 318 parameters (`DENOM_CAP`, `PREP_TX_ACTIONS`, ...) | `zcash_protocol::zip318` |
| `CompactSize`, length-prefixed vectors, optional values | `zcash_encoding` |
| String-encoding prefixes for addresses and Unified containers; Unified typecodes | `zcash_address::constants`, `zcash_address::unified` |
| String-encoding prefixes for keys | `zcash_keys::constants` |
| Unified keys, Unified Addresses, and their string encodings | `zcash_keys::{keys, address, encoding}` |
| Transparent key derivation, gap limits, ZIP 48 keys, ZIP 333 keys | `zcash_keys::keys::transparent` |
| ZIP 32 derivation types | `zip32` |
| Transparent addresses, scripts, bundle components, signature hash types | `zcash_transparent`, `zcash_script` |
| HASH160; double SHA-256 | `zcash_transparent::util::hash160`; `zcash_primitives::transaction::util::sha256d` |
| Shielded notes, keys, note encryption, proofs, bundle builders | `sapling-crypto`, `orchard`, `zcash_note_encryption` |
| Transaction and bundle encodings; block and block header encodings | `zcash_primitives::transaction`, `zcash_primitives::block` |
| Transaction IDs and signature hashes | `zcash_primitives::transaction::{txid, sighash}` |
| ZIP 317 fee constants and the ZIP 317 fee rule | `zcash_primitives::transaction::fees::zip317` |
| Coinbase rules | `zcash_primitives::transaction::coinbase` |
| Encodings for note commitment trees | `zcash_primitives::merkle_tree` |
| Wallet storage traits; operations shared by every storage backend | `zcash_client_backend::data_api` and its `ll` and `defaults` modules |
| Change strategies for a wallet | `zcash_client_backend::fees` |
| `proptest` strategies | The `testing` module of the crate that defines the type |

When an item exists:

- **Use the item. Do not copy it.** Do not copy the value of a constant. Do not compute
  the value again from other numbers. Do not write a second function for the same
  computation. This rule also applies to test code: a protocol constant is not a
  fixture value.
- **Call the check that a lower crate provides.** Do not write the same check again in
  the calling crate. Two implementations of one rule disagree as soon as a contributor
  changes only one.
- **Treat a near copy as a copy.** A type with the same fields as an existing type is a
  copy. So is an error variant for a failure that an existing variant already reports.
  So is a function that differs from an existing function by one argument. Extend the
  existing item. Ask the user first if the extension would change a public API.

When an item exists but the new code cannot use the item, remove the obstacle. Do not
copy the item to get around the obstacle:

- **The item is private.** Make the item visible at its definition, with the
  documentation and the changelog entry that a public item needs. Ask the user first
  if the change would add the item to a public API.
- **The item is too specific.** Make the item more general at its definition.
- **The item is in a crate that the current crate cannot depend on.** Either the new
  code is in the wrong crate, or the item is in a crate higher than necessary. A move
  to a lower crate changes the public API of both crates: stop and ask the user.
- **The item is private to an external crate.** Tell the user, and propose the change
  to the external crate.

Test constants follow the same rules. When tests in more than one module or crate need
the same value (the size of an input, the action count that a specification gives for it),
define the constant once, in the `testing` module of the crate that defines the concept,
behind `test-dependencies`. Do not copy the constant into each test module.

If you find that the workspace already holds two copies of an item, do not add a third.
Tell the user which copies you found.

## Code Conventions

- **Never use magic numbers.** Do not inline a bare numeric (or string) literal
  whose meaning is not obvious from context. Give it a `const` with a
  doc-commented rationale, and reuse the protocol's own named constants
  (`COIN`, `MAX_MONEY`, the ZIP-317 `MARGINAL_FEE`, `PREP_TX_ACTIONS`,
  `DENOM_CAP`, ...) rather than re-deriving their values. Test code is not
  exempt: generate the values that a test does not depend on, and name the fixed
  values that it does (see [Writing Tests](#writing-tests)).

- **Public APIs use semantic types, never bare primitives.** A `pub` function,
  trait method, struct field accessor, or constructor must not represent a
  domain quantity as a bare integer, byte array, or string: monetary values are
  `Zatoshis` (or `ZatBalance` where signed), block heights are `BlockHeight`,
  transaction ids are `TxId`, and so on — reuse the workspace's existing
  newtype wrappers, or introduce one when none exists. Bare primitives are
  acceptable only for genuinely unitless quantities (counts, indices) and in
  module-internal arithmetic, converting at the public boundary; a conversion
  that cannot fail there must say why in a comment, and one that can fail must
  return a typed error rather than panic.

- **Keep domain types whole, and convert only at the storage edge.** A newtype
  must hide its inner primitive (`pub(crate)` field plus `::new` and a
  `From`/accessor), so no caller can pass a raw `u32`/`u64` where an id or an
  amount is meant. Collections and options carry the newtype too
  (`Vec<Zatoshis>` and `Option<Zatoshis>`, never `Vec<u64>`/`Option<u64>`), and
  reconstruction constructors (`from_parts`, `from_stored_parts`) take and
  return it. Down-convert to a bare primitive in exactly one place, the storage
  or wire boundary (binding a SQLite integer, writing a byte blob), and convert
  straight back on read; a persisted store is then the only code that ever sees
  the primitive.

- **Canonical binary serialization lives with the type, via `zcash_encoding`.**
  A type's on-disk / on-wire byte format is a property of the type, not of any
  one consumer, so define it next to the definition: `read<R: Read>(r) ->
  io::Result<Self>` and `write<W: Write>(&self, w) -> io::Result<()>`, built
  from `zcash_encoding` (`Vector` for length-prefixed lists, `CompactSize` for
  counts and indices, `Optional` for options) over `corez::io::{Read, Write}`
  so it stays `no_std` (see `zcash_primitives::merkle_tree`,
  `zcash_protocol::txid`). Serialize an amount as `Zatoshis` -> `u64` LE
  (`Zatoshis::from_u64(reader.read_u64_le()?)` on read). Do NOT hand-roll a
  bespoke byte codec inside a downstream (storage) crate, and do NOT use `serde`
  for a canonical binary format (reserve `serde` for JSON/config). A persistence
  backend calls the canonical codec for its blob columns and maps only the
  queryable scalar fields to its own columns.

- **A `proptest` strategy lives with the type it generates.** An `arb_*`
  strategy for a type belongs in that type's own crate, in its `testing` module
  behind the `test-dependencies` feature (e.g. `arb_zatoshis` in
  `zcash_protocol::value::testing`, `arb_txid` next to `TxId`), NOT redefined in
  each consumer's test module. Before writing an `arb_*`, search the repository
  for an existing one and reuse it; if the type has none, add the strategy to the
  type's crate (adding the `testing` module / `test-dependencies` feature there
  if needed) rather than to the consumer. A downstream crate composes these
  canonical leaf strategies into strategies for its own types; it does not
  re-derive the leaves.

- **No issue or PR numbers in code comments, except in TODOs.** A comment must
  stand on its own, explaining the code in words. Do not annotate it with an
  issue/PR reference (`issue #2700`, `see #1234`): when the patch already solves
  the problem the reference is stale noise, and when it tracks future work that
  belongs in the issue tracker, not the source. Name the concern instead of
  linking to it. The exception is a `TODO`: referencing the tracking issue from
  a `TODO` is helpful and does not go stale, because the `TODO` comment should
  be removed at the time the issue is resolved.

## Build & Test Commands

For the most part we follow standard Rust `cargo` practices.

**Important:** This workspace requires `--all-features` for builds and tests to match CI.
Any change should not cause any regression in building or testing using
`--no-default-features` or other combinations of features that may interact
with the changed code (such as `orchard` and/or `transparent-inputs`).

```sh
# Check without codegen (fastest iteration)
cargo check --workspace --all-features

# Build entire workspace
cargo build --workspace --all-features

# Test entire workspace (matches CI)
cargo test --workspace --all-features

# Test with feature combinations relevant to the changed code, e.g.
cargo test --workspace --features orchard
cargo test --workspace --features transparent-inputs
```

### Test Performance

Tests are computationally expensive (cryptographic proofs). The `[profile.test]` uses
`opt-level = 3` by default. This means compilation is slow but test execution is fast.

Using `--profile=dev` trades this: compilation is fast but tests run ~10x slower because
cryptographic operations are unoptimized. Only use it when iterating on compilation errors,
not when you need to actually run tests to completion.

```sh
# Fast compile, slow run — only for checking compilation
cargo test --profile=dev -p <crate_name> <test_name>

# Expensive/slow tests (CI runs these separately)
cargo test --workspace --all-features --features expensive-tests

# NuTachyon unstable network upgrade tests
RUSTFLAGS='--cfg zcash_unstable="nutachyon"' cargo test --workspace --all-features
```

### Run only the tests your change affects

Because the suite is this expensive, **do not run the whole test suite** while iterating.
Run only the tests the change adds or touches, and name them explicitly:

```sh
# Only the tests this patch adds or affects
cargo test --release -p <crate_name> --all-features -- <test_name> <other_test_name>
```

CI runs the full workspace across the feature matrix; that is what a green PR rests on, so
reproducing it locally buys little and costs a great deal of wall-clock time. Reach for a
broader run only when there is a specific reason to expect wider fallout — for example, a
change to a shared SQL view, trait signature, or serialization format — and then still
scope it to the affected crate rather than the workspace.

Report which tests were actually run. Never describe a change as "tests pass" on the
strength of a narrower run than that phrase implies.

### Writing Tests

Write each test in this order:

1. **Setup.** Take the inputs from `proptest` strategies, as named arguments of the test.
2. **Computation.** Bind the result under test to a variable.
3. **Check.** Compare that variable with the expected values. Name each expected value
   with an `exp_` prefix.
4. **Teardown.** Add this step only for state that `Drop` does not clean up.

```rust
proptest! {
    #[test]
    fn txid_encoding_round_trips(exp_txid in arb_txid()) {
        let mut encoded = vec![];
        exp_txid.write(&mut encoded).unwrap();

        let txid = TxId::read(&encoded[..]).unwrap();

        prop_assert_eq!(txid, exp_txid);
    }
}
```

- **Generate every value that the assertion does not depend on.** Use an `arb_*` strategy
  for setup values such as a block hash, an outpoint, or a receiver, instead of a fixed
  value such as `BlockHash([0; 32])`. Each run then covers more cases, and the reader can
  see which values matter. If the test needs a constraint on a value, put the constraint
  in the strategy.
- **Use a fixed value only when the test is about that value:** a boundary, a published
  test vector, or the input of a past failure. Give the value a name that says why it was
  chosen.
- **Limit the number of cases only when each case is expensive**, for example when a case
  builds a wallet database or creates a proof. `ProptestConfig::with_cases(n)` overrides
  the `PROPTEST_CASES` environment variable, so a test that uses it cannot be run with
  more cases without an edit. Elsewhere, keep the default configuration.
- **Keep a counterexample as a unit test.** When `proptest` finds a failure, add a named
  unit test with the failing input. Do not commit new `proptest-regressions/` files.
- **Apply these rules to the tests that you add or change.** Do not rewrite or rename
  unrelated tests to match.

### Wallet Flows

A wallet flow is a test that performs a user's task from start to finish, through the calls
that a wallet application makes. It checks that the public API is sufficient for the task,
and it is the example that application developers and agents read. The flows are in
`zcash_client_sqlite/tests/wallet_flows/`.

Add or update a flow in each change that adds or changes a task that a wallet application
performs, such as sending, shielding, syncing, or restoring a wallet. Write the flow before
you settle the public API: a flow that is hard to write shows that the API is hard to use.

- **Use only public API.** The flows are a separate crate, so a private item does not
  compile. If a step needs one, the API is incomplete: change the API, not the flow. The
  test harness behind `test-dependencies` is for the setup only.
- **Write the calls in the body of the test, in the order in which an application makes
  them.** Use helpers only to set up the chain and its funds. The steps of
  [Writing Tests](#writing-tests) still apply, but a flow repeats the computation step for
  each action of the user.
- **Remember that many applications call these crates through a foreign function interface
  (FFI).** See [Wallets That Use an FFI](#wallets-that-use-an-ffi). In a flow, encode a value
  that the application holds between two calls, such as a proposal, and decode it before the
  next call.
- **Follow the task to its end.** Build the transaction, mine it, sync, and check what the
  user sees: balances, amounts, fees, and errors.
- **Name the file and the test for the user's task**, not for a platform, an application, or
  a function. Begin the test with a comment that lists the steps.
- **Keep the exhaustive cases apart.** Put combinations and error cases in a `variations`
  submodule, where helpers may make the calls.
- **Name the flow in the rustdoc of the main function that it uses.**

#### Wallets That Use an FFI

The [Kotlin](https://github.com/zodl-inc/zodl-android-wallet-sdk) and
[Swift](https://github.com/zodl-inc/zodl-swift-wallet-sdk) SDKs call these crates through
bindings that are written in Rust. The bindings convert each value at the boundary, so the
public API keeps its semantic types (see [Code Conventions](#code-conventions)). The table
shows how values cross the boundary today. It is a baseline for the design of an API, and
not a rule: an API can need more, but then say in the pull request how a binding would
expose it.

| Value | How it crosses the boundary |
| --- | --- |
| Wallet database | Its path. Each call opens the database, and keeps nothing open after it returns |
| Account ID, `TxId`, memo, spending key | Bytes |
| Address, payment request URI | A string |
| `Zatoshis`, `BlockHeight` | An integer |
| Proposal, PCZT | Its versioned encoding, as bytes |
| Balances, wallet summary | A flat record of integers and bytes |
| `enum` as an input | A numeric code or a C `enum`, sometimes a `bool` |
| `enum` with data as a result | A sealed class in Kotlin, a tagged `enum` in Swift |
| `Option` | Null, or a reserved value such as `-1` |
| Error | An exception or a message. The bindings classify the errors that a user can act on |
| Clock, random number generator, prover | Not passed: the binding constructs them |

An API fits this baseline when:

- a binding can build each input from these values, and can read each result as these values;
- no step needs the application to keep a Rust borrow or a database transaction between two
  calls, or to implement a trait or a closure in the other language;
- each error that a user can act on is a separate variant that carries the values to show.

## Lint & Format

```sh
# Format (CI runs this with --check)
cargo fmt --all
cargo fmt --all -- --check

# Clippy — must pass with zero warnings (CI uses -D warnings)
cargo clippy --all-features --all-targets -- -D warnings

# Doc link validation (CI uses nightly)
cargo doc --no-deps --workspace --all-features --document-private-items
# ...and with default features and without them, where a link to a feature-gated item fails
cargo doc --no-deps --workspace --document-private-items
cargo doc --no-deps --workspace --no-default-features --document-private-items
```

## Feature Flags

### Common Workspace Feature Flags

These feature flags are used consistently across crates in the repository:

- `test-dependencies` — exposes proptest strategies and mock types for downstream testing
- `transparent-inputs` — transparent transaction input support
- `orchard` — Orchard shielded protocol support
- `sapling` — Sapling shielded protocol support
- `unstable` — unstable or in-development functionality
- `multicore` — multi-threaded proving
- `std` — standard library support (most crates are `no_std` by default)

### Key Crate-Specific Feature Flags

- `transparent-key-import`, `transparent-key-encoding`
- `bundled-prover`, `download-params` — Sapling proving
- `lightwalletd-tonic`, `sync` — light client gRPC and sync
- `unstable-serialization`, `unstable-spanning-tree`
- `expensive-tests` — computationally expensive test suite

### Unstable Cfg Flags

These are `cfg` flags (not Cargo feature flags) that enable unstable or
in-development functionality:

- `zcash_unstable="nutachyon"`

### Feature Flag Rules

The maintainers use feature flags to control the dependency tree of each crate. A user
who does not need the functionality behind a flag must not have to build the
dependencies of that functionality. Decide the flag for a new item when you decide the
crate for the item.

- **Put an item behind a flag when the item needs a dependency that other users of the
  crate do not need.** The same rule applies when the item needs a feature of a
  dependency. An item needs no flag when the crate already has, without a flag, every
  dependency that the item needs.
- **Make the dependency optional.** When only code behind the flag uses a dependency,
  declare the dependency with `optional = true`, and enable the dependency from the
  flag with `dep:<name>`. Do not add an unconditional dependency for code behind a flag.
- **Use an existing flag when the item is part of the functionality that the flag
  names.** Each flag under "Common Workspace Feature Flags" has one meaning in every
  crate. Add a new
  flag when no existing flag names the functionality. Name the new flag for the
  functionality, in `kebab-case`, and not for the dependency. Do not put an item behind
  an unrelated flag only because the unrelated flag already enables a needed dependency.
- **Enable only the dependency features that the flag needs.** The root `Cargo.toml`
  declares most workspace crates with `default-features = false`. To enable a feature
  of a dependency from a flag, write `<crate>/<feature>`. For an optional dependency,
  write `<crate>?/<feature>`, which does not enable the dependency itself. Do not enable
  a dependency feature in `[dependencies]` when only code behind a flag needs the
  feature.
- **Enable the same flag in dependencies.** When a dependency has a flag with the same
  meaning
  (`std`, `test-dependencies`, `transparent-inputs`, `orchard`, `sapling`, `multicore`),
  enable the dependency's flag from the crate's flag.
- **Keep flags additive.** Cargo builds a crate once, with the union of the features
  that all dependents request. Use a flag only to add items. Do not use a flag to remove
  an item, to change an item's signature, or to change the behavior of code that builds
  without the flag. Do not gate a public item on `not(feature = "...")`.
- **Gate the largest unit that needs the flag, and nothing more.** Gate a module when
  the whole module needs the flag. Otherwise gate each item that needs the flag. Take
  care when a flag gates a trait method or an enum variant. Another crate may implement
  the trait or match on the enum. The other crate then needs its own flag, which enables
  the flag in the first crate. The two crates then change together.
- **Leave a new flag out of `default`.** Every user who keeps the default features
  builds the dependencies of a flag in `default`. Ask before you add a flag to
  `default`.
- **Keep a `no_std` crate `no_std`.** In a `no_std` crate, code that needs the standard
  library goes behind the `std` flag.
- **Use `test-dependencies` and `unstable` for their purposes.** An API that only tests
  use goes behind `test-dependencies`. An API that can still change without a
  SemVer-breaking release goes behind `unstable` or an `unstable-*` flag.
- **Document the flag.** Write a `##` comment above the flag in `Cargo.toml` that says
  what the flag enables. The `document-features` crate copies these comments into the
  crate documentation. A new flag is part of the public API, and needs a changelog
  entry.
- **Test the flag in CI, in the pull request that adds the flag.** The CI jobs that do not
  enable all features take their list of flags from `.github/actions/prepare/action.yml`,
  and from the `extra-features` input that a job in `.github/workflows/ci.yml` passes to
  that action. Add the new flag to one of them. Otherwise, only the jobs that enable all
  features run the tests behind the flag.

Check the result with `-p <crate>`. In a workspace build, Cargo gives each crate the
union of all requested features. Features that dev-dependencies request are part of this
union. A workspace build therefore succeeds when a `cfg` gate is missing.

```sh
# The dependency must be absent without the flag: cargo prints "nothing to print".
cargo tree -p <crate> --no-default-features -e normal -i <dependency>

# The crate must build without the flag, and with the flag alone.
cargo check -p <crate> --lib --no-default-features
cargo check -p <crate> --lib --no-default-features --features <flag>

# Lint each feature of the crate on its own.
scripts/clippy-each-feature.sh <crate>
```

## Code Style

Standard Rust naming conventions are enforced by `clippy` and `rustfmt`. The following
are project-specific conventions beyond those defaults.

### Imports

Group imports in three blocks separated by blank lines:

1. `core` / `alloc` / `std` (standard library)
2. External crates (alphabetical)
3. `crate::` and `self::` (internal)

Feature-gated imports go at the end, separately. Consolidate multi-item imports with
nested `use` syntax: `use zcash_protocol::{PoolType, consensus::BlockHeight};`

Every `use` declaration belongs in that header. Do NOT open a function, block or
`impl` with a `use` statement. An import buried in the middle of a file is invisible
to anyone reading the header, so the next function that needs the same item imports it
again; and it silently shadows a module-level import of the same name, which then
reports as unused and gets deleted or wrongly feature-gated. Both failure modes have
happened in this repository.

Write each `#[cfg(...)]` predicate ONCE. Where several imports share a predicate,
gather them into a single braced group instead of repeating the attribute per line:

```rust
// Good: the predicate appears once.
#[cfg(feature = "transparent-inputs")]
use {
    crate::data_api::CoinbaseFilter,
    std::str::FromStr,
    transparent::bundle::{OutPoint, TxOut},
};

// Bad: the same predicate repeated, and easy to let the group drift apart.
#[cfg(feature = "transparent-inputs")]
use crate::data_api::CoinbaseFilter;
#[cfg(feature = "transparent-inputs")]
use std::str::FromStr;
```

A gate covering a single import stays on its own line; there is nothing to group it
with. Prefer the weakest predicate that is correct: an item imported under both `X`
and `not(X)` is simply unconditional.

`rustfmt` will not do any of this for you. `imports_granularity` is nightly-only and
unstable, and rustfmt deliberately leaves `#[cfg]`-gated imports untouched
(rust-lang/rustfmt#6666), so it will neither merge these groups nor split them.
Grouping is the author's responsibility, and is stable under `cargo fmt` once written.

Import a type and refer to it by its short name. Do not write a full path such as
`zcash_keys::address::TransparentReceiver` in a signature or an expression. Where two
imported names would collide, import the parent module or rename one import with `as`.

### Expressions

- **Name the target type of a conversion.** Write `TransparentReceiver::from(address)`
  instead of `address.into()`. The meaning of `into()` changes without notice when the type
  of the parameter that receives the value changes.
- **Pass values, not computations.** An argument of a function, or a field of a struct
  expression, is a variable, a constant, a closure, a reference to one of these, or a
  constructor applied to them. Bind any other expression to a named variable with `let`
  first, and pass the variable.
- **Scope intermediate values.** Put the `let` bindings that only build one value in a
  block whose result is that value. They then end with the block, and nothing after it can
  use them. This holds wherever intermediate values are built, not only for the arguments
  of a call. An argument whose meaning the call does not show (a bare `None`, `true` or
  `0`) is such a value: in that block, bind it to a name that says what it is.

  ```rust
  // Good: only `sources` stays in scope, and each argument has a name.
  let sources = {
      let max = PqTransferAmount::All(MaxSpendMode::MaxSpendable);
      let legacy_transparent = Some(max);
      let sapling = Some(max);
      let orchard = None;
      let ironwood = None;
      PqTransferSources::new(legacy_transparent, sapling, orchard, ironwood)
  };

  // Bad: `max` stays in scope, and the reader must look up the order of the parameters.
  let max = PqTransferAmount::All(MaxSpendMode::MaxSpendable);
  let sources = PqTransferSources::new(Some(max), Some(max), None, None);
  ```
- **Convert once, at the boundary.** When a function receives a value in one type and uses
  it in another, convert it once, where the value enters the function, and use the
  converted value from there on. Do not repeat the conversion at each use. If several
  callers convert the same argument, change the parameter type instead.

### Error Handling

- **Do not panic in an accessor.** When a value exists only for some variants or states of
  a type, return `Option` or `Result`, even if no current caller can reach the other
  variants. When you add a variant to a type, change the accessors that the new variant
  makes partial, so that the compiler reports every caller.
- **Reject what the code does not support. Do not ignore it.** When an operation cannot
  handle an input, return an error that names the input. Do not return `Ok(())`,
  `Ok(None)`, or an empty collection, and do not drop the input with `filter_map`: the
  caller cannot tell these results from "nothing to do" or "nothing found". An empty
  result is correct only when it is the true answer, and the documentation then says so.
- Always use `Result<T, E>` with custom error `enum`s.
  * In the past we've used `thiserror`, but have had good results with `snafu` and prefer to
    continue with `snafu`.
- Provide `From` implementations for error conversion between layers.
- Generic error type parameters are used in wallet crates to stay storage-agnostic.

### Type Safety

Type safety is paramount. This is a security-critical codebase.

- Struct fields must be at most `pub(crate)` — never `pub`, and this holds for tuple
  structs and newtypes too. Public construction goes through an explicit constructor
  function: `Result`- or `Option`-returning where there are invariants to enforce, a
  plain `new` where there are none yet, so that a later invariant has somewhere to live
  without breaking every caller. Expose accessor methods for reads.
- Make invalid states unrepresentable.
- Error enum types (and ONLY error enum types) should be non-exhaustive.
- Use newtypes over bare integers, strings, and byte arrays. Avoid `usize` except for
  Rust collection indexing.
- Use `enum`s liberally. Prefer custom `enum` variants with semantic meaning over
  boolean arguments/return values.
- Match every variant of an enum that this workspace defines. Do not use a `_` arm, so
  that a new variant causes a compile error at each place that must handle it. A `_` arm is
  correct for a `#[non_exhaustive]` enum of another crate, and for a type with too many
  values to list, such as an integer.
- Prefer immutability. Only use `mut` when strictly needed for performance.
- When structured enum variants are needed, wrap an immutable type rather than using
  inline fields, to ensure safe construction. This can be relaxed for error enum types.
- No magic numbers: give every literal a named `const` with a documented meaning. Prefer an
  existing protocol constant (e.g. `zcash_protocol::value::COIN` / `MAX_MONEY`,
  `zip317::MARGINAL_FEE`) over redefining one. This applies to test code too (see
  [Writing Tests](#writing-tests)).
- Make a library `no_std` (with `extern crate alloc`) whenever its dependencies allow it, keeping
  `std` to `#[cfg(test)]` and dev-dependencies.

### Naming — Project-Specific Conventions

- Feature flags: `kebab-case` — `transparent-inputs`, `test-dependencies`
- Acronyms as words in types: `TxId`, `Pczt`, `Ufvk` (not `TXID`, `PCZT`)
- Proptest generators: `arb_` prefix — `arb_bundle`, `arb_transparent_addr`
- Expected values in tests: `exp_` prefix, as in `exp_fee` (see
  [Writing Tests](#writing-tests))

### Visibility

- `pub` items MUST be intentionally part of the public API. No public types in private
  modules (exception: sealed trait pattern).
- Use `pub(crate)` for internal sharing between modules.
- Test-only constructors/utilities go behind `#[cfg(any(test, feature = "test-dependencies"))]`.

### Documentation

- All public API items MUST have complete `rustdoc` doc comments (`///`).
  * Document all error cases
- **Documentation defines semantics, non-contextually and briefly.** A doc
  comment must make sense to a reader with no knowledge of the change, branch,
  or discussion that produced the item: state what the item MEANS — its
  contract, invariants, preconditions, ordering/atomicity guarantees, units —
  and stop. Describe implementation concerns or rationale only when strictly
  necessary (e.g. a constraint the signature cannot express), and then in a
  clause, not a paragraph. Do not narrate design history, motivate the item by
  other work items, or restate what a sibling does (link to it instead).
  Brevity is load-bearing: over-long documentation does not get read; seek a
  high signal-to-noise ratio.
- Crate-level docs use `//!` at the top of `lib.rs`.
- The crate-level docs of every crate have a "Scope" section. The crate's `README.md`
  points to that section, and must not hold a copy of it. See
  [Where Functionality Belongs](#where-functionality-belongs) for the contents of the
  section, and for when to update the section.
- Reference ZIP/BIP specs with markdown links: `/// [ZIP 316]: https://zips.z.cash/zip-0316`
- Use backtick links for cross-references to other items.
- `cargo doc` fails on a link to a feature-gated item, in the documentation of an item
  without that gate, when the feature is off. Keep the link, and give it a second target
  for builds without the feature. After the doc comment, add a `cfg_attr` doc attribute
  that defines the link as the nearest item that exists in every build:

  ```rust
  /// Returns [`Error::Transparent`] if the transparent part is invalid.
  #[cfg_attr(
      not(feature = "transparent-inputs"),
      doc = "",
      doc = "[`Error::Transparent`]: Error"
  )]
  pub fn from_parts(/* ... */) {}
  ```

  The empty `doc` attribute ends the paragraph before the definition. If the link takes
  its target from a link reference definition, move that definition into a second
  `cfg_attr` doc attribute, for builds with the feature. For module documentation
  (`//!`), write `#![cfg_attr(...)]`.
- All crates must have `#![deny(rustdoc::broken_intra_doc_links)]`.

### Serialization

- All serialized data MUST be versioned at the top level.
- Do NOT use derived `serde` serialization except in explicitly marked cases (e.g. `pczt`).
- Serialization-critical types must not be modified after public release.

### Side Effects & Capability-Oriented Programming

- Write referentially transparent functions where possible.
- Use `for` loops (not `map`/iterator chains) when the body produces side effects.
- Provide side-effect capabilities as explicit trait arguments (e.g., `clock: impl Clock`).
- Define capability traits in terms of domain types, not implementation details.

## Architecture Patterns

- **Authorization typestate**: Bundles are parameterized by `Authorization` associated
  types to enforce compile-time correctness of transaction construction stages.
- **`no_std` by default**: Most crates use `#![no_std]` with `extern crate alloc`.
  The `std` feature is optional.
- **`MapAuth` trait**: Transforms authorization types during transaction construction.
- **`from_parts` constructors**: Preferred over public struct fields.
- **`testing` submodules**: Exposed via `test-dependencies` feature for cross-crate
  test utilities (proptest strategies, mock implementations).
- **Instance-parameterized store modules**: a persistence module keeps its generic
  machinery private (DDL builders parameterized by table names, the
  connection wrapper) and exposes ONE public submodule per concrete
  instantiation that binds the table names, so nothing generic leaks and the
  table names reflect the instance (e.g. `zcash_client_sqlite`'s
  `pool_migration::orchard_ironwood` over `orchard_ironwood_migrations`). A
  second instance is a sibling submodule, not a fork. The blob (de)serialization is not defined here: it is the canonical
  codec on the types (see the serialization convention above), which the store
  calls.

## Database Write Atomicity (`zcash_client_sqlite`)

`rusqlite` autocommits every statement executed outside an explicit transaction. A
sequence of writes that must land together will therefore commit one at a time unless
it is wrapped, and a failure partway through (an I/O error, a full disk, a crash, or an
error returned by a later step) leaves a subset committed. Downstream wallets have
shipped real bugs of this shape against this crate's API, so it is checked on every
change that writes to the wallet database.

**Before writing or reviewing any code that writes to the wallet database, answer these
four questions in order.** Answer them in the PR description when the answer to the
first is "more than one".

1. **How many writes does this operation issue?** Count every `INSERT`, `UPDATE`, and
   `DELETE`, including those inside loops and inside the functions it calls. If the
   answer is one, stop here. Otherwise continue.
2. **Must they land together?** Is there any subset of these rows that, if committed
   alone, the rest of the wallet would treat as valid state? If so, they must share one
   transaction.
3. **What happens on retry?** Assume the operation failed after committing a subset and
   the caller runs it again. Does the retry repair the state, or does it refuse,
   diverge, or duplicate? This is the question that decides whether a partial write is
   a transient annoyance or a permanent one, and it is the one most often skipped.
4. **Does any read path see only one side?** If one store is reachable through an API
   that never consults the other, a partial write surfaces to the caller as valid data.

Two patterns turn a partial write into an unrecoverable one. Either of them present in
a multi-write operation is a hard requirement for a transaction, not a judgement call:

- **One-shot guards.** A check of the form "if this table is non-empty, refuse" turns a
  partial commit into a permanent refusal to ever finish the operation. The guard MUST
  also run inside the transaction, against the same connection. Reading it on a
  separate connection is both outside the rollback and a check-then-act race.
- **Asymmetric read paths.** When one API reads a table that another write path owns, a
  half-committed write is visible through one and absent through the other.

### Which primitive to use

- Several `WalletRead` or `WalletWrite` operations that must be atomic with each other:
  `WalletDb::transactionally`.
- A wallet write that must be paired with a write to an application's own
  `ext_`-prefixed tables: `WalletDb::transactionally_with_extension`. Do not expose the
  connection to let a caller hand-roll this; the private connection is what enforces
  the crate's invariants.
- Within the crate, a write helper that may be called from inside an existing
  transaction MUST take a `&rusqlite::Transaction` (or the transaction-scoped handle)
  rather than opening its own, so callers can compose it. A helper that opens its own
  transaction cannot be made atomic with anything else.

A `rusqlite` transaction cannot be held across an `.await`. Callers must hoist async
work outside it, so an API that forces async work into the middle of a write sequence
is an API that cannot be used atomically. Prefer signatures that let the caller
pre-compute async inputs and pass them in.

### Never discard an error inside a transaction closure

The `WalletDb<SqlTransaction<'_>>` implementations take no savepoint per method, so a
`WalletWrite` call that fails partway leaves its partial writes sitting in the
enclosing transaction. Nothing undoes them on its own: the rollback happens only
because the error propagates out of the closure and the `Transaction` is dropped
uncommitted. Discarding an error inside the closure (`let _ = ...`, `.ok()`, or a
`match` arm that logs and continues) therefore commits that partial state, and the
enclosing `transactionally` still returns `Ok`. Inside a `transactionally` or
`transactionally_with_extension` closure, every fallible call MUST propagate with `?`.
This is the load-bearing assumption of the whole design; do not weaken it locally.

Note also that atomicity does not compose across calls. `WalletDb<C: BorrowMut<Connection>>`
implements both `WalletWrite` and `WalletCommitmentTrees`, and each method there opens
its own transaction, so two sequential calls are two commits with an inconsistent
window between them. Nothing in the signatures says so. Sequences that must be atomic
have to be moved inside one `transactionally` closure.

### Documenting atomicity on `WalletWrite`

`WalletWrite` is implemented by storage backends this crate does not control, and its
callers cannot see whether a given method is atomic. Every trait method in
`zcash_client_backend::data_api` that mutates more than one piece of state MUST state
its atomicity requirement in its rustdoc, in the terms the `apply_tree_changes` doc
comment uses: whether an implementation is required to apply the whole update or none
of it, and what the caller may assume after an error. A method with a multi-part update and no
such sentence is an incomplete specification; add it when you touch the method.

### Test evidence

A change that adds or modifies a multi-statement write MUST come with a test that
returns an error from inside the transaction and asserts that none of the writes
persisted. See `transactionally_with_extension_rolls_back_on_error` in
`zcash_client_sqlite/src/lib.rs` for the shape. Asserting that the success path commits
is not sufficient; the bug being guarded against is on the failure path.

## Branching & Merging

This repository uses a **merge-based workflow**. Squash merges are not permitted.

### SemVer Policy

We enforce strict **Rust-Flavored SemVer** compliance. MSRV (Minimum Supported Rust
Version) bumps are considered **SemVer-breaking changes**.

### Branching for Bug Fixes

Maintenance branches exist for released crate versions (e.g. `maint/zcash_client_sqlite-0.18.x`,
`maint/zcash_primitives-0.26.x`). When fixing a bug in released code:

1. Branch from the **earliest existing `maint/` branch** for the crate in question, so
   that the fix can be included in a semver-compatible release.
2. If no `maint/` branch exists for the crate, branch from the latest release tag at the
   Rust-flavored semver "breaking" version (i.e. `x.y.z` for `0.x` crates, or `x.0.0`
   for `1.x+` crates) depended upon by the earliest `maint/zcash_client_sqlite` branch
   available.
3. The fix is then forward-merged into newer `maint/` branches and eventually `main`.

### Feature Work

New features and non-fix changes should branch from `main`.

## Plans & Design Documents

Plans, design specs, and brainstorming documents produced by agents are working
artifacts of a development session, not repository history. Never commit them.

- Write them to the `.plans/` directory at the repository root, which is listed
  in `.gitignore`.
- If `.plans/` does not exist yet, create it (and ensure `.plans/` appears in
  the checked-in `.gitignore`).
- After writing a plan or spec, report its full absolute path, untruncated, so
  it can be copy-pasted.

## Agent Skills

Skills for this repository live in `.agents/skills/`, in the
[Agent Skills](https://agentskills.io) format. Claude Code loads them through
the `.claude/skills` link. Tools that support skills but don't load them from
either path can read a skill's `SKILL.md` directly.

- `librustzcash-release`: releasing crates, and tagging published releases,
  including tags missing from earlier releases.

## Changelog & Commit Discipline

- Every published crate is listed in `.changes/projects.toml`, and CI enforces
  this; its `CHANGELOG.md` is generated:
  add a change fragment with `scripts/changelog.py new` instead of editing it,
  and never edit, move, or delete a fragment that has already merged. The
  rules below apply to the fragment's text and to the release section that
  consolidates the fragments. See `.changes/README.md`.
- Update the crate's `CHANGELOG.md` for any public API change, bug fix, or
  semantic change. This includes updating the version of a dependency whose
  types appear in the public API: types from two semver-incompatible versions
  of a crate do not unify, so a consumer must upgrade that dependency in
  lockstep. CHANGELOG updates must **only** reflect completed changes since the
  last release, and never interstitial changes in APIs that have been changed
  multiple times since the last release. The CHANGELOG entry **MUST** be part
  of the commit that makes the API change — never a separate CHANGELOG-only
  commit, and never a batched "changelogs" commit at the end of a branch. For
  newly added crates, the CHANGELOG should include **ONLY** a line indicating
  the initial release; as there is no prior release, there are no API changes
  for a user to adapt to. CHANGELOG entries should provide **only** the
  information needed for end users to adapt to API changes, and **never**
  describe implementation details or contracts that are not visible to a user
  of the public API. `Added` entries are pointers — the fully-qualified item
  path, with behavior left to the rustdoc, which is canonical. `Changed`
  entries describe the diff against the prior API (old -> new, migration
  steps, semantic changes) rather than re-documenting the API, and keep the
  rationale out: state the change, not why the old behavior was wrong.
- **A CHANGELOG entry under an already-published version heading** (a released
  `## [x.y.z] - DATE` section) is the historical record of what that release
  shipped. Correct such an entry only when it was inaccurate as written; never
  edit it to record something that happened after the release, such as a
  clarification or a later re-export. Anything a user needs in order to adapt
  to a new change belongs in the `## [Unreleased]` section.
- **Keep behavior changes out of mechanical commits.** A rename, a move, or a type
  conversion across many call sites goes in its own commit, which changes no behavior. Put
  each behavior change in a separate commit, and describe the old and the new behavior in
  the commit message.
- Commits must be discrete semantic changes — no WIP commits in final PR history.
- Each commit that alters public API must also update docs and changelog in the same commit.
- Use `git revise` to maintain clean history within a PR.
- Commit messages: short title (<120 chars), body with motivation for the change.

## CI Checks (all must pass)

- `cargo test --workspace` across 6 feature-flag configurations
- `cargo clippy --all-features --all-targets -- -D warnings`
- Direct `--lib` feature-boundary checks for `zcash_primitives`, `pczt`, and the
  `zcash` facade's default API, independently of workspace feature unification
  (`feature-boundaries` job)
- `cargo fmt --all -- --check`
- Intra-doc link validation (nightly), with the CI feature list, with default features,
  and without default features
- Protobuf generated code consistency
- UUID validity for SQLite migrations
- `cargo-deny` license checking, `cargo-vet` supply chain audits — adding or
  bumping dependencies requires new audit entries, so dependency changes have
  a real review cost; avoid unnecessary dependency churn
