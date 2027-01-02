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
If AI tools were used in the preparation of a GitHub issue, a pull request description,
or a comment on an issue or pull request, the contributor who posts it MUST say so in
its text and identify the AI system, for example with a closing line such as
"Drafted with Claude Code assistance." The commits of a pull request carry the
`Co-Authored-By:` metadata described above.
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

## Required reading by task

- Before planning, writing, or reviewing code, read the
  [Rust development guidelines](.agents/rust.md) in full. They cover code
  conventions, builds, tests, linting, formatting, feature flags, code style,
  documentation, and architecture patterns. Read them before running checks too.
- Before writing or reviewing wallet database writes, also read
  [Database Write Atomicity](.agents/sqlite.md) in full. Answer its four
  questions in order and follow its PR and test requirements.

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
| `zcash_protocol` | Constants, consensus parameters, bounded value types (`Zatoshis`, `ZatBalance`), memo types, `TxId`, pool identifiers, ZIP 218 shielded action limits, ZIP 315 wallet defaults, ZIP 318 parameters |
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
| `zcash_encoding` | Readers and writers for the binary encodings that Zcash formats share (`CompactSize`, `VarInt`, vectors, optional values) |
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
   [Feature Flag Rules](.agents/rust.md#feature-flag-rules)).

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
| ZIP 315 wallet defaults (`Epoch`, `TargetHeight`, transaction expiry deltas) | `zcash_protocol::zip315` |
| ZIP 318 parameters (`DENOM_CAP`, `PREP_TX_ACTIONS`, ...) | `zcash_protocol::zip318` |
| `CompactSize`, `VarInt`, length-prefixed vectors, optional values | `zcash_encoding` |
| String-encoding prefixes for addresses and Unified containers; Unified typecodes | `zcash_address::constants`, `zcash_address::unified` |
| String-encoding prefixes for keys | `zcash_keys::constants` |
| Unified keys, Unified Addresses, and their string encodings | `zcash_keys::{keys, address, encoding}` |
| Transparent key derivation, gap limits, ZIP 48 keys for P2SH addresses, ZIP 333 key index windows | `zcash_keys::keys::transparent` |
| Keys for ZIP 273 receivers: ZIP 333 keys, ZIP 48 keys and wallet policies for post-quantum threshold wallets | `zcash_keys::keys::zip273` |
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

- Write them to the `.plans/` directory at the repository root. Create the
  directory if it does not exist yet.
- Keep `.plans/` out of git through your global gitignore or
  `.git/info/exclude`.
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

- `cargo test --workspace` in each feature-flag configuration of the
  `required-test` matrix in `.github/workflows/ci.yml`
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
