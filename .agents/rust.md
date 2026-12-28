# Rust development guidelines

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
Run only the tests the change adds or touches, and name both the target and the tests:

```sh
# Unit tests, in src/
cargo test --release -p <crate_name> --all-features --lib -- <test_name> <other_test_name>

# Integration tests, in tests/<file>.rs
cargo test --release -p <crate_name> --all-features --test <file> -- <test_name>
```

A test name only filters what runs: without `--lib` or `--test`, cargo still compiles and
links every test target of the crate.

While iterating, run only these tests and `cargo fmt --all`. Before each push, also lint
what the change touches, as [Lint only what your change affects](#lint-only-what-your-change-affects)
says.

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

CI runs all of these, for the whole workspace. To check a change locally, use the narrower
commands in [Lint only what your change affects](#lint-only-what-your-change-affects).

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

### Lint only what your change affects

Before each push, run clippy on each target that the change touches, and on nothing else.
Name the crate and the target:

```sh
# The change touches src/
cargo clippy --release -p <crate_name> --all-features --lib -- --no-deps -D warnings

# The change touches unit tests in src/ (cargo rejects --release with --profile)
cargo clippy -p <crate_name> --all-features --lib --profile test -- --no-deps -D warnings

# The change touches tests/<file>.rs
cargo clippy --release -p <crate_name> --all-features --test <file> -- --no-deps -D warnings
```

`-p` alone is not enough: without `--no-deps` after the `--`, clippy also lints the
workspace crates that the named crate depends on.

Run the doc check only when the change touches a doc comment, or renames, moves, or removes
an item that a doc comment can link to. Name the crate:

```sh
cargo doc --no-deps -p <crate_name> --all-features --document-private-items
```

If the change adds a `cfg` gate, or a link to a feature-gated item, also run the check that
the gate affects without the feature: replace `--all-features` with `--no-default-features`.

Leave the whole workspace and the other feature combinations to CI. Report which checks were
run.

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
  [Where Functionality Belongs](../AGENTS.md#where-functionality-belongs) for the contents of the
  section, and for when to update the section.
- **Module docs are for the caller.** Every module in `src/` that you add, or whose purpose
  you change, starts with `//!` docs written for a reader who wants to use the module from
  another one. They say:
  * what the module offers: its main types, traits or functions, by name;
  * what a caller uses them for, and when;
  * what a caller must know before using them, such as which types implement a trait, or that
    a trait is sealed.

  Do not describe private items or how the module works. A few sentences are enough: do not
  list every item, because `rustdoc` already does. Here "caller" includes other modules of
  the same crate, so the rule also covers modules that are not public. It does not cover
  test modules or files in `tests/`.

  ```rust
  // Bad: names the topic, but not what a caller can use.
  //! The source pools whose notes the wallet adapter can read.

  // Good: says what to use, what for, and with which types.
  //! Reading the notes of one source pool from a wallet.
  //!
  //! Use [`WalletSource`] to select the notes of a pool among those that a wallet returns, as
  //! the type that the migration engine spends, and to check that a note belongs to an
  //! account. [`Orchard`] and [`Sapling`] implement it. The trait is sealed.
  ```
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
