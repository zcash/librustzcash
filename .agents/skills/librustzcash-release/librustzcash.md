# librustzcash overlay

Repository-specific facts for `zcash/librustzcash`. Read with `SKILL.md`; this file
only adds to it. The governing discipline is in the repo's `AGENTS.md`
("Changelog & Commit Discipline") and `CONTRIBUTING.md` ("Changelog
Entries").

## Base branches (Phase 0)

Maintenance branches are named `maint/<crate>-<x.y>.x`. When no tag exists
for a baseline version, find its release commit by subject:

```sh
git log --oneline --grep='Release <crate> version <baseline>'
```

## Crate order (Phase 0)

Release bottom-up, lowest first:

`zcash_encoding` / `equihash` / `f4jumble` → `zcash_protocol` →
`zcash_address` / `zip321` → `zcash_transparent` → `zcash_primitives` →
`zcash_proofs` → `zcash_keys` → `pczt` → `zcash_client_backend` →
`zcash_pool_migration` → `zcash_client_sqlite`

## Toolchain (Phase 2b)

`rust-toolchain.toml` pins the workspace to the MSRV, so `cargo-semver-checks`
must run as `cargo +stable semver-checks …`; on the pinned toolchain it fails
instead of reporting.

## Generated changelogs (Phases 2–3)

For a crate listed in `.changes/projects.toml`, `CHANGELOG.md` is generated
from change fragments and release section files (see `.changes/README.md`).
Never edit its `CHANGELOG.md` directly. For such a crate:

- **Phase 2:** start from `scripts/changelog.py draft <crate> <version> --write`,
  which writes `.changes/releases/<crate>/<version>.md` from the fragments the
  release adds since its predecessor tag. Audit and edit that file, not an
  `## [Unreleased]` section. Fold any pre-release sections that `draft` lists
  into it, and delete their files.
- **Phase 3, step 1:** run `scripts/changelog.py assemble` in place of
  inserting the heading by hand. It keeps the empty `## [Unreleased]` heading.
- **Phase 3, step 4:** for a dependent listed in `.changes/projects.toml`,
  add a `Changed` fragment instead of extending a `Migrated to` line. Merged
  fragments are never edited, so that dependent's own release section combines
  the lines:

  ```sh
  scripts/changelog.py new <dependent> Changed -m 'Migrated to `<crate> <version>`.'
  ```
- Run `scripts/changelog.py check` before committing.

## Workspace dependencies (Phase 3)

`zcash_client_sqlite` has no `[workspace.dependencies]` entry, since nothing in
the workspace depends on it; its release commit is one file smaller.

`zcash_protocol` and `zcash_encoding` take a caret requirement on a pre-release
version (`version = "0.12.0-pre.1"`), not the equality requirement that
`SKILL.md` Phase 3 gives. A crate that is published with a caret requirement
accepts each later pre-release and the final release of that dependency. A
release of `zcash_protocol` or `zcash_encoding` then needs no new pre-release of
the dependent crates.

In return, neither crate takes a breaking change between its first pre-release
that dependents require with a caret and the final release of the same version.
Before each release of either crate in that span, check the crate against its
previous pre-release:

```sh
cargo +stable semver-checks check-release -p <crate> \
  --baseline-version <previous pre-release> --release-type minor --all-features \
  > <scratch>/semver-<crate>.log 2>&1; echo "EXIT: $?"
```

`--release-type minor` is required. Without it, `cargo-semver-checks` skips its
checks when the new version is a pre-release.

At each release of either crate, raise the workspace requirement to the new
version. Otherwise a dependent can be published with a requirement that admits
a version which lacks an item that the dependent uses.

Every other in-workspace crate keeps the equality requirement on a pre-release.

## Supply chain (Phase 4)

```sh
cargo vet       > <scratch>/vet-<crate>.log 2>&1; echo "VET EXIT: $?"
cargo vet prune >> <scratch>/vet-<crate>.log 2>&1; echo "PRUNE EXIT: $?"
cargo fmt --all
```

`cargo vet` adds an `[[unpublished.<crate>]] version = … audited_as = …`
record to `supply-chain/imports.lock`; `cargo vet prune` drops records made
obsolete by crates published since. **Always run prune**, or the file
accumulates stale entries a later release has to clean up. Stage
`supply-chain/imports.lock` in the release commit.

## PR (Phase 5)

The PR API target is `repos/zcash/librustzcash/pulls`.

## Tags (Phase 6)

Tag name: `<crate>-<version>`, crate name as written (`zcash_protocol-0.10.2`,
`zcash_client_backend-0.24.0-rc.5`). Find each release commit on the base
with:

```sh
git log upstream/<base> --format='%H %s' --grep='^Release <crate> version <version>$'
```

Compare that commit with the commit recorded in the published crate's
`.cargo_vcs_info.json` (Phase 1), and tag the recorded commit.

Tagging before merge is **enforced**: the `release-tags` job in
`.github/workflows/ci.yml` compares each `Cargo.toml`'s `[package] version`
between the PR's base and head and, for every crate whose version changed,
requires the tag `<name>-<new version>` to exist upstream naming a commit the
PR introduces. It is a dependency of `required-checks`, the context the
"Merge Requirements" ruleset requires. Tags are created only after the user
says that the release has been published, so the `release-tags` job fails
until the tags are pushed. The order is: push branch → open draft PR → mark
ready for review → approving review → the user publishes → tag the published
commits → push the tags when the user approves → CI goes green → merge.
