#!/usr/bin/env bash
#
# Check every test target of each workspace crate on its own, under a given feature set.
#
# `cargo check --workspace` builds every crate once, with the union of the features that any
# crate in the build enables on it. A dev-dependency that turns on a feature of another
# workspace crate (as `zcash_client_sqlite` does for `zcash_client_backend/non-standard-fees`)
# therefore hides a missing `cfg` gate in that crate: the workspace build succeeds, while the
# crate fails to build for a downstream user who does not enable the feature.
#
# Checking with `-p <crate>` resolves features for that crate alone, which is how a dependent
# builds it. Each crate receives the requested features that it declares; the rest belong to
# other crates and are skipped.
#
# Usage:
#   scripts/check-features-per-crate.sh "transparent-inputs test-dependencies"
#   scripts/check-features-per-crate.sh "orchard" zcash_client_backend   # one crate
#   scripts/check-features-per-crate.sh --all-features                   # every feature
#
# Exits non-zero if any crate fails to check.

set -uo pipefail

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <space-separated features | --all-features> [crate...]" >&2
    exit 2
fi

requested=$1
shift

repo_root=$(cd "$(dirname "$0")/.." && pwd)

# GitHub's log-annotation commands are noise outside Actions, so emit them only there.
if [ -n "${GITHUB_ACTIONS:-}" ]; then
    group_start() { echo "::group::$1"; }
    group_end() { echo "::endgroup::"; }
    error() { echo "::error::$1"; }
else
    group_start() { echo "=== $1"; }
    group_end() { :; }
    error() { echo "error: $1" >&2; }
fi

# A setup step that fails must fail the script: with no crate list, or no feature list, the
# loop below would check nothing, or the wrong features, and still report success.
if ! crates_json=$(cd "$repo_root" && cargo metadata --no-deps --format-version 1); then
    error "cargo metadata failed"
    exit 1
fi

if [ "$#" -gt 0 ]; then
    crates="$*"
elif ! crates=$(echo "$crates_json" | jq -r '.packages[].name' | sort) || [ -z "$crates" ]; then
    error "could not list the workspace crates"
    exit 1
fi

failed=0
for crate in $crates; do
    if [ "$requested" = "--all-features" ]; then
        set -- -p "$crate" --all-targets --all-features
        group_start "$crate [all features]"
        if ! (cd "$repo_root" && cargo check "$@"); then
            error "cargo check failed for $crate with all features"
            failed=1
        fi
        group_end
        continue
    fi

    # The requested features that this crate declares, in request order.
    if ! features=$(echo "$crates_json" \
        | jq -r --arg c "$crate" --arg req "$requested" '
            (.packages[] | select(.name == $c) | .features | keys) as $own
            | [$req | splits(" +") | select(. != "") | select(. as $f | $own | index($f))]
            | join(" ")'); then
        error "could not read the features of $crate"
        failed=1
        continue
    fi

    if [ -n "$features" ]; then
        set -- -p "$crate" --all-targets --features "$features"
    else
        set -- -p "$crate" --all-targets
    fi

    group_start "$crate [${features:-default features}]"
    if ! (cd "$repo_root" && cargo check "$@"); then
        error "cargo check failed for $crate with features [$features]"
        failed=1
    fi
    group_end
done

exit "$failed"
