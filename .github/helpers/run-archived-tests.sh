#!/usr/bin/env bash
# Runs the test binaries of a nextest archive the way `cargo test` runs them:
# each binary in one process, in the directory of its package, with two
# concurrent tests. The tests of a binary then share process-wide caches, such
# as the migrated wallet database of `zcash_client_sqlite` and the Orchard
# proving keys, which nextest's one process per test rebuilds in each test.
#
# Usage: run-archived-tests.sh <archive> <selection>
#
#   <archive>    a file written by `cargo nextest archive`
#   <selection>  `zcash_client_sqlite` for the unit tests of that crate, or
#                `others` for every other test binary
#
# Runs from the root of the workspace the archive was built from. Runs every
# selected binary, even after a failure, and fails if any of them failed.
set -euo pipefail

archive=${1:?usage: run-archived-tests.sh <archive> <selection>}
selection=${2:?usage: run-archived-tests.sh <archive> <selection>}

# The number of tests that each binary runs at a time, as in `cargo test`.
TEST_THREADS=2

case "$selection" in
  zcash_client_sqlite)
    suites='.["rust-suites"][] | select(.["binary-id"] == "zcash_client_sqlite")'
    ;;
  others)
    suites='.["rust-suites"][] | select(.["binary-id"] != "zcash_client_sqlite")'
    ;;
  *)
    echo "::error::Unknown selection $selection."
    exit 1
    ;;
esac

workspace=$(pwd)
work_dir=$(mktemp -d)
extract_dir="$work_dir/archive"
listing="$work_dir/listing.json"
mkdir -p "$extract_dir"

cargo-nextest nextest list \
  --archive-file "$archive" \
  --workspace-remap "$workspace" \
  --extract-to "$extract_dir" \
  --message-format json > "$listing"

# The library path that `cargo test` and nextest give a test: the standard
# library, the output directories of the build, and the paths that build
# scripts link against.
target_dir=$(jq -r '.["rust-build-meta"]["target-directory"]' "$listing")
lib_path="$target_dir/nextest/libdirs/host"
while IFS= read -r dir; do
  lib_path="$lib_path:$target_dir/$dir/deps:$target_dir/$dir"
done < <(jq -r '.["rust-build-meta"]["base-output-directories"][]' "$listing")
while IFS= read -r dir; do
  if [[ "$dir" == /* ]]; then
    lib_path="$lib_path:$dir"
  else
    lib_path="$lib_path:$target_dir/$dir"
  fi
done < <(jq -r '.["rust-build-meta"]["linked-paths"][]' "$listing")

failed=()
ran=0
while IFS=$'\t' read -r binary_id binary_path cwd package; do
  ran=$((ran + 1))
  echo "::group::$binary_id"
  if (
    cd "$cwd"
    CARGO_MANIFEST_DIR="$cwd" \
      CARGO_PKG_NAME="$package" \
      LD_LIBRARY_PATH="$lib_path" \
      DYLD_FALLBACK_LIBRARY_PATH="$lib_path" \
      "$binary_path" --test-threads="$TEST_THREADS"
  ); then
    echo "::endgroup::"
  else
    echo "::endgroup::"
    echo "::error::Tests failed in $binary_id."
    failed+=("$binary_id")
  fi
done < <(jq -r "$suites"' | [.["binary-id"], .["binary-path"], .cwd, .["package-name"]] | @tsv' "$listing")

if [[ "$ran" -eq 0 ]]; then
  echo "::error::The archive holds no test binary for $selection."
  exit 1
fi
if [[ "${#failed[@]}" -gt 0 ]]; then
  echo "::error::Tests failed in ${#failed[@]} of $ran binaries: ${failed[*]}"
  exit 1
fi
echo "Tests passed in $ran binaries."
