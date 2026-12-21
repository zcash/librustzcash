#!/usr/bin/env bash
# Checks each standalone `pczt` feature with `--lib` and no default features,
# so that workspace feature unification cannot hide a missing gate. Run from
# anywhere inside the repository.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# The empty entry checks the crate with no features at all.
features=('' orchard sapling transparent spend-finalizer zcp-builder signer io-finalizer tx-extractor zip-48)

for feature in "${features[@]}"; do
  echo "::group::pczt --features '$feature'"
  cargo check -p pczt --lib --no-default-features --features "$feature"
  echo "::endgroup::"
done
