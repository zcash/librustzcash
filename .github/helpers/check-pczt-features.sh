#!/usr/bin/env bash
# Checks each standalone `pczt` feature with `--lib` and no default features,
# with and without `unstable-pczt-v3`, so that workspace feature unification
# cannot hide a missing gate. Run from anywhere inside the repository.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# The empty entry checks the crate with no features at all.
features=('' orchard sapling spend-finalizer zcp-builder signer io-finalizer tx-extractor zip-48)

for mode in legacy v3; do
  for feature in "${features[@]}"; do
    selected="$feature"
    if [[ "$mode" == v3 ]]; then
      selected="${feature:+$feature,}unstable-pczt-v3"
    fi
    echo "::group::pczt --features '$selected'"
    cargo check -p pczt --lib --no-default-features --features "$selected"
    echo "::endgroup::"
  done
done
