#!/usr/bin/env bash
# Runs the PCZT tests that depend on feature boundaries: the v3 encoding with no
# features, the role workflows with only the role features enabled, and with all
# features, each with and without the NuTachyon cfg. Run from anywhere inside the
# repository.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

roles='zcp-builder,signer,spend-finalizer,io-finalizer'
for cfg in '' '--cfg zcash_unstable="nutachyon"'; do
  echo "::group::RUSTFLAGS='$cfg'"
  RUSTFLAGS="$cfg" cargo test -p pczt --no-default-features --test v3_vectors
  RUSTFLAGS="$cfg" cargo test -p pczt --lib --no-default-features -- v3::tests::
  RUSTFLAGS="$cfg" cargo test -p pczt --lib --no-default-features \
    --features "$roles" -- \
    roles::creator::tests:: \
    roles::signer::tests::io_finalizer_and_signer_succeed_with_absent_ironwood_anchor \
    v3::tests:: \
    serialize_tests:: \
    extraction_tests::
  RUSTFLAGS="$cfg" cargo test -p pczt --lib --all-features -- \
    v3::role_tests:: \
    extraction_tests::v7::
  echo "::endgroup::"
done
