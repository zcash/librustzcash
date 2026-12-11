#!/usr/bin/env bash
# Runs the PCZT tests that depend on feature boundaries: the Creator's handling
# of explicit amounts when only `zcash_primitives/unstable-pczt-v3` is enabled,
# and the legacy and v3 role workflows with and without the NuTachyon cfg. Run
# from anywhere inside the repository.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

cargo test -p pczt --lib --no-default-features \
  --features zcp-builder,zcash_primitives/unstable-pczt-v3 -- \
  roles::creator::tests::independent_primitives_feature_cannot_drop_explicit_amounts

roles='zcp-builder,signer,spend-finalizer,io-finalizer'
for cfg in '' '--cfg zcash_unstable="nutachyon"'; do
  echo "::group::RUSTFLAGS='$cfg'"
  RUSTFLAGS="$cfg" cargo test -p pczt --lib --no-default-features \
    --features "$roles" -- \
    roles::creator::tests::tx_version_follows_branch \
    roles::creator::tests::nutachyon_defaults_to_v7 \
    roles::signer::tests::io_finalizer_and_signer_succeed_with_absent_ironwood_anchor \
    extraction_tests::
  RUSTFLAGS="$cfg" cargo test -p pczt --lib --no-default-features \
    --features "unstable-pczt-v3,$roles" -- \
    v3::tests:: \
    serialize_tests:: \
    extraction_tests::
  echo "::endgroup::"
done
