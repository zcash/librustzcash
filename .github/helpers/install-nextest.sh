#!/usr/bin/env bash
# Installs the prebuilt `cargo-nextest` binary of a pinned release into the `bin`
# directory of Cargo, after checking the release archive against a pinned
# SHA-256 digest. A digest mismatch fails without installing anything.
#
# Reads `RUNNER_OS` (`Linux`, `macOS` or `Windows`), which GitHub Actions sets.
#
# To update nextest: change `NEXTEST_VERSION`, and take each digest from the
# `.sha256` file that the release publishes next to its archive.
set -euo pipefail

NEXTEST_VERSION=0.9.154

case "${RUNNER_OS:?RUNNER_OS is not set}" in
  Linux)
    target=x86_64-unknown-linux-gnu
    exp_digest=4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31
    ;;
  macOS)
    target=universal-apple-darwin
    exp_digest=0418664e66de28e13d9e2cf8c3e0db947b2f59c6d5133c593538aef4e23f4ca8
    ;;
  Windows)
    target=x86_64-pc-windows-msvc
    exp_digest=f87b8ed439cdcee1a9d623a9535babf964ab02854904c8a25380d8bded267b40
    ;;
  *)
    echo "::error::No cargo-nextest binary is pinned for $RUNNER_OS."
    exit 1
    ;;
esac

archive="cargo-nextest-${NEXTEST_VERSION}-${target}.tar.gz"
release="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}"
# The `bin` directory of Cargo is on the path of the GitHub-hosted runners.
install_dir="${CARGO_HOME:-$HOME/.cargo}/bin"

mkdir -p "$install_dir"
# Relative paths from here on: GNU tar on Windows reads `C:\...` as a remote host.
cd "$install_dir"

curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 5 \
  --output "$archive" "$release/$archive"

if command -v sha256sum > /dev/null; then
  digest=$(sha256sum "$archive" | cut -d ' ' -f 1)
else
  digest=$(shasum -a 256 "$archive" | cut -d ' ' -f 1)
fi
if [[ "$digest" != "$exp_digest" ]]; then
  rm "$archive"
  echo "::error::$archive has SHA-256 digest $digest, expected $exp_digest."
  exit 1
fi

tar -xzf "$archive"
rm "$archive"
