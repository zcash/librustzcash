#!/usr/bin/env bash
#
# Tests that scripts/check-features-per-crate.sh fails when a setup step fails, instead of
# checking nothing and reporting success. Each case puts stub `cargo` and `jq` commands first
# on PATH; one case with no failing step checks that the stubs let the script succeed.
#
# Usage:
#   scripts/test-check-features-per-crate.sh
#
# Exits non-zero if any case does not end as expected.

set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/check-features-per-crate.sh"
real_jq=$(command -v jq)
stubs=$(mktemp -d)
trap 'rm -rf "$stubs"' EXIT

# A cargo whose `metadata` prints one crate with one feature, or fails when
# CARGO_METADATA_FAILS is set, and whose `check` succeeds.
cat >"$stubs/cargo" <<'STUB'
#!/usr/bin/env bash
case "$1" in
metadata)
    [ -z "${CARGO_METADATA_FAILS:-}" ] || exit 17
    echo '{"packages":[{"name":"demo","features":{"x":[]}}]}'
    ;;
check) exit 0 ;;
*) exit 2 ;;
esac
STUB

# A jq that fails when JQ_FAILS is set, and otherwise runs the real one.
cat >"$stubs/jq" <<STUB
#!/usr/bin/env bash
[ -z "\${JQ_FAILS:-}" ] || exit 5
exec "$real_jq" "\$@"
STUB
chmod +x "$stubs/cargo" "$stubs/jq"

failures=0

# expect <expected exit: 0 or nonzero> <description> <env assignments...> -- <script args...>
expect() {
    local expected=$1 description=$2
    shift 2
    local env_args=(TEST_CASE="$description")
    while [ "$1" != "--" ]; do
        env_args+=("$1")
        shift
    done
    shift
    local status=0
    env "${env_args[@]}" PATH="$stubs:$PATH" "$script" "$@" >/dev/null 2>&1 || status=$?
    if { [ "$expected" = 0 ] && [ "$status" -ne 0 ]; } \
        || { [ "$expected" = nonzero ] && [ "$status" -eq 0 ]; }; then
        echo "FAIL: $description (exit $status, expected $expected)"
        failures=$((failures + 1))
    else
        echo "ok: $description"
    fi
}

expect 0 "succeeds when every step succeeds" -- "x"
expect nonzero "fails when cargo metadata fails" CARGO_METADATA_FAILS=1 -- "x"
expect nonzero "fails when the crate list cannot be read" JQ_FAILS=1 -- "x"
expect nonzero "fails when a crate's features cannot be read" JQ_FAILS=1 -- "x" demo

exit "$failures"
