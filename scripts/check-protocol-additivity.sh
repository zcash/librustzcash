#!/usr/bin/env bash
set -euo pipefail

mode=${1:-}
if [[ $# -gt 1 || (-n "$mode" && "$mode" != --graph-only && "$mode" != --probes-only) ]]; then
    printf 'Usage: %s [--graph-only|--probes-only]\n' "$0" >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
fixture=$(mktemp -d "${TMPDIR:-/tmp}/protocol-additivity.XXXXXXXX")
trap 'rm -rf -- "$fixture"' EXIT
cp -R "$repo/scripts/fixtures/protocol-additivity/." "$fixture"
cp "$repo/rust-toolchain.toml" "$repo/Cargo.lock" "$fixture"
cp "$repo/zcash_primitives/src/transaction/tests/data/zip_0248/signature_effects.txt" \
    "$fixture/subject/src/acceptance-effects.txt"
cp "$repo/zcash_primitives/src/transaction/tests/data/zip_0248/zip_0248.rs" \
    "$fixture/subject/src/acceptance-digests.rs"

# Use absolute paths so Cargo finds the checkout's workspace for inherited fields.
toml_repo=${repo//\\/\\\\}
toml_repo=${toml_repo//\"/\\\"}
{
    printf '\n[workspace.dependencies]\n'
    printf 'zcash_primitives = { path = "%s/zcash_primitives", default-features = false }\n' "$toml_repo"
    printf 'zcash_protocol = { path = "%s/components/zcash_protocol", default-features = false }\n' "$toml_repo"
    printf 'transparent = { package = "zcash_transparent", path = "%s/zcash_transparent", default-features = false }\n' "$toml_repo"
    printf 'zcash_encoding = { path = "%s/components/zcash_encoding", default-features = false }\n' "$toml_repo"
} >> "$fixture/Cargo.toml"
cd "$fixture"

cargo_cmd=${CARGO:-cargo}

# Resolve the temporary workspace's own packages into the copied seed lockfile.
# Every graph, compilation, and runtime probe below then uses this fixed resolution.
"$cargo_cmd" metadata --format-version 1 > /dev/null

check() {
    local package=$1 features=$2
    local args=(-p "$package" --no-default-features)
    if [[ -n "$features" ]]; then
        args+=(--features "$features")
    fi
    "$cargo_cmd" check --locked --offline --lib "${args[@]}"
}

expect_presence() {
    local graph=$1 pattern=$2 expected=$3 features=$4
    local actual=no
    if grep -Eq "$pattern" <<< "$graph"; then
        actual=yes
    fi
    if [[ "$actual" != "$expected" ]]; then
        printf 'Features [%s]: expected %s presence for %s, got %s\n' \
            "$features" "$expected" "$pattern" "$actual" >&2
        printf '%s\n' "$graph" >&2
        exit 1
    fi
}

check_graph() {
    local features=$1 sapling=$2 orchard=$3 circuits=$4
    local args=(-p protocol-sibling --no-default-features)
    local normal
    if [[ -n "$features" ]]; then
        args+=(--features "$features")
    fi
    normal=$("$cargo_cmd" tree --locked --offline "${args[@]}" -e normal --prefix none --format '{p}')

    expect_presence "$normal" '^sapling-crypto v' "$sapling" "$features"
    expect_presence "$normal" '^orchard v' "$orchard" "$features"
    expect_presence "$normal" '^redjubjub v' "$sapling" "$features"
    if [[ "$sapling" == yes || "$orchard" == yes ]]; then
        expect_presence "$normal" '^zcash_note_encryption v' yes "$features"
    else
        # The signature stack shared by the protocols can pull in both curves.
        expect_presence "$normal" '^(zcash_note_encryption|ff|jubjub|pasta_curves) v' no "$features"
    fi

    local forwarded
    if [[ "$sapling" == yes ]]; then
        forwarded=$("$cargo_cmd" tree --locked --offline "${args[@]}" -e normal,features --prefix none -i sapling-crypto)
        expect_presence "$forwarded" '^sapling-crypto feature "circuit"' "$circuits" "$features"
    fi
    if [[ "$orchard" == yes ]]; then
        forwarded=$("$cargo_cmd" tree --locked --offline "${args[@]}" -e normal,features --prefix none -i orchard)
        expect_presence "$forwarded" '^orchard feature "circuit"' "$circuits" "$features"
    fi
    printf 'Graph features [%s]: sapling=%s orchard=%s circuits=%s\n' \
        "$features" "$sapling" "$orchard" "$circuits"
}

runtime_executions=0

check_runtime() {
    local features=$1 expected_count=$2
    local names=(
        tests::custom_part_can_account_and_digest_v7
        tests::absent_part_rejects_a_present_bundle
        tests::legacy_mapping_rejects_v7_effects
        tests::invalid_money_is_preserved_only_in_raw_bytes
        tests::authorized_transparent_workflow
        tests::conversion_preserves_authorization_accounting_coinbase_and_retention
        tests::conversion_rejects_effect_or_authorization_changes
        tests::projection_rejects_unsupported_signing_declarations
        tests::validation_distinguishes_available_and_unavailable_checks
    )
    if [[ ",$features," == *,subject-sapling,* ]]; then
        names+=(
            tests::authorized_sapling_workflow
            tests::native_sapling_byte_orchard_family_workflow
        )
    fi
    if [[ ",$features," == *,subject-orchard,* ]]; then
        names+=(
            tests::authorized_orchard_family_workflow
            tests::native_orchard_byte_ironwood_workflow
            tests::byte_orchard_native_ironwood_workflow
        )
    fi
    if [[ "${#names[@]}" != "$expected_count" ]]; then
        printf 'Features [%s]: test manifest has %s names, expected %s\n' \
            "$features" "${#names[@]}" "$expected_count" >&2
        exit 1
    fi
    local args=(--locked --offline --lib -p protocol-additivity --no-default-features --features "$features")
    local listing output actual fingerprint subject=neither
    if [[ ",$features," == *,subject-sapling,* ]]; then
        subject=sapling
    fi
    if [[ ",$features," == *,subject-orchard,* ]]; then
        subject=${subject/neither/orchard}
        subject=${subject/sapling/both}
    fi
    listing=$("$cargo_cmd" test "${args[@]}" -- --list --format terse)
    # Compare the complete inventory, not a filter that could silently select zero tests.
    diff -u \
        <(printf '%s\n' "${names[@]}" | LC_ALL=C sort) \
        <(sed -n 's/: test$//p' <<< "$listing" | LC_ALL=C sort)
    if ! output=$("$cargo_cmd" test "${args[@]}" -- --show-output --exact "${names[@]}"); then
        printf '%s\n' "$output" >&2
        return 1
    fi
    printf '%s\n' "$output"
    actual=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed; 0 failed; 0 ignored;.*$/\1/p' <<< "$output")
    if [[ "$actual" != "$expected_count" ]]; then
        printf 'Features [%s]: expected %s passed and zero ignored, got [%s]\n' \
            "$features" "$expected_count" "$actual" >&2
        exit 1
    fi
    fingerprint=$(sed -n 's/^PROTOCOL_FINGERPRINT=\([0-9a-f]\{64\}\)$/\1/p' <<< "$output")
    if [[ ! "$fingerprint" =~ ^[0-9a-f]{64}$ ]]; then
        printf 'Features [%s]: expected one populated fingerprint, got [%s]\n' \
            "$features" "$fingerprint" >&2
        exit 1
    fi
    if [[ -f "$fixture/fingerprint-$subject" ]]; then
        if [[ "$fingerprint" != "$(< "$fixture/fingerprint-$subject")" ]]; then
            printf 'Features [%s]: populated wire/txid/auth/signature fingerprint changed\n' "$features" >&2
            exit 1
        fi
    else
        printf '%s\n' "$fingerprint" > "$fixture/fingerprint-$subject"
    fi
    runtime_executions=$((runtime_executions + actual))
    printf 'Runtime features [%s]: expected=%s actual=%s\n' "$features" "$expected_count" "$actual"
    printf 'Populated fingerprint [%s]: %s\n' "$features" "$fingerprint"
}

if [[ "$mode" != --probes-only ]]; then
    # Check the primitives-only dependency graph, independent of subject types.
    check_graph '' no no no
    check_graph sapling yes no no
    check_graph orchard no yes no
    check_graph sapling,orchard yes yes no
    check_graph circuits,support no no yes
    check_graph sapling,circuits yes no yes
    check_graph orchard,circuits no yes yes
    check_graph default-primitives yes yes yes
fi

if [[ "$mode" != --graph-only ]]; then
    # Standalone subject configurations, with no sibling in the graph.
    check protocol-subject ''
    check protocol-subject sapling
    check protocol-subject orchard
    check protocol-subject sapling,orchard

    # A second dependency enables features without changing the subject's cfgs.
    check protocol-additivity sibling-sapling
    check protocol-additivity sibling-orchard
    check protocol-additivity sibling-sapling,sibling-orchard
    check protocol-additivity subject-sapling,sibling-orchard
    check protocol-additivity subject-orchard,sibling-sapling

    # Support features alone still compile without a native protocol. Compile
    # each selected proving interface without executing proof creation.
    check protocol-sibling circuits,support
    check protocol-subject sapling-circuits
    check protocol-subject orchard-circuits

    # Subject features alone select types; sibling additions must preserve behavior.
    check_runtime runtime 9
    check_runtime runtime,sibling-sapling 9
    check_runtime runtime,sibling-orchard 9
    check_runtime runtime,sibling-sapling,sibling-orchard 9
    check_runtime runtime,subject-sapling 11
    check_runtime runtime,subject-sapling,sibling-orchard 11
    check_runtime runtime,subject-orchard 12
    check_runtime runtime,subject-orchard,sibling-sapling 12
    check_runtime runtime,subject-sapling,subject-orchard 14
    [[ "$runtime_executions" == 96 ]]
    printf 'Runtime acceptance: 9 configurations, %s passed test executions\n' "$runtime_executions"
fi
