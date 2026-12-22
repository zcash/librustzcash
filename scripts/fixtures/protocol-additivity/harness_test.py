"""Exercise the acceptance runner's inventory and execution-count checks."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


REPOSITORY = Path(__file__).resolve().parents[3]
RUNNER = REPOSITORY / "scripts/check-protocol-additivity.sh"

FAKE_CARGO = r"""#!/usr/bin/env python3
import os
import sys

args = sys.argv[1:]
if args[0] == "metadata":
    assert "--all-features" in args, args
    print("{}")
    sys.exit(0)
if args[0] == "fetch":
    assert args == ["fetch", "--locked"], args
    sys.exit(0)
assert "--locked" in args and "--offline" in args, args
if args[0] == "check":
    sys.exit(0)
assert args[0] == "test", args
assert "--no-default-features" in args, args
features = args[args.index("--features") + 1].split(",")
names = [
    "custom_part_can_account_and_digest_v7",
    "absent_part_rejects_a_present_bundle",
    "legacy_mapping_rejects_v7_effects",
    "invalid_money_is_preserved_only_in_raw_bytes",
    "authorized_transparent_workflow",
    "conversion_preserves_authorization_accounting_coinbase_and_retention",
    "conversion_rejects_effect_or_authorization_changes",
    "projection_rejects_unsupported_signing_declarations",
    "validation_distinguishes_available_and_unavailable_checks",
]
if "subject-sapling" in features:
    names += ["authorized_sapling_workflow", "native_sapling_byte_orchard_family_workflow"]
if "subject-orchard" in features:
    names += [
        "authorized_orchard_family_workflow",
        "native_orchard_byte_ironwood_workflow",
        "byte_orchard_native_ironwood_workflow",
    ]
names = ["tests::" + name for name in names]
mode = os.environ["HARNESS_FAILURE"]
if "--list" in args:
    if mode == "missing":
        names.pop()
    if mode == "unexpected":
        names.append("tests::unaccounted_workflow")
    for name in names:
        print(name + ": test")
else:
    assert "--exact" in args, args
    assert all(name in args for name in names), args
    passed, ignored = len(names), 0
    if mode == "ignored":
        passed, ignored = passed - 1, 1
    if mode == "zero":
        passed = 0
    if mode != "no-fingerprint":
        fingerprint = "0" * 64
        if mode == "changed-fingerprint" and "sibling-sapling" in features:
            fingerprint = "1" * 64
        print("PROTOCOL_FINGERPRINT=" + fingerprint)
    print(f"test result: ok. {passed} passed; 0 failed; {ignored} ignored; 0 measured; 0 filtered out")
"""


class AcceptanceHarnessTests(unittest.TestCase):
    def test_root_wrapper_inventory_matches_each_subject_configuration(self):
        source = (RUNNER.parent / "fixtures/protocol-additivity/src/lib.rs").read_text()
        wrappers = re.findall(
            r"((?:\s*#\[[^\]]+\])+\s*)fn (\w+)\(",
            source,
        )
        for sapling, orchard, count in [(False, False, 9), (True, False, 11), (False, True, 12), (True, True, 14)]:
            names = [
                name for attributes, name in wrappers
                if "#[test]" in attributes
                and ('feature = "subject-sapling"' not in attributes or sapling)
                and ('feature = "subject-orchard"' not in attributes or orchard)
            ]
            self.assertEqual(len(names), count)
            self.assertEqual(len(set(names)), count)

    def run_harness(self, failure):
        with tempfile.TemporaryDirectory(prefix="acceptance-harness-") as directory:
            cargo = Path(directory) / "cargo"
            cargo.write_text(FAKE_CARGO)
            cargo.chmod(0o755)
            environment = os.environ | {
                "CARGO": str(cargo),
                "HARNESS_FAILURE": failure,
                "TMPDIR": directory,
            }
            return subprocess.run(
                ["bash", str(RUNNER), "--probes-only"],
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )

    def test_all_nine_rows_account_for_96_executions(self):
        result = self.run_harness("none")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("Runtime features ["), 9)
        self.assertIn("9 configurations, 96 passed test executions", result.stdout)

    def test_missing_test_is_rejected(self):
        self.assertNotEqual(self.run_harness("missing").returncode, 0)

    def test_unexpected_test_is_rejected(self):
        self.assertNotEqual(self.run_harness("unexpected").returncode, 0)

    def test_ignored_test_is_rejected(self):
        self.assertNotEqual(self.run_harness("ignored").returncode, 0)

    def test_zero_executed_tests_are_rejected(self):
        self.assertNotEqual(self.run_harness("zero").returncode, 0)

    def test_missing_populated_fingerprint_is_rejected(self):
        self.assertNotEqual(self.run_harness("no-fingerprint").returncode, 0)

    def test_changed_populated_fingerprint_is_rejected(self):
        self.assertNotEqual(self.run_harness("changed-fingerprint").returncode, 0)


if __name__ == "__main__":
    unittest.main()
