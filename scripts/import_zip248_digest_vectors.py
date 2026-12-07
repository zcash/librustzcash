#!/usr/bin/env python3
"""Import raw ZIP 248 digest nodes from the pinned zcash-test-vectors revision."""

import argparse
import json
from pathlib import Path
import re
import subprocess

SOURCE_REVISION = "0e83cc00254a6847942abbc3b803b451e50c0c21"
SOURCE_PATH = "test-vectors/json/zip_0248.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="local checkout of zcash-test-vectors")
    args = parser.parse_args()
    raw = subprocess.check_output(
        ["git", "-C", str(args.source), "show", f"{SOURCE_REVISION}:{SOURCE_PATH}"]
    )
    _, columns, *rows = json.loads(raw)
    if columns != ["name, digest, personalization, preimage"]:
        raise ValueError("unexpected ZIP 248 vector schema")

    lines = [
        "// Imported by scripts/import_zip248_digest_vectors.py.",
        "// Source: https://github.com/zcash/zcash-test-vectors/blob/"
        f"{SOURCE_REVISION}/zcash_test_vectors/zip_0248.py",
        "",
        "pub(crate) struct TestVector {",
        "    pub(crate) name: &'static str,",
        "    pub(crate) digest: [u8; 32],",
        "}",
        "",
        "pub(crate) const TEST_VECTORS: &[TestVector] = &[",
    ]
    previous = ""
    for name, digest, _, _ in rows:
        if name <= previous or not re.fullmatch(r"[\w.-]+", name, re.ASCII):
            raise ValueError(f"invalid or out-of-order ZIP 248 vector name: {name}")
        previous = name
        digest = bytes.fromhex(digest)
        if len(digest) != 32:
            raise ValueError(f"invalid digest size for {name}")
        octets = ", ".join(f"0x{octet:02x}" for octet in digest)
        lines.append(f'    TestVector {{ name: "{name}", digest: [{octets}] }},')
    lines.append("];")
    rendered = subprocess.run(
        ["rustfmt", "--edition", "2021"],
        input="\n".join(lines) + "\n",
        text=True,
        capture_output=True,
        check=True,
    ).stdout
    root = Path(__file__).resolve().parent.parent
    (root / "zcash_primitives/src/transaction/tests/data/zip_0248/zip_0248.rs").write_text(rendered)


if __name__ == "__main__":
    main()
