#!/usr/bin/env python3
"""Import the Zakura PQ corpus from the pinned zcash-test-vectors revision."""

import argparse
import hashlib
import subprocess
from pathlib import Path

SOURCE_REVISION = "dcd4c78e63ca0973f4028b5e38b11ddb82513876"
REFERENCE_DIR = "zcash_test_vectors/zip_0248_data/pq"
REFERENCE_HASHES = {
    "pq_vectors.rs": "cb1c51b85f1a7cb74205541d45eadc27b519f1e9b67bc9af18088e18a76e90a9",
    "oracle.py": "9a2c736e93f7b5f4796b047f121b3a96f72d5d2347ef8d8e42bb821b77244084",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="local checkout of zcash-test-vectors")
    args = parser.parse_args()

    def read(path):
        return subprocess.check_output(
            ["git", "-C", str(args.source), "show", f"{SOURCE_REVISION}:{path}"]
        )

    for name, digest in REFERENCE_HASHES.items():
        if hashlib.sha256(read(f"{REFERENCE_DIR}/{name}")).hexdigest() != digest:
            raise ValueError(f"{name} differs from the pinned Zakura reference")

    raw = read("test-vectors/rust/zip_0248_pq.rs")
    # The generator's standard banner points to the master branch, not the pinned revision.
    _, body = raw.split(b"\n", 1)
    banner = (
        "// Imported by scripts/import_zip248_pq_vectors.py.\n"
        "// Source: https://github.com/zcash/zcash-test-vectors/blob/"
        f"{SOURCE_REVISION}/zcash_test_vectors/zip_0248_pq.py\n"
    )
    rendered = subprocess.run(
        ["rustfmt", "--edition", "2021"],
        input=banner.encode("ascii") + body,
        capture_output=True,
        check=True,
    ).stdout
    notices = {name: read(f"{REFERENCE_DIR}/{name}") for name in ("COPYRIGHT", "LICENSE-APACHE")}
    root = Path(__file__).resolve().parent.parent
    out = root / "zcash_primitives/src/transaction/tests/data/zip_0248/zakura_pq"
    out.mkdir(exist_ok=True)
    (out / "zip_0248_pq.rs").write_bytes(rendered)
    for name, notice in notices.items():
        (out / name).write_bytes(notice)


if __name__ == "__main__":
    main()
