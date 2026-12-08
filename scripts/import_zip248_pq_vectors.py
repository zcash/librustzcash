#!/usr/bin/env python3
"""Import the pinned Zakura PQ corpus from ValarGroup's zcash-test-vectors."""

import argparse
import hashlib
import subprocess
from pathlib import Path

SOURCE_REVISION = "14c33fc9189f30e44305bdec52c0654dda2b372c"
REFERENCE_DIR = "zcash_test_vectors/zip_0248_data/pq"
REFERENCE_HASHES = {
    "pq_vectors.rs": "710b66a2104c3d61899475b5809394433561932b2d125315d41c8d9809d0b65f",
    "oracle.py": "228a3309b73fa6b7506fd3a0188ee62fa0cfafb56706dbb10d22224cd1aecab2",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="local checkout of ValarGroup/zcash-test-vectors")
    args = parser.parse_args()

    def read(path):
        return subprocess.check_output(
            ["git", "-C", str(args.source), "show", f"{SOURCE_REVISION}:{path}"]
        )

    for name, digest in REFERENCE_HASHES.items():
        if hashlib.sha256(read(f"{REFERENCE_DIR}/{name}")).hexdigest() != digest:
            raise ValueError(f"{name} differs from the pinned Zakura reference")

    raw = read("test-vectors/rust/zip_0248_pq.rs")
    # The generator's standard banner points to the upstream repository, not the fork.
    _, body = raw.split(b"\n", 1)
    banner = (
        "// Imported by scripts/import_zip248_pq_vectors.py.\n"
        "// Source: https://github.com/ValarGroup/zcash-test-vectors/blob/"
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
