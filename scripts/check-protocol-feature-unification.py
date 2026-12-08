"""Run the same downstream transaction consumer under Cargo feature unification."""

import argparse
import difflib
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
PROBE = ROOT / "scripts/fixtures/protocol-feature-unification.rs"
REJECT_PRUNED = ROOT / "scripts/fixtures/protocol-feature-unification-reject-pruned.rs"
PROTOCOLS = ((), ("sapling",), ("orchard",), ("sapling", "orchard"))
EXTRAS = ((), ("std",), ("circuits",), ("std", "circuits"))
PRIMITIVES_FEATURES = {
    "sapling", "orchard", "std", "circuits", "multicore", "transparent-inputs",
    "default", "test-dependencies",
}

# Dependencies a downstream application might use alongside a transaction consumer.
COMPANIONS = {
    "pczt-sapling": ("pczt", ("sapling",), set()),
    "pczt-orchard": ("pczt", ("orchard",), set()),
    "pczt-signing": (
        "pczt",
        ("zcp-builder", "io-finalizer", "signer"),
        {"sapling", "orchard"},
    ),
    "pczt-extraction": ("pczt", ("tx-extractor",), {"sapling", "orchard"}),
    "facade": (
        "zcash",
        ("default", "transparent-inputs"),
        {"sapling", "orchard", "multicore", "transparent-inputs"},
    ),
}


def path_dep(path, features=(), *, optional=False, default_features=False):
    return (
        f"{{ path = {json.dumps(str(path))}, default-features = {str(default_features).lower()}, "
        f"features = {json.dumps(list(features))}, optional = {str(optional).lower()} }}"
    )


def write_package(directory, name, dependencies, source, binary=False, features=""):
    src = directory / "src"
    src.mkdir(parents=True)
    (directory / "Cargo.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.0.0"\n'
        'edition = "2024"\npublish = false\n\n[dependencies]\n'
        + "\n".join(f"{key} = {value}" for key, value in dependencies.items())
        + "\n"
        + features,
        encoding="utf-8",
    )
    (src / ("main.rs" if binary else "lib.rs")).write_text(source, encoding="utf-8")


def setup(workspace, protocols):
    # Use the repository's pinned resolution, but let Cargo prune the copy for
    # this fixture. Do not introduce a separately maintained lockfile.
    shutil.copyfile(ROOT / "Cargo.lock", workspace / "Cargo.lock")
    shutil.copyfile(ROOT / "rust-toolchain.toml", workspace / "rust-toolchain.toml")
    root_manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    patches = re.search(r"(?m)^\[patch\.crates-io\]\n(?:(?!^\[).*\n)*", root_manifest)
    (workspace / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["app", "consumer", "enabler"]\nresolver = "2"\n'
        + (f"\n{patches[0]}" if patches else ""),
        encoding="utf-8",
    )

    primitives = ROOT / "zcash_primitives"
    native_deps = tomllib.loads(root_manifest)["workspace"]["dependencies"]
    consumer_deps = {
        "zcash_primitives": path_dep(primitives, protocols),
        "zcash_protocol": path_dep(ROOT / "components/zcash_protocol"),
        "zcash_transparent": path_dep(ROOT / "zcash_transparent"),
        "blake2b_simd": '{ version = "1", default-features = false }',
        "corez": '{ version = "0.1.1", default-features = false, features = ["alloc"] }',
    }
    for protocol in ("sapling", "orchard"):
        fields = {**native_deps[protocol], "optional": True}
        consumer_deps[protocol] = (
            "{ " + ", ".join(f"{name} = {json.dumps(value)}" for name, value in fields.items()) + " }"
        )
    write_package(
        workspace / "consumer",
        "transaction-consumer",
        consumer_deps,
        PROBE.read_text(encoding="utf-8"),
        # These cfgs describe only the consumer's own dependency request.
        features="[features]\n"
        + "".join(f'{protocol} = ["dep:{protocol}"]\n' for protocol in ("sapling", "orchard"))
        + f"default = {json.dumps(list(protocols))}\n",
    )
    enabler_deps = {"zcash_primitives": path_dep(primitives, optional=True)}
    enabler_features = [
        f'{feature} = ["zcash_primitives/{feature}"]'
        for feature in ("sapling", "orchard", "std", "circuits")
    ]
    for scenario, (crate, features, _) in COMPANIONS.items():
        enabler_deps[crate] = path_dep(ROOT / crate, optional=True)
        enabler_features.append(
            f"{scenario} = {json.dumps([f'{crate}/{feature}' for feature in features])}"
        )
    write_package(
        workspace / "enabler",
        "feature-enabler",
        enabler_deps,
        "#![no_std]\n",
        features="[features]\n" + "\n".join(enabler_features) + "\n",
    )
    write_package(
        workspace / "app",
        "unification-app",
        {
            "transaction-consumer": path_dep(workspace / "consumer", default_features=True),
            "feature-enabler": path_dep(workspace / "enabler", optional=True),
            "zcash_primitives": path_dep(primitives),
        },
        "fn main() {\n    print!(\"{}\", transaction_consumer::probe());\n}\n",
        binary=True,
    )
    reject_bin = workspace / "app/src/bin"
    reject_bin.mkdir()
    shutil.copyfile(REJECT_PRUNED, reject_bin / "reject-pruned.rs")


def cargo(workspace, command, args, extra=(), *, capture_stderr=False):
    return subprocess.check_output(
        ["cargo", command, "-p", "unification-app", *args, *extra],
        cwd=workspace,
        stderr=subprocess.PIPE if capture_stderr else None,
        text=True,
    )


def check_graph(workspace, args, protocols, expected, companion):
    tree = cargo(
        workspace, "tree", args, ("-e", "normal", "--prefix", "none", "--format", "{p}|{f}")
    )
    packages = {}
    for line in tree.splitlines():
        package, features = line.split("|")
        packages.setdefault(package.split()[0], set()).update(
            features.removesuffix(" (*)").split(",") if features else ()
        )
    expected_packages = {
        "sapling-crypto": "sapling" in expected or companion == "pczt-sapling",
        "orchard": "orchard" in expected or companion == "pczt-orchard",
        "feature-enabler": bool(args),
        "pczt": companion is not None and companion.startswith("pczt-"),
        "zcash": companion == "facade",
    }
    for package, enabled in expected_packages.items():
        if (package in packages) != enabled:
            raise SystemExit(f"expected {package} to be {'present' if enabled else 'absent'}\n{tree}")
    if packages.get("zcash_primitives", set()) & PRIMITIVES_FEATURES != expected:
        raise SystemExit(f"expected zcash_primitives features {sorted(expected)}\n{tree}")
    if packages.get("transaction-consumer") != {"default", *protocols}:
        raise SystemExit(f"expected the consumer's own features to remain unchanged\n{tree}")
    for protocol in ("sapling-crypto", "orchard"):
        if protocol in packages:
            proving = "circuits" in expected or companion == "pczt-extraction"
            if ("circuit" in packages[protocol]) != proving:
                raise SystemExit(f"expected {protocol}/circuit enabled={proving}\n{tree}")


def scenarios(protocols):
    for unified, extra in itertools.product(PROTOCOLS, EXTRAS):
        if set(protocols).issubset(unified):
            expected = set(unified + extra)
            yield expected, sorted(expected - set(protocols)), None
    for companion, (_, _, added) in COMPANIONS.items():
        yield set(protocols) | added, [companion], companion


def check_pruned_authorization(workspace, args):
    # Match diagnostics to the individual uses, not just Cargo's exit status:
    # a broken import or another build error must not pass the compile-fail test.
    expected = {
        number: line.split("// error: ")[1].strip()
        for number, line in enumerate(REJECT_PRUNED.read_text(encoding="utf-8").splitlines(), 1)
        if "// error: " in line
    }
    try:
        cargo(
            workspace,
            "check",
            args,
            ("--bin", "reject-pruned", "--message-format=json", "--quiet"),
            capture_stderr=True,
        )
    except subprocess.CalledProcessError as error:
        observed = {}
        diagnostics = [
            event["message"]
            for event in map(json.loads, error.output.splitlines())
            if event["reason"] == "compiler-message"
        ]
        for message in diagnostics:
            code = message.get("code")
            if message.get("level") == "error" and code:
                for span in message["spans"]:
                    if span["is_primary"]:
                        observed[(Path(span["file_name"]).name, span["line_start"])] = code["code"]
        if observed == {("reject-pruned.rs", line): code for line, code in expected.items()}:
            return
        rendered = "".join(message.get("rendered") or "" for message in diagnostics)
        raise SystemExit(f"unexpected effects-only diagnostics:\n{rendered}{error.stderr}") from error
    raise SystemExit("effects-only code unexpectedly compiled as fully authorized")


def check_consumer(workspace, protocols):
    workspace.mkdir()
    setup(workspace, protocols)
    baseline = None
    for expected, enabled, companion in scenarios(protocols):
        print(
            f"consumer={','.join(protocols) or 'none'}; enabler={','.join(enabled) or 'none'}",
            flush=True,
        )
        args = (
            ["--features", ",".join(f"feature-enabler/{feature}" for feature in enabled)]
            if enabled else []
        )
        check_graph(workspace, args, protocols, expected, companion)
        probe = cargo(workspace, "run", args, ("--bin", "unification-app", "--quiet"))
        if baseline is None:
            baseline = probe
        if probe != baseline:
            raise SystemExit(
                "unifying dependency features changed consumer behavior:\n"
                + "".join(difflib.unified_diff(
                    baseline.splitlines(keepends=True),
                    probe.splitlines(keepends=True),
                    fromfile="consumer alone",
                    tofile="with enabler",
                ))
            )
        if not enabled or expected == set(PROTOCOLS[-1] + EXTRAS[-1]):
            check_pruned_authorization(workspace, args)


def main():
    consumers = {"-".join(protocols) or "none": protocols for protocols in PROTOCOLS}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consumer", choices=consumers, help="run only this consumer's subset")
    args = parser.parse_args()
    try:
        with TemporaryDirectory(prefix="protocol-feature-unification-") as tmp:
            scratch = Path(tmp)
            # Share dependency artifacts across the otherwise isolated workspaces.
            target = Path(os.environ.get("CARGO_TARGET_DIR", scratch / "target")).resolve()
            os.environ["CARGO_TARGET_DIR"] = str(target)
            for name, protocols in consumers.items():
                if args.consumer is None or args.consumer == name:
                    check_consumer(scratch / name, protocols)
    except subprocess.CalledProcessError as error:
        if error.output:
            print(error.output, file=sys.stderr)
        raise SystemExit(f"{' '.join(error.cmd)} exited with status {error.returncode}") from error


if __name__ == "__main__":
    main()
