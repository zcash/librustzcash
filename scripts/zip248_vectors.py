#!/usr/bin/env python3
"""Recompute fixed ZIP 248 digest fixtures using only the Python standard library.

Usage and coverage: scripts/zip248_vectors.md.
No Rust implementation, build product, network access, or random source is used.
"""

import argparse
import hashlib
import io
import json
import re
from pathlib import Path

# ZIP 248 draft revision defining the digest encodings implemented below.
SPEC = (
    "https://raw.githubusercontent.com/zcash/zips/"
    "c235d3fd6bf735ad6d7aacf015167c25a6660207/zips/zip-0248.rst"
)
# Provisional identifiers and header fields used by the Rust fixtures.
VERSION = 0x80000007
VERSION_GROUP_ID = 0x6E755F38
BRANCH_ID = 0xFFFFFFFB
LOCK_TIME = 0
EXPIRY_HEIGHT = 100
# Fixed byte widths from the bundle definitions.
HASH_SIZE = 32
SIGNATURE_SIZE = 64
SAPLING_PROOF_SIZE = 192
ORCHARD_PROOF_BASE_SIZE = 2720
ORCHARD_PROOF_PER_ACTION_SIZE = 2272
POLL_DIGEST_SIZE = 16
# Orchard flags: enable spends and outputs, without cross-address transfers.
ORCHARD_FLAGS = 0b00000011
# Every signature here uses compactSize(1) || sighashVariant(0).
SIGHASH_INFO = b"\x01\x00"
# The coinbase fixtures' block subsidy less their lockbox deposit.
COINBASE_DELTA = 281_250_000


def le(value, width, signed=False):
    return value.to_bytes(width, "little", signed=signed)


def compact_size(value):
    """Canonical compactSize, including the full unsigned 64-bit range."""
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("compactSize outside uint64")
    if value < 0xFD:
        return bytes([value])
    for marker, width in ((0xFD, 2), (0xFE, 4), (0xFF, 8)):
        if value < 1 << (8 * width):
            return bytes([marker]) + le(value, width)
    raise ValueError("unreachable compactSize range")


def vector(data):
    return compact_size(len(data)) + data


def repeat(byte, count=HASH_SIZE):
    return bytes([byte]) * count


def h(personal, data=b""):
    # BLAKE2b personalizations shorter than 16 bytes are zero-padded by hashlib.
    # Several test-only supplied-digest domains are 15 bytes long.
    if len(personal) > 16:
        raise ValueError("BLAKE2b personalization exceeds 16 bytes")
    return hashlib.blake2b(data, digest_size=HASH_SIZE, person=personal).digest()


def tagged(entries):
    """T.3 / A.1 entries omit map counts and payload lengths."""
    return b"".join(
        compact_size(kind) + compact_size(variant) + digest
        for kind, variant, digest in entries
    )


def header(expiry_height=EXPIRY_HEIGHT):
    """T.1: the four fixed-width common transaction fields."""
    return b"".join(
        le(value, 4)
        for value in (VERSION, VERSION_GROUP_ID, BRANCH_ID, expiry_height)
    )


def transaction(deltas=(), effects=(), auth=(), expiry_height=EXPIRY_HEIGHT):
    """T.1–T.3, txid, A.1, and the authorizing-data commitment."""
    vp = b"".join(
        compact_size(kind) + compact_size(variant) + le(value, 8, signed=True)
        for kind, variant, value in deltas
    )
    nodes = {
        "header": h(b"ZTxIdHeadersH_v7", header(expiry_height)),
        "value-pool-deltas": h(b"ZTxIdVPDeltaHash", vp),
        "effects-bundles": h(b"ZTxIdEffBnd_Hash", tagged(effects)),
        "auth-bundles": h(b"ZTxAuthBnd__Hash", tagged(auth)),
    }
    nodes["txid"] = h(
        b"ZcashTxHash_" + le(BRANCH_ID, 4),
        nodes["header"] + nodes["value-pool-deltas"] + nodes["effects-bundles"],
    )
    nodes["auth"] = h(
        b"ZTxAuthHash_" + le(BRANCH_ID, 4), nodes["auth-bundles"]
    )
    return nodes


def outpoint(byte, index):
    return repeat(byte) + le(index, 4)


def transparent_effects(inputs, outputs, lock_time=LOCK_TIME):
    """T.3.0: child digests followed by lock time iff inputs are present."""
    return h(
        b"ZTxIdTranspaH_v7",
        h(b"ZTxIdPrevoutHash", b"".join(prevout for prevout, _ in inputs))
        + h(b"ZTxIdSequencHash", b"".join(le(seq, 4) for _, seq in inputs))
        + h(
            b"ZTxIdOutputsHash",
            b"".join(le(value, 8, signed=True) + vector(script)
                     for value, script in outputs),
        ) + (le(lock_time, 4) if inputs else b""),
    )


def transparent_auth(scripts):
    """A.1.0: per-input sighashInfo followed by length-prefixed scriptSig."""
    return h(
        b"ZTxAuthTransHash",
        b"".join(SIGHASH_INFO + vector(script) for script in scripts),
    )


def sapling_spends(spends):
    """T.3.2a: each fixture spend gives (cv, nullifier, rk) fill bytes."""
    return sapling_spends_fields([tuple(repeat(b) for b in spend) for spend in spends])


def sapling_spends_fields(spends):
    """T.3.2a over explicit (cv, nullifier, rk) byte fields."""
    children = b""
    if spends:
        children = (
            h(b"ZTxIdSSpendCHash", b"".join(nf for _, nf, _ in spends))
            + h(b"ZTxIdSSpendNH_v6",
                 b"".join(cv + rk for cv, _, rk in spends))
        )
    return h(b"ZTxIdSSpendsHash", children)


def sapling_effects(spends, outputs):
    """T.3.2: outputs give (cv, cmu, ephemeral key, enc, out) fill bytes."""
    return sapling_effects_fields(
        [tuple(repeat(b) for b in spend) for spend in spends],
        [(repeat(cv), repeat(cmu), repeat(epk), repeat(enc, 580), repeat(out, 80))
         for cv, cmu, epk, enc, out in outputs],
    )


def sapling_effects_fields(spends, outputs):
    """T.3.2 over explicit spend and output byte fields."""
    children = b""
    if outputs:
        children = (
            h(b"ZTxIdSOutC__Hash",
                 b"".join(cmu + epk + enc[:52]
                         for _, cmu, epk, enc, _ in outputs))
            + h(b"ZTxIdSOutM__Hash",
                 b"".join(enc[52:564] for _, _, _, enc, _ in outputs))
            + h(b"ZTxIdSOutN__Hash",
                 b"".join(cv + enc[564:] + out
                         for cv, _, _, enc, out in outputs))
        )
    return h(
        b"ZTxIdSaplingH_v7",
        sapling_spends_fields(spends) + h(b"ZTxIdSOutputHash", children),
    )


def signature(byte):
    return SIGHASH_INFO + repeat(byte, SIGNATURE_SIZE)


def sapling_auth(spend_proofs, spend_sigs, output_proofs):
    """A.1.2: anchor iff spends, then proofs/signatures in their field order."""
    return h(
        b"ZTxAuthSapliH_v7",
        (repeat(0x33) if spend_proofs else b"")
        + b"".join(repeat(byte, SAPLING_PROOF_SIZE) for byte in spend_proofs)
        + b"".join(signature(byte) for byte in spend_sigs)
        + b"".join(repeat(byte, SAPLING_PROOF_SIZE) for byte in output_proofs)
        + signature(0xDD),
    )


def orchard_effects(count, flags=ORCHARD_FLAGS, ironwood=False):
    """T.3.3 / T.3.4 over repeated action() bytes from bytes/tests.rs."""
    action = (
        repeat(0x11), repeat(0x22), repeat(0x44), repeat(0x55),
        repeat(0x66), repeat(0x88, 580), repeat(0x99, 80),
    )
    return orchard_effects_fields([action] * count, flags, ironwood)


def orchard_effects_fields(actions, flags, ironwood=False):
    """T.3.3 / T.3.4 over explicit action byte fields."""
    domains = (
        (b"ZTxIdIronwd_Hash", b"ZTxIdIrnActCH_v6",
         b"ZTxIdIrnActMH_v6", b"ZTxIdIrnActNH_v6")
        if ironwood else
        (b"ZTxIdOrchardH_v7", b"ZTxIdOrcActCHash",
         b"ZTxIdOrcActMHash", b"ZTxIdOrcActNHash")
    )
    return h(
        domains[0],
        h(domains[1], b"".join(nf + cmx + epk + enc[:52]
                              for _, nf, _, cmx, epk, enc, _ in actions))
        + h(domains[2], b"".join(enc[52:564] for *_, enc, out in actions))
        + h(domains[3], b"".join(cv + rk + enc[564:] + out
                                for cv, _, rk, _, _, enc, out in actions))
        + bytes([flags]),
    )


def orchard_auth(spend_sigs, proof_byte=0xAA, ironwood=False):
    """A.1.3 / A.1.4: aggregated proof has no compactSize prefix in the hash."""
    proof_size = (
        ORCHARD_PROOF_BASE_SIZE + ORCHARD_PROOF_PER_ACTION_SIZE * len(spend_sigs)
    )
    return h(
        b"ZTxAuthIrnwdHash" if ironwood else b"ZTxAuthOrchaH_v7",
        repeat(0x33)
        + repeat(proof_byte, proof_size)
        + b"".join(signature(byte) for byte in spend_sigs)
        + signature(0xCC),
    )


def coinbase(signals=()):
    """T.3.1, with the exact multi_signal_coinbase fixture inputs."""
    preimage = (
        le(123_456, 4) + le(312_500_000, 8) + le(31_250_000, 8)
        + vector(b"miner") + compact_size(len(signals))
        + b"".join(bytes(signal) for signal in signals)
    )
    if signals:
        preimage += repeat(0x7E, POLL_DIGEST_SIZE)
    return h(b"ZTxIdCoinbasHash", preimage)


def signature_vectors(txid, values, scripts, contexts):
    """S.1–S.7; txid is a raw digest, not display-byte-reversed hex."""
    amounts = h(b"ZTxTrAmountsHash", b"".join(le(v, 8, signed=True) for v in values))
    scriptkeys = h(b"ZTxTrScriptsHash", b"".join(vector(s) for s in scripts))
    nodes = {"txid-input": txid, "amounts": amounts, "scriptpubkeys": scriptkeys}
    for name, kind, context in contexts:
        preimage = b"\x00" + txid + amounts + scriptkeys
        preimage += compact_size(kind) + compact_size(0) + context
        nodes[name] = h(b"ZcashSigHash_v7_", preimage)
    return nodes


def signature_contexts():
    """Exact S.3, S.4, and S.7 inputs from v7_signature_digest_vectors."""
    values = [1000, 2000]
    scripts = [bytes.fromhex("515253"), bytes.fromhex("76a914") + repeat(0xAB, 22)]
    inputs = [(outpoint(0x11, 3), 0x01020304), (outpoint(0x22, 0), 0xFFFFFFFF)]
    contexts = []
    for index, ((prevout, seq), value, script) in enumerate(zip(inputs, values, scripts)):
        context = prevout + le(value, 8, signed=True) + vector(script)
        context += le(seq, 4) + le(index, 2)
        contexts.append((f"transparent-{index}", 0, context))
    for kind, pool, operation in (
        (2, "sapling", "spend"), (3, "orchard", "action"), (4, "ironwood", "action")
    ):
        for index in range(2):
            contexts.append((f"{pool}-{operation}-{index}", kind, le(index, 2)))
        contexts.append((f"{pool}-binding", kind, b""))
    return values, scripts, inputs, contexts


def mixed_signature_txid():
    """Derive S.2 from fixed effect fields, without a Rust digest input."""
    payloads = dict(
        line.split("=", 1)
        for line in Path(__file__).with_name("zip248_signature_effects.txt").read_text().splitlines()
    )

    def read_exact(stream, count):
        data = stream.read(count)
        if len(data) != count:
            raise ValueError("truncated signature fixture")
        return data

    def count(stream):
        marker = read_exact(stream, 1)[0]
        if marker < 0xFD:
            return marker
        return int.from_bytes(read_exact(stream, {0xFD: 2, 0xFE: 4, 0xFF: 8}[marker]), "little")

    def fields(stream, widths):
        return tuple(read_exact(stream, width) for width in widths)

    sapling = io.BytesIO(bytes.fromhex(payloads["sapling"]))
    spends = [fields(sapling, [32, 32, 32]) for _ in range(count(sapling))]
    outputs = [fields(sapling, [32, 32, 32, 580, 80]) for _ in range(count(sapling))]
    if sapling.read():
        raise ValueError("trailing Sapling fixture fields")
    _, _, inputs, _ = signature_contexts()
    effects = [
        (0, 0, transparent_effects(inputs, [(2500, b"")])),
        (2, 0, sapling_effects_fields(spends, outputs)),
    ]
    for name, kind in [("orchard", 3), ("ironwood", 4)]:
        stream = io.BytesIO(bytes.fromhex(payloads[name]))
        actions = [
            fields(stream, [32, 32, 32, 32, 32, 580, 80])
            for _ in range(count(stream))
        ]
        flags = read_exact(stream, 1)[0]
        if stream.read():
            raise ValueError(f"trailing {name} fixture fields")
        effects.append((kind, 0, orchard_effects_fields(actions, flags, kind == 4)))
    return transaction([(0, 0, -3000), (5, 0, -500)], effects)["txid"]


def generate():
    fixtures = {"empty": transaction(), "fee": transaction([(5, 0, -10_000)])}

    def bundle(name, kind, delta, effects, auth=None):
        nodes = transaction(
            [(kind, 0, delta)],
            [(kind, 0, effects)],
            [] if auth is None else [(kind, 0, auth)],
        )
        nodes["effects-leaf"] = effects
        if auth is not None:
            nodes["auth-leaf"] = auth
        fixtures[name] = nodes

    transparent = transparent_effects([(outpoint(1, 2), 3)], [(1000, b"\x51\x52")])
    bundle("transparent", 0, -1000, transparent, transparent_auth([b"\x51"]))
    # The one-spend/one-output fixture puts 0x55 in cv and 0x66 in cmu;
    # the multi-element and directional fixtures use 0x66 in cv, 0x55 in cmu.
    spend = (0x11, 0x22, 0x44)
    output = (0x55, 0x66, 0x77, 0x88, 0x99)
    bundle("sapling", 2, -1, sapling_effects([spend], [output]),
           sapling_auth([0xAA], [0xBB], [0xCC]))
    fixtures["sapling"]["spends"] = sapling_spends([spend])
    for name, kind, ironwood in (("orchard", 3, False), ("ironwood", 4, True)):
        bundle(name, kind, -1, orchard_effects(1, ironwood=ironwood),
               orchard_auth([0xBB], ironwood=ironwood))
    bundle("coinbase", 1, COINBASE_DELTA, coinbase())
    bundle("coinbase-signals", 1, COINBASE_DELTA, coinbase([(2, 0x20), (9, 0x90)]))

    for name, kind, variant, delta, domain in (
        ("unknown-indexer", 99, 0, 500, b"test_unknown_efx"),
        ("unknown-keys", 99, 7, 5, b"test_supplied__"),
    ):
        fixtures[name] = transaction(
            [(kind, variant, delta)],
            [(kind, variant, h(domain, b"\x11"))],
            [(kind, variant, h(domain, b"\x22"))],
        )
    # Supplied digests are inputs to the envelope algorithm, not opaque-payload hashes
    # defined by ZIP 248. These domains reproduce the Rust tests' mock resolver.
    fixtures["multibyte-keys"] = transaction(
        [(300, 260, 5)],
        [(300, 260, h(b"test_effects_dgt", repeat(0xAA, 253)))],
        [(300, 260, h(b"test_auth_digest", repeat(0xBB, 253)))],
    )
    directional_output = (0x66, 0x55, 0x77, 0x88, 0x99)
    bundle("sapling-spend-only", 2, -1, sapling_effects([spend], []),
           sapling_auth([0xAA], [0xBB], []))
    bundle("sapling-output-only", 2, -1, sapling_effects([], [directional_output]),
           sapling_auth([], [], [0xCC]))
    bundle("transparent-input-only", 0, -1000,
           transparent_effects([(outpoint(1, 2), 3)], []), transparent_auth([b"\x61"]))
    bundle("transparent-output-only", 0, 1000,
           transparent_effects([], [(1000, b"\x51")]))
    fixtures["multi-bundle"] = transaction(
        [(0, 0, -1000), (2, 0, -1), (3, 0, 1), (5, 0, -1)],
        [
            (0, 0, transparent_effects(
                [(outpoint(1, 2), 3), (outpoint(3, 4), 5)],
                [(1000, b"\x51"), (2000, b"\x52\x53")])),
            (2, 0, sapling_effects(
                [spend, (0x12, 0x23, 0x45)],
                [directional_output, (0x66, 0x56, 0x77, 0x88, 0x99)])),
            (3, 0, orchard_effects(2)),
        ],
        [
            (0, 0, transparent_auth([b"\x61\x62", b"\x63"])),
            (2, 0, sapling_auth([0xAA, 0xAB], [0xBB, 0xBC], [0xCC, 0xCD])),
            (3, 0, orchard_auth([0xBB, 0xBC], proof_byte=0)),
        ],
    )
    no_input_txid = transaction([(5, 0, -500)])["txid"]
    fixtures["signature-no-inputs"] = signature_vectors(
        no_input_txid, [], [],
        [("sapling-binding", 2, b""), ("ironwood-binding", 4, b"")],
    )
    # Encoding-only S.1–S.7 vectors: use a fully specified transparent-only
    # envelope instead of the Rust mixed fixture's proptest-generated S.2.
    # The shielded contexts below do not assert bundle existence or validity.
    values, scripts, inputs, contexts = signature_contexts()
    reference_txid = transaction(
        [(0, 0, -3000), (5, 0, -500)],
        [(0, 0, transparent_effects(inputs, [(2500, b"")]))],
    )["txid"]
    fixtures["signature-encoding"] = signature_vectors(
        reference_txid, values, scripts, contexts
    )
    fixtures["signature-mixed"] = signature_vectors(
        mixed_signature_txid(), values, scripts, contexts
    )
    # Null-prevout regression fixture: no deltas, outputs, shielded bundles,
    # or lock/expiry heights. Sapling binding has an empty S.7 context.
    null_prevout_effects = transparent_effects(
        [(outpoint(0, 0xFFFFFFFF), 0xFFFFFFFF)], []
    )
    null_prevout_txid = transaction(
        effects=[(0, 0, null_prevout_effects)], expiry_height=0
    )["txid"]
    fixtures["signature-null-prevout"] = signature_vectors(
        null_prevout_txid, [7000], [b""], [("sapling-binding", 2, b"")]
    )
    return fixtures


# Literal expectations in transaction/tests.rs and transaction/bytes/tests.rs.
# The directional and multi-element Rust tests assemble preimages instead of
# spelling out hex literals; --json also prints their reproducible outputs.
EXPECTED = {
    "empty.txid": "20696000c737d322c391c9528bd88739b71859821fd2f0fd37f77f790b88596b",
    "empty.auth": "d3a128d379cd32a6ec49acb8e5da337ed38e80c068fa0e33e4baf2786867241a",
    "fee.txid": "210382caf1f83717f2d450f8065586bd48ced700200ba19e35be9c90444a29d6",
    "transparent.effects-leaf": "ad5fc0c55d81cdeef97bf22ec4902a4f3687eb2122c4fb1016fa0888142e7c7a",
    "transparent.auth-leaf": "39c5b754b5ea79a3c9f982923b10240a128f7bd04e5c2a76c1dc4a857ea6b417",
    "transparent.txid": "ca0471bcbfc4768c8e26220aee42820374dadd1ace1e417620a1130913e8d3b2",
    "transparent.auth": "77868f75aa62e6f7e0e9e736000bc9ab8483bd202ff4e6728bd4a99cc6ea0041",
    "sapling.effects-leaf": "16a3caaed6dfd7632ded63cb25e46c1d03ee5ac04839e47c402097dbde20e063",
    "sapling.auth-leaf": "5a94a38f38984169af8bf7379e580376b76ad791917dc46fcc92c893d738aca6",
    "sapling.spends": "c1402185efee34caedd8e93cb2194686cd7b1e4373499257c7b8a74f85e5f381",
    "sapling.txid": "427a3babed5c47f0b957ab83e37d83ca436fa8ee2ca1514d3f63d47a94baddec",
    "orchard.effects-leaf": "8e23f072161182cd7092de2a0946cc6a0f00fc6ba0b8e3aa8cb5cb69768bf082",
    "ironwood.effects-leaf": "03dd472b7bcb192019f7d53b7cea9441b41fb3addb703017671b41db790977b8",
    "orchard.auth-leaf": "8b1dd1f5eb913f7d065bea12e2e6fb55a0974286e0599b1cf1dccceaeb42cf66",
    "ironwood.auth-leaf": "83bd702b9532a4831b9d07b33efa6d7df6f9a0e34f188a89035d00a8c24f5a90",
    "orchard.txid": "083a120ecc38773b70c7d37928513046ac06890ba137f04d88f5e4272cc89e22",
    "orchard.auth": "c2175c1e2aeba736e72f4a825a9208e04083959a1086fe5183e6cbf566024209",
    "ironwood.txid": "36dfd5dada3970afdce3075d605b84f5b087bcdf4c6fb4322212bd9345acfee2",
    "ironwood.auth": "57079939a115f14c962e5db9173f1a70b8655835343353d46ea0004b7a77e924",
    "coinbase.effects-leaf": "46ceb73aec96091718b895e0d8827e0e572e8cf167bde5c729393559ff4ee266",
    "coinbase.txid": "d114b20ed2d61dbe705f066a6a327814a0733d5f9f0f2ba654665d53abdfe519",
    "coinbase-signals.effects-leaf": "0c44da6933fba7caf184dbc6f6f17aa19cf50bd1d466f07d5cfa088247c432fe",
    "coinbase-signals.txid": "682b664d1d0acfa82545bbe90e8c52403d5341cf28a841bf3342462dbf4a65dd",
    "unknown-indexer.txid": "939130484ab1020a8b48e0bcabc9b107dd0e7e1bbd1f2f81e17a39ffb9a18ea7",
    "unknown-indexer.auth": "63ffe5f3ffdecda1785d62fbcb0095b59c250c2916747f7bea373e0e9c4ea24e",
    "unknown-keys.txid": "c85f2b05a775714542b6577a99dccb06a0f7d309d3b073909c3909054a5c3b1f",
    "unknown-keys.auth": "3c5a403d2d8f734925f9a56a7a63049bfdc7b0d7673a1241556f268cb90be8e1",
}

# Python-generated outputs for the Rust preimage-only fixtures and for the
# encoding-only signature inputs. These are not additional Rust hex literals.
PREIMAGE_EXPECTED = {
    "multibyte-keys.txid": "611633e45d7bb88e881951e9797dd628c1295162b15d14069ab436ff739a3f2e",
    "multibyte-keys.auth": "232f0cd144b2c55d2c82c4b606175ae0112ee7fc08debaeaa7095f1c01f0b04d",
    "sapling-spend-only.txid": "54edfabd5b4d167e47f4c567e5c031041a2b31ac1043432897367f1b53accdf2",
    "sapling-spend-only.auth": "687e3af27cf0e631c16fd141f085c1c0e858dfa756b5d199d982641caf11b728",
    "sapling-output-only.txid": "192a6ac9ac759eb1b8724a3ff3697e0e2f70cb17c39e51bd9ddd772c6392a84f",
    "sapling-output-only.auth": "ff39305034f480f5ee7a145fee3b5b590ab9d65ca0ed09f0dfe0b4227483aa53",
    "transparent-input-only.txid": "f75aae7203bb6ccabb5dbecc74b544953757a1341718bc779d88b09f0bda8907",
    "transparent-input-only.auth": "4e04a439f3dc90ab8e1eefd7df9e8f3239a8b415276c8bb03dbd3743b5cdef01",
    "transparent-output-only.txid": "8251e97bdf74d184cfae02db64891a3f412594f3f31b7cda656d389daa0a8738",
    "transparent-output-only.auth": "d3a128d379cd32a6ec49acb8e5da337ed38e80c068fa0e33e4baf2786867241a",
    "multi-bundle.txid": "bd3777832930c150880e1fd6c15cc3619e7947c60deff25ec205181b6e6d824e",
    "multi-bundle.auth": "1fe422a25a96ecdb839683316f76ef1bf73dd9c5f9e0465b653bd86f3ed0f215",
    "signature-no-inputs.sapling-binding": "b9dc6e67c4323956f126cf51cea452f87a7765d34ef98e939a68a388cfc45dbd",
    "signature-no-inputs.ironwood-binding": "1a6bc5e60e144fae21619c8a342e112d12137bcd465aebddda86ac67da93bcf9",
    "signature-encoding.transparent-0": "18600c7b44ed1cebc3bdb8cebf74ab740a7712575e76e91b35d622662cffa39e",
    "signature-encoding.transparent-1": "babf0cfd44172cddc4d93e532eb98e319fd367ac7c60e1f2a586dc69611bfd57",
    "signature-encoding.sapling-spend-0": "ca03c82f486401a4e52e0f38805d76d0d140868541dca7262163f0b831728006",
    "signature-encoding.sapling-spend-1": "005664bd44265d3f3dcac463343a690397d1fb8e416155dcb1cc710e320ec48f",
    "signature-encoding.sapling-binding": "5bf6109fb7c160261dad8499b5d811d923bd61c76a258bf571a1df52a30708f6",
    "signature-encoding.orchard-action-0": "9ffc237fc14b183dbdc8bcea7281ec964c32cb03cde7b625efa72da114b526b5",
    "signature-encoding.orchard-action-1": "25a0dccf39ee1c057e65536f1988517496071a9a325665f12fb8f6a1b5bac876",
    "signature-encoding.orchard-binding": "92cc06ae5173ce111788f623e1ba5f200a0b94266bf4b2bd5cf798c05b1cc06f",
    "signature-encoding.ironwood-action-0": "6c2d69b369ed7fbb9b388d0240f996c6399bc3c7da4c1e7afdc7f74d7ea72cea",
    "signature-encoding.ironwood-action-1": "93d55ebe9e6daec1b91204bc2a951bb421b6f3eafb4ee72837c22e5ad677f7ed",
    "signature-encoding.ironwood-binding": "69c1a7510aadbe0e791c484c02fcdda97862f9c72aa636fd5fafc13459eb9d4d",
}

# Existing Rust S.1–S.7 expectations, checked using the mixed fixture's S.2 input.
SIGNATURE_EXPECTED = {
    "transparent-0": "b8296a51ecfed2e0d689c1388e2881bafc599d0ff7123b7e004a19e322230648",
    "transparent-1": "42852f9a91757a278f74173cb961b7d963f24f62ed580702f3ac52df69235e44",
    "sapling-spend-0": "868ee54f1b79f18a9c5ddedc31f6cfc9c13b4dad33544172d11f22d8ab45c723",
    "sapling-spend-1": "ded5efa9f1d96029988ca9481bf266d089baffb0745e32497115ab225841a147",
    "sapling-binding": "f4f624efc2e648bb6fd07b352e3823fb55372a7f118c8eaeafb074f7095bbd24",
    "orchard-action-0": "b21d2396331f44a97290a138554424db22bc6eb67e096b6e750f04e3a45632b6",
    "orchard-action-1": "7bf8018e3bfd2de098502cd8ee3d01514b89168d31799966da4e89ea815fae40",
    "orchard-binding": "107fe061be860654848f459a25722add49ac3f4fea30c770803523c9fe89a735",
    "ironwood-action-0": "12484d09225d943107a0105d40e45bdf0192297f32243e3249d53d8fa31be24b",
    "ironwood-action-1": "2d9d8fe3d618294e997f87c684c351d8b89c6696d7875817ee53db582ee9ec6a",
    "ironwood-binding": "997d6c351dd804214ee4b5025bbb93ff92cdd90d655f95e0d916f7b6bdfc89f2",
}

# Existing sighash.rs context_tests::v7_null_prevout_commits_input_amounts_and_scripts
# expectations; S.2 is recomputed from the explicit envelope, not supplied.
NULL_PREVOUT_EXPECTED = {
    "signature-null-prevout.txid-input": "58e4008f92dd6ae678c904585788f7499a636668bfb0438603dbe03fbed4ef89",
    "signature-null-prevout.amounts": "159131ef4b3c5ecf0a3af9e77cf3413e82d1a8c7316456f76c31228a382420b6",
    "signature-null-prevout.scriptpubkeys": "7483749f88de7959e1b406eb5064410a2324b83bf1f51d17e1cb7e8b5c3038de",
    "signature-null-prevout.sapling-binding": "14cb6ac6366b019058e900a795c9ea7ccddb0df03fc8a11dc313a6b22530ff4e",
}


def check_expected(generated, expected):
    for name, wanted in expected.items():
        actual = generated[name]
        if actual != wanted:
            raise ValueError(f"{name}: expected {wanted}, generated {actual}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print every generated digest")
    parser.add_argument("--check", "--check-rust", dest="check_rust", action="store_true",
                        help="check the inventory of v7 Rust hex literals")
    parser.add_argument("--signature-txid",
                        help="raw 32-byte S.2 hex input for the mixed signature fixture")
    args = parser.parse_args()
    fixtures = generate()
    expected = {
        **EXPECTED,
        **PREIMAGE_EXPECTED,
        **NULL_PREVOUT_EXPECTED,
        **{f"signature-mixed.{name}": digest
           for name, digest in SIGNATURE_EXPECTED.items()},
    }
    if args.signature_txid:
        try:
            txid = bytes.fromhex(args.signature_txid)
        except ValueError:
            parser.error("--signature-txid must be hexadecimal")
        if len(txid) != HASH_SIZE:
            parser.error("--signature-txid must be exactly 32 bytes")
        values, scripts, _, contexts = signature_contexts()
        fixtures["signature-mixed"] = signature_vectors(txid, values, scripts, contexts)
    generated = {
        f"{fixture}.{node}": digest.hex()
        for fixture, nodes in fixtures.items() for node, digest in nodes.items()
    }
    check_expected(generated, expected)
    if args.check_rust:
        root = Path(__file__).resolve().parent.parent
        typed = (root / "zcash_primitives/src/transaction/tests.rs").read_text()
        byte_tests = (root / "zcash_primitives/src/transaction/bytes/tests.rs").read_text()
        # Scope the inventory to v7-only literal-vector sections. The first
        # part of tests.rs also holds pre-v7 fixtures outside this generator.
        typed = typed[typed.index("fn v7_empty_transaction_matches_zip248_digests"):]
        literals = set(re.findall(r'"([0-9a-f]{64})"', typed + byte_tests))
        inventory = set(EXPECTED.values()) | set(SIGNATURE_EXPECTED.values())
        # This fixture can be integrated independently of the original vectors.
        # Always verify its outputs; check its source literals when present.
        sighash = (root / "zcash_primitives/src/transaction/sighash.rs").read_text()
        null_test = "fn v7_null_prevout_commits_input_amounts_and_scripts"
        if null_test in sighash:
            null_source = sighash[sighash.index(null_test):].split("\n    #[test]", 1)[0]
            literals.update(re.findall(r'"([0-9a-f]{64})"', null_source))
            inventory.update(NULL_PREVOUT_EXPECTED.values())
        if literals != inventory:
            raise ValueError(
                f"Rust literal inventory changed: added={sorted(literals - inventory)}, "
                f"absent={sorted(inventory - literals)}"
            )
    if args.json:
        print(json.dumps(generated, indent=2, sort_keys=True))
    else:
        rust_count = len(EXPECTED) + len(SIGNATURE_EXPECTED) + len(NULL_PREVOUT_EXPECTED)
        print(f"Verified {rust_count} named Rust hex constants and "
              f"{len(PREIMAGE_EXPECTED)} Python reference outputs; "
              f"generated {len(generated)} digests.")
        print("Directional and multi-element preimage fixtures: use --json for outputs.")


if __name__ == "__main__":
    main()
